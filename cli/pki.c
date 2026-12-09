#include "pki.h"

#include "config.h"
#include "output.h"

#include <rawstor.h>

#include <rawstd/exitcode.h>
#include <rawstd/units.h>

#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <time.h>

#define DEFAULT_CA_VALIDITY (3650UL * 86400UL)
#define DEFAULT_VALIDITY (7UL * 86400UL)

static void pki_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor pki <subcommand> [command_options]\n"
        "\n"
        "A small certificate authority for a deployment that has none: init "
        "makes it\n"
        "for the trust domain of the deployment, issue gives a process its\n"
        "certificate and key, renew replaces them before they expire. The "
        "files are\n"
        "what a process lists as RAWSTOR_TLS_CA, RAWSTOR_TLS_CERT and "
        "RAWSTOR_TLS_KEY.\n"
        "The CA's own key, DIR/ca.key, must not leave the machine that issues\n"
        "certificates.\n"
        "\n"
        "subcommand:\n"
        "  init                  Create a CA in a directory\n"
        "  issue                 Issue a certificate and a key for a process\n"
        "  renew                 Issue a new certificate and key for the "
        "process of one\n"
        "  show                  Show what a certificate says\n"
        "\n"
        "Run `rawstor pki <subcommand> --help` to show its usage.\n"
    );
}

static void init_usage(void) {
    fprintf(
        stdout,
        "usage: rawstor pki init --trust-domain DOMAIN [--validity DURATION] "
        "DIR\n"
        "\n"
        "Creates the directory DIR (mode 0700) with a new CA for DOMAIN: "
        "DIR/ca.crt,\n"
        "DIR/ca.key. DOMAIN is the URI SAN of ca.crt. It is the CA of one\n"
        "deployment, and every certificate it issues is in DOMAIN.\n"
        "\n"
        "options:\n"
        "  --trust-domain DOMAIN The trust domain of the deployment: "
        "lowercase letters,\n"
        "                        digits, '.', '-' and '_' "
        "(RAWSTOR_TLS_TRUST_DOMAIN)\n"
        "  --validity DURATION   How long the CA is valid (default: 3650d)\n"
        "\n"
        "DURATION is a number with an optional unit: s, m, h or d (seconds "
        "without one).\n" RAWSTOR_CLI_OUTPUT_USAGE "\n"
        "Columns: ca_dir, trust_domain, ca_file (DIR/ca.crt, what a process "
        "lists as\n"
        "RAWSTOR_TLS_CA) and not_after (when the CA expires, UTC).\n"
    );
}

static void issue_usage(void) {
    fprintf(
        stdout,
        "usage: rawstor pki issue --ca DIR --cert FILE --key FILE "
        "[--validity DURATION] <type>\n"
        "\n"
        "Issues a certificate and a new private key for a process, replacing "
        "the files; the\n"
        "key is written with mode 0600. Prints the SPIFFE ID the certificate "
        "names.\n"
        "\n"
        "type:\n"
        "  ost [CERT_ID]         A rawstor-ost. CERT_ID is its id in the MDS "
        "topology, a\n"
        "                        UUID; a new one is made without it\n"
        "  mds [CERT_ID]         A rawstor-mds. CERT_ID is its id, a UUID like "
        "an OST's;\n"
        "                        a new one is made without it\n"
        "  admin CERT_ID         An operator or a control plane; CERT_ID is "
        "its name\n"
        "  account CERT_ID CLIENT_ID\n"
        "                        A client of an account, such as "
        "rawstor-vhost; CERT_ID\n"
        "                        is the account's id, a UUID, and CLIENT_ID "
        "the client's\n"
        "                        name\n"
        "\n"
        "options:\n"
        "  --ca DIR              The CA made by `pki init`\n"
        "  --cert FILE           Where the certificate goes\n"
        "  --key FILE            Where the private key goes\n"
        "  --object-permissions UUID:rwx\n"
        "                        Set permissions for one object and its "
        "versions "
        "(repeat up to 128 times)\n"
        "                        r=read, w=write, x=manage, - or --- "
        "denies access.\n"
        "                        The mask overrides the role; other objects "
        "keep the role's permissions.\n"
        "  --role ROLE           The account role, the default access: none, "
        "reader,\n"
        "                        writer or manager\n"
        "                        Required for account certificates\n"
        "  --validity DURATION   How long the certificate is valid "
        "(default: 7d)\n" RAWSTOR_CLI_OUTPUT_USAGE "\n"
        "Columns: identity (the SPIFFE ID, "
        "spiffe://<trust_domain>/<type>/<cert_id>,\n"
        "followed by /client/<client_id> for an account), type (ost, mds, "
        "admin or\n"
        "account), trust_domain, cert_id, client_id (of an account), "
        "not_after (when the\n"
        "certificate expires, UTC), issued (yes), role (of an account) and "
        "object_permissions\n"
        "(of an account, as UUID:rwx, - for a missing bit); the ones that do "
        "not apply are\n"
        "empty, null in json. `--format value --column cert_id` prints just "
        "an OST's or an\n"
        "MDS's id.\n"
    );
}

static void renew_usage(void) {
    fprintf(
        stdout,
        "usage: rawstor pki renew --ca DIR --cert FILE --key FILE "
        "[--validity DURATION]\n"
        "\n"
        "Issues a new certificate and key for the process FILE was issued "
        "for, which the CA\n"
        "must have issued, over the same files. A running process reads them "
        "again on\n"
        "SIGHUP (`systemctl reload`). Prints the SPIFFE ID.\n"
        "Preserves the signed role and object restrictions; use issue "
        "to change them.\n"
        "\n"
        "options:\n"
        "  --ca DIR              The CA made by `pki init`\n"
        "  --cert FILE           The certificate to renew, and where the new "
        "one goes\n"
        "  --key FILE            Where the new private key goes\n"
        "  --validity DURATION   How long the certificate is valid "
        "(default: 7d)\n" RAWSTOR_CLI_OUTPUT_USAGE "\n"
        "Columns are those of `pki issue`.\n"
    );
}

static void show_usage(void) {
    fprintf(
        stdout,
        "usage: rawstor pki show [--ca DIR] FILE\n"
        "\n"
        "Shows what the certificate of a process says, whoever issued it, and "
        "changes\n"
        "nothing. With --ca it also tells whether that CA signed it.\n"
        "\n"
        "options:\n"
        "  --ca DIR              A CA made by `pki init`: fills the issued "
        "column (yes or no)\n" RAWSTOR_CLI_OUTPUT_USAGE "\n"
        "Columns are those of `pki issue`; issued is empty without --ca.\n"
    );
}

/* A validity in seconds from "90", "90s", "15m", "12h" or "30d". Returns 0, or
 * EX_USAGE. */
static int parse_validity(const char* text, unsigned long* seconds) {
    uint64_t value;
    int res = rawstd_duration_to_seconds(text, &value);
    if (res != 0 || value == 0 || value > ULONG_MAX) {
        fprintf(
            stderr, "Invalid validity: %s (a number, then s, m, h or d)\n", text
        );
        return EX_USAGE;
    }
    *seconds = (unsigned long)value;
    return 0;
}

/* `seconds` since the epoch as 2036-11-13T10:56:28Z. */
static void format_time(long long seconds, char* buf, size_t size) {
    buf[0] = '\0';
    time_t t = (time_t)seconds;
    struct tm utc;
    if (gmtime_r(&t, &utc) != NULL) {
        strftime(buf, size, "%Y-%m-%dT%H:%M:%SZ", &utc);
    }
}

static int report(const char* what, int res) {
    if (res == 0) {
        return EXIT_SUCCESS;
    }
    fprintf(stderr, "%s: %s\n", what, rawstor_pki_error());
    return res == -EINVAL ? EX_USAGE : rawstd_exitcode_for_errno(-res);
}

static const char* const ca_columns[] = {
    "ca_dir",
    "trust_domain",
    "ca_file",
    "not_after",
};
static const enum RawstorCliColumnType ca_types[] = {
    RAWSTOR_CLI_COLUMN_STRING,
    RAWSTOR_CLI_COLUMN_STRING,
    RAWSTOR_CLI_COLUMN_STRING,
    RAWSTOR_CLI_COLUMN_STRING,
};
#define CA_NCOLUMNS (sizeof(ca_columns) / sizeof(ca_columns[0]))

static int command_init(int argc, char** argv) {
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"trust-domain", required_argument, NULL, 'd'},
        {"validity", required_argument, NULL, 'V'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };
    RawstorCliOutput output = {};
    const char* trust_domain = NULL;
    unsigned long validity = DEFAULT_CA_VALIDITY;
    optind = 0;
    int c;
    while ((c = getopt_long(argc, argv, "h", longopts, NULL)) != -1) {
        switch (c) {
        case 'h':
            init_usage();
            return EXIT_SUCCESS;
        case 'd':
            trust_domain = optarg;
            break;
        case 'V': {
            int res = parse_validity(optarg, &validity);
            if (res != 0) {
                return res;
            }
            break;
        }
        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;
        case RAWSTOR_CLI_OPT_COLUMN:
            output.columns = optarg;
            break;
        default:
            return EX_USAGE;
        }
    }
    if (trust_domain == NULL) {
        fprintf(stderr, "--trust-domain is required\n");
        return EX_USAGE;
    }
    if (optind != argc - 1) {
        fprintf(stderr, "A directory is required\n");
        return EX_USAGE;
    }
    const char* dir = argv[optind];

    /* A bad --column is refused before the CA is made, not after. */
    RawstorCliTable* table =
        rawstor_cli_record_create("pki", ca_columns, ca_types, CA_NCOLUMNS);
    if (table == NULL) {
        fprintf(stderr, "Out of memory\n");
        return EXIT_FAILURE;
    }
    int checked = rawstor_cli_output_check(&output, &table, 1);
    if (checked != EXIT_SUCCESS) {
        rawstor_cli_table_delete(table);
        return checked;
    }

    time_t now = time(NULL);
    int res = rawstor_pki_init(dir, trust_domain, validity);
    if (res != 0) {
        rawstor_cli_table_delete(table);
        return report("Failed to create the CA", res);
    }

    /* The CA is valid from now for `validity` seconds, to the second. */
    char not_after[32];
    format_time(
        (long long)now + (long long)validity, not_after, sizeof(not_after)
    );
    char ca_file[4096];
    snprintf(ca_file, sizeof(ca_file), "%s/ca.crt", dir);

    RawstorCliCell cells[] = {
        rawstor_cli_cell_string(dir),
        rawstor_cli_cell_string(trust_domain),
        rawstor_cli_cell_string(ca_file),
        rawstor_cli_cell_optional(not_after),
    };
    int ret = EXIT_FAILURE;
    if (rawstor_cli_table_add_row(table, cells) < 0) {
        fprintf(stderr, "Out of memory\n");
    } else {
        ret = rawstor_cli_output_print(&output, &table, 1);
    }
    rawstor_cli_table_delete(table);
    return ret;
}

/* The type and its ids from the arguments after the options: `ost [CERT_ID]`,
 * `mds [CERT_ID]`, `admin CERT_ID`, `account CERT_ID CLIENT_ID`. Returns 0, or
 * EX_USAGE. */
static int parse_process(
    int argc, char** argv, enum RawstorPkiType* type, const char** cert_id,
    const char** client_id
) {
    if (optind == argc) {
        fprintf(stderr, "A type is required: ost, mds, admin or account\n");
        return EX_USAGE;
    }
    const char* process = argv[optind++];
    int rest = argc - optind;
    *cert_id = NULL;
    *client_id = NULL;
    int min;
    int max;
    if (strcmp(process, "ost") == 0) {
        *type = RAWSTOR_PKI_OST;
        min = 0;
        max = 1;
    } else if (strcmp(process, "mds") == 0) {
        *type = RAWSTOR_PKI_MDS;
        min = 0;
        max = 1;
    } else if (strcmp(process, "admin") == 0) {
        *type = RAWSTOR_PKI_ADMIN;
        min = max = 1;
    } else if (strcmp(process, "account") == 0) {
        *type = RAWSTOR_PKI_ACCOUNT;
        min = max = 2;
    } else {
        fprintf(
            stderr, "Unknown type: %s (ost, mds, admin or account)\n", process
        );
        return EX_USAGE;
    }
    if (rest < min) {
        fprintf(
            stderr, "%s needs %s\n", process,
            *type == RAWSTOR_PKI_ACCOUNT ? "a cert id and a client id"
                                         : "a cert id"
        );
        return EX_USAGE;
    }
    if (rest > max) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind + max]);
        return EX_USAGE;
    }
    if (*type == RAWSTOR_PKI_ACCOUNT) {
        *cert_id = argv[optind];
        *client_id = argv[optind + 1];
    } else if (rest == 1) {
        *cert_id = argv[optind];
    }
    return 0;
}

static const char* const identity_columns[] = {
    "identity", "type",      "trust_domain",
    "cert_id",  "client_id", "not_after",
    "issued",   "role",      "object_permissions",
};
static const enum RawstorCliColumnType identity_types[] = {
    RAWSTOR_CLI_COLUMN_STRING, RAWSTOR_CLI_COLUMN_STRING,
    RAWSTOR_CLI_COLUMN_STRING, RAWSTOR_CLI_COLUMN_STRING,
    RAWSTOR_CLI_COLUMN_STRING, RAWSTOR_CLI_COLUMN_STRING,
    RAWSTOR_CLI_COLUMN_STRING, RAWSTOR_CLI_COLUMN_STRING,
    RAWSTOR_CLI_COLUMN_STRING,
};
#define IDENTITY_NCOLUMNS                                                      \
    (sizeof(identity_columns) / sizeof(identity_columns[0]))

/* The table of one process, from what its certificate says. The library has
 * checked the shape of the ID:
 *   spiffe://<trust domain>/<type>/<cert_id>
 *   spiffe://<trust domain>/account/<cert_id>/client/<client_id>
 */
static RawstorCliTable* identity_table(const struct RawstorPkiInfo* info) {
    char text[RAWSTOR_PKI_IDENTITY_SIZE];
    snprintf(text, sizeof(text), "%s", info->identity);

    const char* domain = text + strlen("spiffe://");
    char* type = strchr(text + strlen("spiffe://"), '/');
    *type++ = '\0';
    char* cert_id = strchr(type, '/');
    *cert_id++ = '\0';
    const char* client_id = "";
    char* rest = strchr(cert_id, '/');
    if (rest != NULL) {
        /* <cert_id>/client/<client_id> */
        *rest++ = '\0';
        client_id = strchr(rest, '/') + 1;
    }
    char not_after[32];
    format_time(info->not_after, not_after, sizeof(not_after));
    const char* issued = info->issued < 0 ? "" : info->issued ? "yes" : "no";

    RawstorCliTable* table = rawstor_cli_record_create(
        "pki", identity_columns, identity_types, IDENTITY_NCOLUMNS
    );
    if (table == NULL) {
        return NULL;
    }
    const char* role =
        info->permissions.role == RAWSTOR_ROLE_READER    ? "reader"
        : info->permissions.role == RAWSTOR_ROLE_WRITER  ? "writer"
        : info->permissions.role == RAWSTOR_ROLE_MANAGER ? "manager"
        : !strcmp(type, "account")                       ? "none"
                                                         : "";
    char object_permissions[RAWSTOR_PKI_MAX_OBJECT_PERMISSIONS * 41 + 1] = {0};
    size_t used = 0;
    for (size_t i = 0; i < info->permissions.count; ++i) {
        const struct RawstorPkiObjectPermissions* entry =
            &info->permissions.objects[i];
        int n = snprintf(
            object_permissions + used, sizeof(object_permissions) - used,
            "%s%s:%c%c%c", i ? "," : "", entry->object_id,
            entry->permissions & RAWSTOR_PERM_READ ? 'r' : '-',
            entry->permissions & RAWSTOR_PERM_WRITE ? 'w' : '-',
            entry->permissions & RAWSTOR_PERM_MANAGE ? 'x' : '-'
        );
        /* snprintf returns the length it wanted, not what fit: on truncation
         * stop, so that "used" never passes the end of the buffer. */
        if (n < 0 || (size_t)n >= sizeof(object_permissions) - used) {
            break;
        }
        used += (size_t)n;
    }
    RawstorCliCell cells[] = {
        rawstor_cli_cell_string(info->identity),
        rawstor_cli_cell_string(type),
        rawstor_cli_cell_string(domain),
        rawstor_cli_cell_string(cert_id),
        rawstor_cli_cell_optional(client_id),
        rawstor_cli_cell_optional(not_after),
        rawstor_cli_cell_optional(issued),
        rawstor_cli_cell_optional(role),
        rawstor_cli_cell_optional(object_permissions),
    };
    if (rawstor_cli_table_add_row(table, cells) < 0) {
        rawstor_cli_table_delete(table);
        return NULL;
    }
    return table;
}

/* Checks --column, so that a command can refuse a bad one before it changes
 * anything. Returns 0, or a usage error reported on stderr. */
static int check_output(const RawstorCliOutput* output) {
    RawstorCliTable* probe = rawstor_cli_record_create(
        "pki", identity_columns, identity_types, IDENTITY_NCOLUMNS
    );
    if (probe == NULL) {
        fprintf(stderr, "Out of memory\n");
        return EXIT_FAILURE;
    }
    int checked = rawstor_cli_output_check(output, &probe, 1);
    rawstor_cli_table_delete(probe);
    return checked;
}

static int print_certificate(
    const RawstorCliOutput* output, const char* cert, const char* ca
) {
    struct RawstorPkiInfo info;
    int res = rawstor_pki_show(cert, ca, &info);
    if (res != 0) {
        return report("Failed to read the certificate", res);
    }
    RawstorCliTable* table = identity_table(&info);
    if (table == NULL) {
        fprintf(stderr, "Out of memory\n");
        return EXIT_FAILURE;
    }
    int ret = rawstor_cli_output_print(output, &table, 1);
    rawstor_cli_table_delete(table);
    return ret;
}

static int command_issue(int argc, char** argv, int renew) {
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"ca", required_argument, NULL, 'c'},
        {"cert", required_argument, NULL, 'C'},
        {"key", required_argument, NULL, 'k'},
        {"validity", required_argument, NULL, 'V'},
        {"role", required_argument, NULL, 'r'},
        {"object-permissions", required_argument, NULL, 'o'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };
    RawstorCliOutput output = {};
    const char* ca = NULL;
    const char* cert = NULL;
    const char* key = NULL;
    unsigned long validity = DEFAULT_VALIDITY;
    struct RawstorPkiPermissions permissions = {0};
    int role_set = 0;
    optind = 0;
    int c;
    while ((c = getopt_long(argc, argv, "h", longopts, NULL)) != -1) {
        switch (c) {
        case 'h':
            if (renew) {
                renew_usage();
            } else {
                issue_usage();
            }
            return EXIT_SUCCESS;
        case 'c':
            ca = optarg;
            break;
        case 'C':
            cert = optarg;
            break;
        case 'k':
            key = optarg;
            break;
        case 'r':
            if (renew) {
                fprintf(
                    stderr,
                    "renew preserves permissions; use issue to change them\n"
                );
                return EX_USAGE;
            }
            role_set = 1;
            if (!strcmp(optarg, "none")) {
                permissions.role = RAWSTOR_ROLE_NONE;
            } else if (!strcmp(optarg, "reader")) {
                permissions.role = RAWSTOR_ROLE_READER;
            } else if (!strcmp(optarg, "writer")) {
                permissions.role = RAWSTOR_ROLE_WRITER;
            } else if (!strcmp(optarg, "manager")) {
                permissions.role = RAWSTOR_ROLE_MANAGER;
            } else {
                fprintf(
                    stderr, "--role must be none, reader, writer or manager\n"
                );
                return EX_USAGE;
            }
            break;
        case 'o': {
            const char* separator = strchr(optarg, ':');
            if (renew || !separator || separator - optarg != 36 ||
                permissions.count == RAWSTOR_PKI_MAX_OBJECT_PERMISSIONS) {
                fprintf(
                    stderr,
                    "--object-permissions requires UUID:rwx (at most 128 "
                    "entries); use issue to change permissions\n"
                );
                return EX_USAGE;
            }
            unsigned int mask = 0;
            bool valid = separator[1] != '\0';
            for (const char* c = separator + 1; valid && *c; ++c) {
                unsigned int bit = *c == 'r'   ? RAWSTOR_PERM_READ
                                   : *c == 'w' ? RAWSTOR_PERM_WRITE
                                   : *c == 'x' ? RAWSTOR_PERM_MANAGE
                                               : 0;
                if (*c == '-') {
                    continue;
                }
                valid = bit != 0 && !(mask & bit);
                mask |= bit;
            }
            if (!valid) {
                fprintf(stderr, "Permissions must be rwx, e.g. rw- or ---\n");
                return EX_USAGE;
            }
            struct RawstorPkiObjectPermissions* entry =
                &permissions.objects[permissions.count++];
            memcpy(entry->object_id, optarg, 36);
            entry->object_id[36] = '\0';
            entry->permissions = mask;
            break;
        }
        case 'V': {
            int res = parse_validity(optarg, &validity);
            if (res != 0) {
                return res;
            }
            break;
        }
        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;
        case RAWSTOR_CLI_OPT_COLUMN:
            output.columns = optarg;
            break;
        default:
            return EX_USAGE;
        }
    }
    if (ca == NULL || cert == NULL || key == NULL) {
        fprintf(stderr, "--ca, --cert and --key are required\n");
        return EX_USAGE;
    }

    /* A bad --column is refused before a certificate is issued: afterwards
     * the only thing left to report is the certificate, and a retry would issue
     * another key. */
    int checked = check_output(&output);
    if (checked != EXIT_SUCCESS) {
        return checked;
    }

    int res;
    if (renew) {
        if (optind != argc) {
            fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
            return EX_USAGE;
        }
        res = rawstor_pki_renew(ca, cert, key, validity, NULL, 0);
        if (res != 0) {
            return report("Failed to renew the certificate", res);
        }
    } else {
        enum RawstorPkiType type;
        const char* cert_id;
        const char* client_id;
        res = parse_process(argc, argv, &type, &cert_id, &client_id);
        if (res != 0) {
            return res;
        }
        if ((type == RAWSTOR_PKI_ACCOUNT && !role_set) ||
            (type != RAWSTOR_PKI_ACCOUNT && (role_set || permissions.count))) {
            fprintf(
                stderr, "--role is required for an account and applies only to "
                        "accounts\n"
            );
            return EX_USAGE;
        }
        res = rawstor_pki_issue(
            ca, type, cert_id, client_id, validity, cert, key, NULL, 0,
            &permissions
        );
        if (res != 0) {
            return report("Failed to issue the certificate", res);
        }
    }
    /* What was written, read back: the certificate's own word for it. */
    return print_certificate(&output, cert, ca);
}

static int command_show(int argc, char** argv) {
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"ca", required_argument, NULL, 'c'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };
    RawstorCliOutput output = {};
    const char* ca = NULL;
    optind = 0;
    int c;
    while ((c = getopt_long(argc, argv, "h", longopts, NULL)) != -1) {
        switch (c) {
        case 'h':
            show_usage();
            return EXIT_SUCCESS;
        case 'c':
            ca = optarg;
            break;
        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;
        case RAWSTOR_CLI_OPT_COLUMN:
            output.columns = optarg;
            break;
        default:
            return EX_USAGE;
        }
    }
    if (optind == argc) {
        fprintf(stderr, "The certificate FILE is required\n");
        return EX_USAGE;
    }
    const char* cert = argv[optind++];
    if (optind != argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }
    int checked = check_output(&output);
    if (checked != EXIT_SUCCESS) {
        return checked;
    }
    return print_certificate(&output, cert, ca);
}

int rawstor_cli_pki(int argc, char** argv) {
    if (argc < 2) {
        pki_usage();
        return EX_USAGE;
    }
    const char* sub = argv[1];
    if (strcmp(sub, "-h") == 0 || strcmp(sub, "--help") == 0 ||
        strcmp(sub, "help") == 0) {
        pki_usage();
        return EXIT_SUCCESS;
    }
    argc--;
    argv++;
    if (strcmp(sub, "init") == 0) {
        return command_init(argc, argv);
    } else if (strcmp(sub, "issue") == 0) {
        return command_issue(argc, argv, 0);
    } else if (strcmp(sub, "renew") == 0) {
        return command_issue(argc, argv, 1);
    } else if (strcmp(sub, "show") == 0) {
        return command_show(argc, argv);
    }
    fprintf(stderr, "Unexpected pki subcommand: %s\n", sub);
    return EX_USAGE;
}
