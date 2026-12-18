#ifndef RAWSTOR_CLI_OUTPUT_H
#define RAWSTOR_CLI_OUTPUT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Getopt codes of the options every data-printing command accepts. */
enum {
    RAWSTOR_CLI_OPT_FORMAT = 1000,
    RAWSTOR_CLI_OPT_COLUMN,
    /* A global option, not every command's: no TLS, see docs/security.md. */
    RAWSTOR_CLI_OPT_INSECURE,
};

/* The usage lines of those options, for a command's own help text. */
#define RAWSTOR_CLI_OUTPUT_USAGE                                               \
    "  --format FORMAT       Output format: table (default), json or "         \
    "value.\n"                                                                 \
    "                        table is a bordered table that wraps long "       \
    "cells to the\n"                                                           \
    "                        terminal width; json is a machine-readable "      \
    "document;\n"                                                              \
    "                        value prints the selected columns "               \
    "tab-separated,\n"                                                         \
    "                        one row per line, without a header.\n"            \
    "  --column COLUMNS      Comma-separated columns to print, in the given "  \
    "order\n"                                                                  \
    "                        (default: all columns)\n"

enum RawstorCliFormat {
    RAWSTOR_CLI_FORMAT_TABLE,
    RAWSTOR_CLI_FORMAT_JSON,
    RAWSTOR_CLI_FORMAT_VALUE,
};

typedef struct RawstorCliOutput {
    enum RawstorCliFormat format;
    /* Comma-separated column names, or NULL for every column. Not owned. */
    const char* columns;
    /* The unit sizes are shown in, by table and value: one of "bkmgtpe", or 0
     * for the column's own default. */
    char unit;
} RawstorCliOutput;

/* Returns 0, or -1 when `name` is not a format. */
int rawstor_cli_output_set_format(RawstorCliOutput* output, const char* name);

enum RawstorCliColumnType {
    RAWSTOR_CLI_COLUMN_STRING,
    /* Right-aligned in a table; a number in json and value. */
    RAWSTOR_CLI_COLUMN_NUMBER,
    /* A byte count: the number in json, and in value unless a unit is chosen.
     * A table shows it in the chosen unit, otherwise in the largest unit that
     * holds it exactly (4096 is "4K"). */
    RAWSTOR_CLI_COLUMN_SIZE,
    /* Like SIZE, but without a chosen unit rounded to the largest unit under
     * 1024, a rounded value prefixed with '~' (1500000000 is "~1G"). */
    RAWSTOR_CLI_COLUMN_SIZE_HUMAN,
};

/* One table cell. `text` is what a table shows (NULL: an empty cell, null in
 * json). `number` is what json and value show for a NUMBER column. */
typedef struct RawstorCliCell {
    const char* text;
    uint64_t number;
} RawstorCliCell;

static inline RawstorCliCell rawstor_cli_cell_string(const char* text) {
    RawstorCliCell cell = {text, 0};
    return cell;
}

static inline RawstorCliCell
rawstor_cli_cell_number(const char* text, uint64_t number) {
    RawstorCliCell cell = {text, number};
    return cell;
}

/* A byte count for a SIZE or SIZE_HUMAN column; its text is made when the
 * table is printed. */
static inline RawstorCliCell rawstor_cli_cell_size(uint64_t bytes) {
    RawstorCliCell cell = {"", bytes};
    return cell;
}

/* An empty `text` is an empty cell (null in json). */
static inline RawstorCliCell rawstor_cli_cell_optional(const char* text) {
    RawstorCliCell cell = {text != NULL && text[0] != '\0' ? text : NULL, 0};
    return cell;
}

/* The object UUID and the bound version UUID of `target`, read off its path
 * without contacting a backend. `version` is empty for a live object. Returns
 * 0, or -errno with both empty: -EINVAL for a target that does not parse. */
int rawstor_cli_target_ids(
    const char* target, char* uuid, size_t uuid_size, char* version,
    size_t version_size
);

/* The location part of `target`: its URIs without the object id and chunk
 * offset, comma-separated and without a trailing slash. Empty when `target`
 * cannot be parsed. */
void rawstor_cli_target_location(
    const char* target, char* location, size_t location_size
);

/* `uri` as a URI prints, without the password of its user information, in
 * `out`: what is safe to show. Empty when `uri` is not a URI. */
void rawstor_cli_uri_display(const char* uri, char* out, size_t out_size);

/* Render a listed target with only the account explicitly present in each
 * source location. The caller frees the result; NULL sets errno on failure. */
char* rawstor_cli_list_target(const char* target, const char* location);

typedef struct RawstorCliTable RawstorCliTable;

/* `names` are the lowercase column names: json keys and --column values. */
RawstorCliTable* rawstor_cli_table_create(
    const char* name, const char* const* names,
    const enum RawstorCliColumnType* types, size_t ncolumns
);

/* Like rawstor_cli_table_create(), but for a single object: the card has
 * exactly one row, shown as a key/value table, as a json object, and merged
 * into the top-level object of a document with several tables. */
RawstorCliTable* rawstor_cli_record_create(
    const char* name, const char* const* names,
    const enum RawstorCliColumnType* types, size_t ncolumns
);

/* `cells` holds one cell per column; the text is copied. Returns 0 or
 * -ENOMEM. */
int rawstor_cli_table_add_row(
    RawstorCliTable* table, const RawstorCliCell* cells
);

void rawstor_cli_table_delete(RawstorCliTable* table);

/* Checks that every column of `output` belongs to one of the tables, so a
 * command can reject a bad --column before it changes anything. Rows are not
 * needed. Returns 0, or a usage error reported on stderr. */
int rawstor_cli_output_check(
    const RawstorCliOutput* output, RawstorCliTable* const* tables,
    size_t ntables
);

/* Prints the tables to stdout. A json document is an array of row objects for
 * one table, a single object for one record, or an object of such arrays keyed
 * by table name for several, with the fields of a record at the top level. A
 * table none of the selected columns belongs to is skipped. Returns an exit
 * code; a column no table has is a usage error reported on stderr. */
int rawstor_cli_output_print(
    const RawstorCliOutput* output, RawstorCliTable* const* tables,
    size_t ntables
);

#ifdef __cplusplus
}
#endif

#endif
