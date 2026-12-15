#ifndef RAWSTOR_CLI_MIGRATE_H
#define RAWSTOR_CLI_MIGRATE_H

#ifdef __cplusplus
extern "C" {
#endif

/* Counts the SIGINT/SIGTERM received; defined in main.c. The first stops
 * object migrate and object mirrors cleanly, the second leaves at once. */
extern volatile int rawstor_cli_interrupted;

int rawstor_cli_migrate(
    const char* target, const char* from, const char* to, unsigned int parallel,
    unsigned int attempts
);

int rawstor_cli_mirrors(
    const char* target, unsigned int width, unsigned int parallel,
    unsigned int attempts
);

#ifdef __cplusplus
}
#endif

#endif // RAWSTOR_CLI_MIGRATE_H
