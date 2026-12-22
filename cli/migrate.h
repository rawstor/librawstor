#ifndef RAWSTOR_CLI_MIGRATE_H
#define RAWSTOR_CLI_MIGRATE_H

#ifdef __cplusplus
extern "C" {
#endif

int rawstor_cli_migrate(
    const char* target, const char* from, const char* to, int dead
);

int rawstor_cli_mirrors(const char* target, unsigned int width);

int rawstor_cli_drain(const char* location, const char* from, int dead);

#ifdef __cplusplus
}
#endif

#endif // RAWSTOR_CLI_MIGRATE_H
