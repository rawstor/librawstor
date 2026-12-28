# Mirrors of the C API's own values, kept here rather than exported by
# the librawstor extension: module-level ints added from C grow its
# never-freed module dict, which LeakSanitizer reports at exit.

__all__ = [
    "OBJ_DOMAIN_DEFAULT",
    "OBJ_DOMAIN_OST",
    "OBJ_DOMAIN_SERVER",
    "OBJ_DOMAIN_RACK",
    "OBJ_DOMAIN_ROW",
    "OBJ_DOMAIN_DC",
    "OBJECT_SYNC_STATE_UNREACHABLE",
    "OBJECT_SYNC_STATE_CLEAN",
    "OBJECT_SYNC_STATE_DIRTY",
    "OBJECT_SYNC_STATE_LOST",
    "OBJECT_MEMBER_UNKNOWN",
    "OBJECT_MEMBER_IN_SYNC",
    "OBJECT_MEMBER_SYNCING",
    "OBJECT_MEMBER_EXCLUDED",
    "OBJECT_MEMBER_HEALING",
    "OBJECT_USER_DATA_SIZE",
    "READONLY",
    "FORCE",
    "MEMBER_DATA",
    "MEMBER_WITNESS",
    "DEFAULT_ACCOUNT",
    "FAILURE_DOMAINS",
]

# ObjectSpec.failure_domain: RAWSTOR_OBJ_DOMAIN_* (<rawstor/protocol.h>).
OBJ_DOMAIN_DEFAULT = 0
OBJ_DOMAIN_OST = 1
OBJ_DOMAIN_SERVER = 2
OBJ_DOMAIN_RACK = 3
OBJ_DOMAIN_ROW = 4
OBJ_DOMAIN_DC = 5

# ObjectMeta.state: RAWSTOR_OBJECT_SYNC_STATE_*
# (<rawstor/target.h>).
OBJECT_SYNC_STATE_UNREACHABLE = 0
OBJECT_SYNC_STATE_CLEAN = 1
OBJECT_SYNC_STATE_DIRTY = 2
OBJECT_SYNC_STATE_LOST = 3

# ObjectMeta.role and ObjectConfig.roles: RAWSTOR_OBJECT_MEMBER_*
# (<rawstor/target.h>).
OBJECT_MEMBER_UNKNOWN = 0
OBJECT_MEMBER_IN_SYNC = 1
OBJECT_MEMBER_SYNCING = 2
OBJECT_MEMBER_EXCLUDED = 3
OBJECT_MEMBER_HEALING = 4

# Size of ObjectConfig.user_data and ObjectMeta.user_data:
# RAWSTOR_OBJECT_USER_DATA_SIZE (<rawstor/object.h>).
OBJECT_USER_DATA_SIZE = 256

# rawstor_target_open() flags: RAWSTOR_READONLY/RAWSTOR_FORCE
# (<rawstor/target.h>). READONLY still needs the mirror quorum; only
# FORCE | READONLY opens without it.
READONLY = 1
FORCE = 2


# ObjectMeta.member_role: RAWSTOR_MEMBER_* (<rawstor/target.h>).
MEMBER_DATA = 1
MEMBER_WITNESS = 2

# The account that owns an object created without naming one
# (RAWSTOR_DEFAULT_ACCOUNT, <rawstor/location.h>).
DEFAULT_ACCOUNT = "00000000-0000-0000-0000-000000000001"

# The names the CLI's own --failure-domain takes.
FAILURE_DOMAINS = {
    "ost": OBJ_DOMAIN_OST,
    "server": OBJ_DOMAIN_SERVER,
    "rack": OBJ_DOMAIN_RACK,
    "row": OBJ_DOMAIN_ROW,
    "dc": OBJ_DOMAIN_DC,
}
