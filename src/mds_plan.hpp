#ifndef RAWSTOR_MDS_PLAN_HPP
#define RAWSTOR_MDS_PLAN_HPP

#include <rawstd/uuid.h>

#include <rawstor/protocol.h>

#include <cstdint>

namespace rawstor {
namespace mds {

// An object's operation and the plans of its chunks (docs/migration.md, "MDS
// side"), as the client holds them.

enum class OperationState : uint8_t {
    RUNNING = RAWSTOR_OBJ_OPERATION_RUNNING,
    ABORTING = RAWSTOR_OBJ_OPERATION_ABORTING,
    DONE = RAWSTOR_OBJ_OPERATION_DONE,
};

enum class PlanState : uint8_t {
    CREATED = RAWSTOR_OBJ_PLAN_CREATED,
    PUBLISHED = RAWSTOR_OBJ_PLAN_PUBLISHED,
    CLOSED = RAWSTOR_OBJ_PLAN_CLOSED,
    ABORTED = RAWSTOR_OBJ_PLAN_ABORTED,
};

// The operation an object has, as the MDS answers the one who starts it.
struct Operation {
    RawstdUUID operation_id{};
    // The owner of the object.
    RawstdUUID account_id{};
    // The entry a migration or a drain leaves; nil for any other type.
    RawstdUUID from_ost;
    // The data copies a change of mirrors gives the object; 0 for any other.
    unsigned int width = 0;
    OperationState state = OperationState::RUNNING;
};

struct Plan {
    RawstdUUID plan_id{};
    RawstdUUID object_id{};
    uint64_t offset = 0;
    uint64_t generation = 0;
    RawstdUUID source_revision{};
    RawstdUUID add_revision{};
    RawstdUUID joint_revision{};
    RawstdUUID settled_revision{};
    RawstdUUID abort_revision{};
    PlanState state = PlanState::CREATED;
};

} // namespace mds
} // namespace rawstor

#endif
