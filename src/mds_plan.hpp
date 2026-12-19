#ifndef RAWSTOR_MDS_PLAN_HPP
#define RAWSTOR_MDS_PLAN_HPP

#include <rawstd/uuid.h>

#include <rawstor/protocol.h>

#include <cstdint>

namespace rawstor {
namespace mds {

// An object's operation and the plans of its chunks (docs/migration.md, "MDS
// side"), as the client holds them.

enum class OperationType : uint8_t {
    MIGRATE = RAWSTOR_OBJ_OPERATION_MIGRATE,
    MIRRORS = RAWSTOR_OBJ_OPERATION_MIRRORS,
    DRAIN = RAWSTOR_OBJ_OPERATION_DRAIN,
    RESIZE = RAWSTOR_OBJ_OPERATION_RESIZE,
};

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

// An operation as asked for; what its type does not use stays nil or 0.
struct OperationRequest {
    RawstdUUID id{};
    RawstdUUID operation_id{};
    OperationType type = OperationType::MIGRATE;
    // The entries of a MIGRATE or a DRAIN.
    RawstdUUID from_ost{};
    RawstdUUID to_ost{};
    // The DATA copies a MIRRORS asks for.
    uint8_t width = 0;
    // The bytes a RESIZE grows the object to.
    uint64_t size = 0;
};

// An operation as the MDS answers it.
struct Operation {
    RawstdUUID operation_id{};
    // The owner of the object.
    RawstdUUID account_id{};
    OperationState state = OperationState::RUNNING;
};

struct Plan {
    RawstdUUID plan_id{};
    RawstdUUID object_id{};
    RawstdUUID operation_id{};
    RawstdUUID owner{};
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
