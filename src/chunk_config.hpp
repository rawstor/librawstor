#ifndef RAWSTOR_CHUNK_CONFIG_HPP
#define RAWSTOR_CHUNK_CONFIG_HPP

#include <rawstor/target.h>

namespace rawstor {

// A client's complete membership plan. Each member receives its own role.
struct ChunkConfig : RawstorObjectConfig {
    uint8_t nroles = 0;
    uint8_t roles[RAWSTOR_OBJECT_MAX_WIDTH] = {};

    ChunkConfig() : RawstorObjectConfig{} {}
    ChunkConfig(const RawstorObjectConfig& config) :
        RawstorObjectConfig(config) {}
};

} // namespace rawstor

#endif
