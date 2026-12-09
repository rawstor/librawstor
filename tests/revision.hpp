#ifndef RAWSTOR_TESTS_REVISION_HPP
#define RAWSTOR_TESTS_REVISION_HPP

#include <rawstor/target.h>

#include <cstdint>
#include <cstring>

namespace rawstor {
namespace tests {

// A revision or plan UUID of zeros but for its last byte: distinct for
// distinct `tag`s and readable in a failure. A tag of 0 is the nil UUID.
inline void set_uuid(uint8_t out[16], uint8_t tag) {
    memset(out, 0, 16);
    out[15] = tag;
}

// A voter set named by the revision `tag` (see set_uuid()).
inline RawstorObjectVoterSet
voter_set(uint8_t tag, uint8_t data, uint8_t witnesses, uint8_t member) {
    RawstorObjectVoterSet set{};
    set_uuid(set.revision, tag);
    set.data = data;
    set.witnesses = witnesses;
    set.member = member;
    return set;
}

} // namespace tests
} // namespace rawstor

#endif // RAWSTOR_TESTS_REVISION_HPP
