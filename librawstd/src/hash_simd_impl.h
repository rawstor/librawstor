#include "hash_simd.h"

#define XXH_INLINE_ALL
#include <xxhash.h>

uint64_t RAWSTD_XXH3_FN(scalar)(const void* buf, size_t length) {
    return XXH3_64bits(buf, length);
}

uint64_t RAWSTD_XXH3_FN(vector)(const struct iovec* iov, unsigned int niov) {
    if (niov == 0) {
        return XXH3_64bits(NULL, 0);
    }
    if (niov == 1) {
        return XXH3_64bits(iov[0].iov_base, iov[0].iov_len);
    }
    XXH3_state_t state;
    XXH3_INITSTATE(&state);
    XXH3_64bits_reset(&state);
    for (unsigned int i = 0; i < niov; ++i) {
        XXH3_64bits_update(&state, iov[i].iov_base, iov[i].iov_len);
    }
    return XXH3_64bits_digest(&state);
}

void RAWSTD_XXH3_FN(update)(void* state, const void* buf, size_t size) {
    XXH3_64bits_update((XXH3_state_t*)state, buf, size);
}

void RAWSTD_XXH3_FN(updatev)(
    void* state, const struct iovec* iov, unsigned int niov
) {
    XXH3_state_t* s = (XXH3_state_t*)state;
    for (unsigned int i = 0; i < niov; ++i) {
        XXH3_64bits_update(s, iov[i].iov_base, iov[i].iov_len);
    }
}

uint64_t RAWSTD_XXH3_FN(digest)(const void* state) {
    return XXH3_64bits_digest((const XXH3_state_t*)state);
}
