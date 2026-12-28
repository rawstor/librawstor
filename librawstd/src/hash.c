#include "rawstd/hash.h"

#include "config.h"

#ifdef RAWSTOR_WITH_LIBXXHASH
#include <xxhash.h>
#endif

#include <sys/uio.h>

#include <assert.h>
#include <errno.h>
#include <stdint.h>

uint64_t rawstd_hash_scalar(const void* buf, size_t length) {
#ifdef RAWSTOR_WITH_LIBXXHASH
    return XXH3_64bits(buf, length);
#else
    (void)(buf);
    (void)(length);
    return 0;
#endif
}

uint64_t rawstd_hash_stable(const void* buf, size_t length) {
    const unsigned char* p = (const unsigned char*)buf;
    uint64_t hash = 14695981039346656037ull;
    for (size_t i = 0; i < length; ++i) {
        hash ^= p[i];
        hash *= 1099511628211ull;
    }
    hash ^= hash >> 33;
    hash *= 0xff51afd7ed558ccdull;
    hash ^= hash >> 33;
    hash *= 0xc4ceb9fe1a85ec53ull;
    hash ^= hash >> 33;
    return hash;
}

int rawstd_hash_vector(
    const struct iovec* iov, unsigned int niov, uint64_t* hash
) {
#ifdef RAWSTOR_WITH_LIBXXHASH
    int ret;

    // Allocate a state struct. Do not just use malloc() or new.
    XXH3_state_t* state = XXH3_createState();
    if (state == NULL) {
        ret = -ENOMEM;
        goto err_state;
    }
    // Reset the state to start a new hashing session.
    XXH3_64bits_reset(state);

    for (unsigned int i = 0; i < niov; ++i) {
        XXH3_64bits_update(state, iov[i].iov_base, iov[i].iov_len);
    }

    // Retrieve the finalized hash. This will not change the state.
    XXH64_hash_t result = XXH3_64bits_digest(state);
    // Free the state. Do not use free().
    XXH3_freeState(state);
    *hash = result;

    return 0;

err_state:
    return ret;

#else
    (void)(iov);
    (void)(niov);

    *hash = 0;

    return 0;
#endif
}

RawstdHashState* rawstd_hash_create(void) {
#ifdef RAWSTOR_WITH_LIBXXHASH
    XXH3_state_t* state = XXH3_createState();
    if (state == NULL) {
        return NULL;
    }
    XXH3_64bits_reset(state);
    return (RawstdHashState*)state;
#else
    static int dummy;
    return (RawstdHashState*)&dummy;
#endif
}

void rawstd_hash_delete(RawstdHashState* state) {
#ifdef RAWSTOR_WITH_LIBXXHASH
    if (state != NULL) {
        XXH3_freeState((XXH3_state_t*)state);
    }
#else
    (void)state;
#endif
}

void rawstd_hash_update(RawstdHashState* state, const void* buf, size_t size) {
#ifdef RAWSTOR_WITH_LIBXXHASH
    XXH3_64bits_update((XXH3_state_t*)state, buf, size);
#else
    (void)state;
    (void)buf;
    (void)size;
#endif
}

void rawstd_hash_updatev(
    RawstdHashState* state, const struct iovec* iov, unsigned int niov
) {
#ifdef RAWSTOR_WITH_LIBXXHASH
    for (unsigned int i = 0; i < niov; ++i) {
        rawstd_hash_update(state, iov[i].iov_base, iov[i].iov_len);
    }
#else
    (void)state;
    (void)iov;
    (void)niov;
#endif
}

uint64_t rawstd_hash_digest(const RawstdHashState* state) {
#ifdef RAWSTOR_WITH_LIBXXHASH
    return XXH3_64bits_digest((const XXH3_state_t*)state);
#else
    (void)state;
    return 0;
#endif
}
