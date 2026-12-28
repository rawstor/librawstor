#include "rawstd/hash.h"

#include "config.h"
#include "hash_simd.h"

#ifdef RAWSTOR_WITH_LIBXXHASH
#define XXH_INLINE_ALL
#include <xxhash.h>
#endif

#include <sys/uio.h>

#include <assert.h>
#include <errno.h>
#include <stdint.h>

#if defined(RAWSTOR_WITH_LIBXXHASH) &&                                         \
    (defined(RAWSTD_WITH_XXHASH_AVX2) || defined(RAWSTD_WITH_XXHASH_AVX512))
enum {
    RAWSTD_XXH3_UNINIT = 0,
    RAWSTD_XXH3_SCALAR = 1,
    RAWSTD_XXH3_AVX2 = 2,
    RAWSTD_XXH3_AVX512 = 3,
};

static int rawstd_xxh3_mode_cached = RAWSTD_XXH3_UNINIT;

static int rawstd_xxh3_detect_mode(void) {
    int mode = RAWSTD_XXH3_SCALAR;
    __builtin_cpu_init();
#ifdef RAWSTD_WITH_XXHASH_AVX512
    if (__builtin_cpu_supports("avx512f")) {
        mode = RAWSTD_XXH3_AVX512;
    } else
#endif
#ifdef RAWSTD_WITH_XXHASH_AVX2
        if (__builtin_cpu_supports("avx2")) {
        mode = RAWSTD_XXH3_AVX2;
    }
#endif
    __atomic_store_n(&rawstd_xxh3_mode_cached, mode, __ATOMIC_RELEASE);
    return mode;
}

static inline int rawstd_xxh3_mode(void) {
    int mode = __atomic_load_n(&rawstd_xxh3_mode_cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(mode == RAWSTD_XXH3_UNINIT, 0)) {
        return rawstd_xxh3_detect_mode();
    }
    return mode;
}
#endif

uint64_t rawstd_hash_scalar(const void* buf, size_t length) {
#ifdef RAWSTOR_WITH_LIBXXHASH
#if defined(RAWSTD_WITH_XXHASH_AVX2) || defined(RAWSTD_WITH_XXHASH_AVX512)
    switch (rawstd_xxh3_mode()) {
#ifdef RAWSTD_WITH_XXHASH_AVX512
    case RAWSTD_XXH3_AVX512:
        return rawstd_xxh3_avx512_scalar(buf, length);
#endif
#ifdef RAWSTD_WITH_XXHASH_AVX2
    case RAWSTD_XXH3_AVX2:
        return rawstd_xxh3_avx2_scalar(buf, length);
#endif
    default:
        break;
    }
#endif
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
#if defined(RAWSTD_WITH_XXHASH_AVX2) || defined(RAWSTD_WITH_XXHASH_AVX512)
    switch (rawstd_xxh3_mode()) {
#ifdef RAWSTD_WITH_XXHASH_AVX512
    case RAWSTD_XXH3_AVX512:
        *hash = rawstd_xxh3_avx512_vector(iov, niov);
        return 0;
#endif
#ifdef RAWSTD_WITH_XXHASH_AVX2
    case RAWSTD_XXH3_AVX2:
        *hash = rawstd_xxh3_avx2_vector(iov, niov);
        return 0;
#endif
    default:
        break;
    }
#endif
    if (niov == 0) {
        *hash = XXH3_64bits(NULL, 0);
        return 0;
    }
    if (niov == 1) {
        *hash = XXH3_64bits(iov[0].iov_base, iov[0].iov_len);
        return 0;
    }
    XXH3_state_t state;
    XXH3_INITSTATE(&state);
    XXH3_64bits_reset(&state);
    for (unsigned int i = 0; i < niov; ++i) {
        XXH3_64bits_update(&state, iov[i].iov_base, iov[i].iov_len);
    }
    *hash = XXH3_64bits_digest(&state);
    return 0;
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
#if defined(RAWSTD_WITH_XXHASH_AVX2) || defined(RAWSTD_WITH_XXHASH_AVX512)
    switch (rawstd_xxh3_mode()) {
#ifdef RAWSTD_WITH_XXHASH_AVX512
    case RAWSTD_XXH3_AVX512:
        rawstd_xxh3_avx512_update(state, buf, size);
        return;
#endif
#ifdef RAWSTD_WITH_XXHASH_AVX2
    case RAWSTD_XXH3_AVX2:
        rawstd_xxh3_avx2_update(state, buf, size);
        return;
#endif
    default:
        break;
    }
#endif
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
#if defined(RAWSTD_WITH_XXHASH_AVX2) || defined(RAWSTD_WITH_XXHASH_AVX512)
    switch (rawstd_xxh3_mode()) {
#ifdef RAWSTD_WITH_XXHASH_AVX512
    case RAWSTD_XXH3_AVX512:
        rawstd_xxh3_avx512_updatev(state, iov, niov);
        return;
#endif
#ifdef RAWSTD_WITH_XXHASH_AVX2
    case RAWSTD_XXH3_AVX2:
        rawstd_xxh3_avx2_updatev(state, iov, niov);
        return;
#endif
    default:
        break;
    }
#endif
    XXH3_state_t* s = (XXH3_state_t*)state;
    for (unsigned int i = 0; i < niov; ++i) {
        XXH3_64bits_update(s, iov[i].iov_base, iov[i].iov_len);
    }
#else
    (void)state;
    (void)iov;
    (void)niov;
#endif
}

uint64_t rawstd_hash_digest(const RawstdHashState* state) {
#ifdef RAWSTOR_WITH_LIBXXHASH
#if defined(RAWSTD_WITH_XXHASH_AVX2) || defined(RAWSTD_WITH_XXHASH_AVX512)
    switch (rawstd_xxh3_mode()) {
#ifdef RAWSTD_WITH_XXHASH_AVX512
    case RAWSTD_XXH3_AVX512:
        return rawstd_xxh3_avx512_digest(state);
#endif
#ifdef RAWSTD_WITH_XXHASH_AVX2
    case RAWSTD_XXH3_AVX2:
        return rawstd_xxh3_avx2_digest(state);
#endif
    default:
        break;
    }
#endif
    return XXH3_64bits_digest((const XXH3_state_t*)state);
#else
    (void)state;
    return 0;
#endif
}
