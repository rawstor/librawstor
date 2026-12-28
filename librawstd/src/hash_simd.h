#ifndef RAWSTD_HASH_SIMD_H
#define RAWSTD_HASH_SIMD_H

#include "config.h"

#include <sys/uio.h>

#include <stddef.h>
#include <stdint.h>

#ifdef RAWSTD_WITH_XXHASH_AVX2
uint64_t rawstd_xxh3_avx2_scalar(const void* buf, size_t length);
uint64_t rawstd_xxh3_avx2_vector(const struct iovec* iov, unsigned int niov);
void rawstd_xxh3_avx2_update(void* state, const void* buf, size_t size);
void rawstd_xxh3_avx2_updatev(
    void* state, const struct iovec* iov, unsigned int niov
);
uint64_t rawstd_xxh3_avx2_digest(const void* state);
#endif

#ifdef RAWSTD_WITH_XXHASH_AVX512
uint64_t rawstd_xxh3_avx512_scalar(const void* buf, size_t length);
uint64_t rawstd_xxh3_avx512_vector(const struct iovec* iov, unsigned int niov);
void rawstd_xxh3_avx512_update(void* state, const void* buf, size_t size);
void rawstd_xxh3_avx512_updatev(
    void* state, const struct iovec* iov, unsigned int niov
);
uint64_t rawstd_xxh3_avx512_digest(const void* state);
#endif

#endif // RAWSTD_HASH_SIMD_H
