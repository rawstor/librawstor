#ifndef RAWSTD_ZERO_H
#define RAWSTD_ZERO_H

#include <sys/uio.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Short-circuit 3-byte probe (QEMU buffer_is_zero_sample3 pattern).
 * Keep short-circuit branches (do not combine with bitwise OR) so the common
 * non-zero path avoids pulling extra cache lines.
 */
static inline bool rawstd_buffer_is_zero_sample3(const uint8_t* p, size_t len) {
    return p[0] == 0 && p[len - 1] == 0 && p[len / 2] == 0;
}

bool rawstd_buffer_is_zero_ge256(const void* buf, size_t len);
bool rawstd_buffer_is_zero_lt256(const void* buf, size_t len);
bool rawstd_buffer_is_zero_ool(const void* buf, size_t len);

static inline bool rawstd_buffer_is_zero(const void* buf, size_t len) {
    if (len == 0) {
        return true;
    }
    if (!rawstd_buffer_is_zero_sample3((const uint8_t*)buf, len)) {
        return false;
    }
    if (len >= 256) {
        return rawstd_buffer_is_zero_ge256(buf, len);
    }
    return rawstd_buffer_is_zero_lt256(buf, len);
}

static inline bool
rawstd_iov_is_zero(const struct iovec* iov, unsigned int niov, size_t size) {
    size_t remaining = size;
    for (unsigned int i = 0; i < niov && remaining > 0; ++i) {
        size_t take = iov[i].iov_len < remaining ? iov[i].iov_len : remaining;
        if (take == 0) {
            continue;
        }
        if (!rawstd_buffer_is_zero(iov[i].iov_base, take)) {
            return false;
        }
        remaining -= take;
    }
    return remaining == 0;
}

#ifdef __cplusplus
}
#endif

#endif // RAWSTD_ZERO_H
