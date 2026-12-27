#include <rawstd/zero.h>

#include <cstdint>
#include <cstring>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#elif defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#endif

namespace {

inline uint64_t load_u64_unaligned(const uint8_t* p) noexcept {
    uint64_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint32_t load_u32_unaligned(const uint8_t* p) noexcept {
    uint32_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

bool buffer_is_zero_int_lt256(const void* buf, size_t len) noexcept {
    const auto* b = static_cast<const uint8_t*>(buf);
    if (len <= 3) {
        return true; // sample3 already verified all <= 3 bytes
    }
    if (len <= 8) {
        return (load_u32_unaligned(b) | load_u32_unaligned(b + len - 4)) == 0;
    }

    uint64_t t = load_u64_unaligned(b) | load_u64_unaligned(b + len - 8);
    const uintptr_t addr = reinterpret_cast<uintptr_t>(b);
    const auto* p =
        reinterpret_cast<const uint8_t*>((addr + 8) & ~uintptr_t{7});
    const auto* e =
        reinterpret_cast<const uint8_t*>((addr + len - 1) & ~uintptr_t{7});
    while (p < e) {
        t |= load_u64_unaligned(p);
        p += 8;
    }
    return t == 0;
}

#if !defined(__x86_64__) && !defined(_M_X64) &&                                \
    !(defined(__aarch64__) && defined(__ARM_NEON))
bool buffer_is_zero_int_ge256(const void* buf, size_t len) noexcept {
    const auto* b = static_cast<const uint8_t*>(buf);
    uint64_t t = load_u64_unaligned(b) | load_u64_unaligned(b + len - 8);
    const uintptr_t addr = reinterpret_cast<uintptr_t>(b);
    const auto* p =
        reinterpret_cast<const uint8_t*>((addr + 8) & ~uintptr_t{7});
    const auto* e =
        reinterpret_cast<const uint8_t*>((addr + len - 1) & ~uintptr_t{7});

    t |= load_u64_unaligned(e - 56) | load_u64_unaligned(e - 48) |
         load_u64_unaligned(e - 40) | load_u64_unaligned(e - 32) |
         load_u64_unaligned(e - 24) | load_u64_unaligned(e - 16) |
         load_u64_unaligned(e - 8);

    do {
        if (t != 0) {
            return false;
        }
        t = load_u64_unaligned(p) | load_u64_unaligned(p + 8) |
            load_u64_unaligned(p + 16) | load_u64_unaligned(p + 24) |
            load_u64_unaligned(p + 32) | load_u64_unaligned(p + 40) |
            load_u64_unaligned(p + 48) | load_u64_unaligned(p + 56);
        p += 64;
    } while (p < e - 56);

    return t == 0;
}
#endif

#if defined(__x86_64__) || defined(_M_X64)

#define RAWSTD_SSE_REASSOC_BARRIER(vec0, vec1) asm("" : "+x"(vec0), "+x"(vec1))

__attribute__((target("sse2"))) bool
buffer_zero_sse2(const void* buf, size_t len) noexcept {
    const auto* b = static_cast<const uint8_t*>(buf);
    __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(b));
    __m128i w = _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + len - 16));
    const uintptr_t addr = reinterpret_cast<uintptr_t>(b);
    const auto* p =
        reinterpret_cast<const __m128i*>((addr + 16) & ~uintptr_t{15});
    const auto* e =
        reinterpret_cast<const __m128i*>((addr + len - 1) & ~uintptr_t{15});
    const __m128i zero = _mm_setzero_si128();

    v = _mm_or_si128(v, _mm_load_si128(&e[-1]));
    w = _mm_or_si128(w, _mm_load_si128(&e[-2]));
    RAWSTD_SSE_REASSOC_BARRIER(v, w);
    v = _mm_or_si128(v, _mm_load_si128(&e[-3]));
    w = _mm_or_si128(w, _mm_load_si128(&e[-4]));
    RAWSTD_SSE_REASSOC_BARRIER(v, w);
    v = _mm_or_si128(v, _mm_load_si128(&e[-5]));
    w = _mm_or_si128(w, _mm_load_si128(&e[-6]));
    RAWSTD_SSE_REASSOC_BARRIER(v, w);
    v = _mm_or_si128(v, _mm_load_si128(&e[-7]));
    v = _mm_or_si128(v, w);

    do {
        if (__builtin_expect(
                _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero)) != 0xFFFF, 0
            )) {
            return false;
        }
        v = _mm_load_si128(&p[0]);
        w = _mm_load_si128(&p[1]);
        RAWSTD_SSE_REASSOC_BARRIER(v, w);
        v = _mm_or_si128(v, _mm_load_si128(&p[2]));
        w = _mm_or_si128(w, _mm_load_si128(&p[3]));
        RAWSTD_SSE_REASSOC_BARRIER(v, w);
        v = _mm_or_si128(v, _mm_load_si128(&p[4]));
        w = _mm_or_si128(w, _mm_load_si128(&p[5]));
        RAWSTD_SSE_REASSOC_BARRIER(v, w);
        v = _mm_or_si128(v, _mm_load_si128(&p[6]));
        w = _mm_or_si128(w, _mm_load_si128(&p[7]));
        RAWSTD_SSE_REASSOC_BARRIER(v, w);
        v = _mm_or_si128(v, w);
        p += 8;
    } while (p < e - 7);

    return _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero)) == 0xFFFF;
}

__attribute__((target("avx2"))) bool
buffer_zero_avx2(const void* buf, size_t len) noexcept {
    const auto* b = static_cast<const uint8_t*>(buf);
    __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b));
    __m256i w =
        _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b + len - 32));
    const uintptr_t addr = reinterpret_cast<uintptr_t>(b);
    const auto* p =
        reinterpret_cast<const __m256i*>((addr + 32) & ~uintptr_t{31});
    const auto* e =
        reinterpret_cast<const __m256i*>((addr + len - 1) & ~uintptr_t{31});
    const __m256i zero = _mm256_setzero_si256();

    v = _mm256_or_si256(v, _mm256_load_si256(&e[-1]));
    w = _mm256_or_si256(w, _mm256_load_si256(&e[-2]));
    RAWSTD_SSE_REASSOC_BARRIER(v, w);
    v = _mm256_or_si256(v, _mm256_load_si256(&e[-3]));
    w = _mm256_or_si256(w, _mm256_load_si256(&e[-4]));
    RAWSTD_SSE_REASSOC_BARRIER(v, w);
    v = _mm256_or_si256(v, _mm256_load_si256(&e[-5]));
    w = _mm256_or_si256(w, _mm256_load_si256(&e[-6]));
    RAWSTD_SSE_REASSOC_BARRIER(v, w);
    v = _mm256_or_si256(v, _mm256_load_si256(&e[-7]));
    v = _mm256_or_si256(v, w);

    for (; p < e - 7; p += 8) {
        if (__builtin_expect(
                static_cast<uint32_t>(
                    _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, zero))
                ) != 0xFFFFFFFFu,
                0
            )) {
            return false;
        }
        v = _mm256_load_si256(&p[0]);
        w = _mm256_load_si256(&p[1]);
        RAWSTD_SSE_REASSOC_BARRIER(v, w);
        v = _mm256_or_si256(v, _mm256_load_si256(&p[2]));
        w = _mm256_or_si256(w, _mm256_load_si256(&p[3]));
        RAWSTD_SSE_REASSOC_BARRIER(v, w);
        v = _mm256_or_si256(v, _mm256_load_si256(&p[4]));
        w = _mm256_or_si256(w, _mm256_load_si256(&p[5]));
        RAWSTD_SSE_REASSOC_BARRIER(v, w);
        v = _mm256_or_si256(v, _mm256_load_si256(&p[6]));
        w = _mm256_or_si256(w, _mm256_load_si256(&p[7]));
        RAWSTD_SSE_REASSOC_BARRIER(v, w);
        v = _mm256_or_si256(v, w);
    }

    return static_cast<uint32_t>(
               _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, zero))
           ) == 0xFFFFFFFFu;
}

using AccelFn = bool (*)(const void*, size_t) noexcept;

AccelFn select_accel() noexcept {
    __builtin_cpu_init();
    if (__builtin_cpu_supports("avx2")) {
        return buffer_zero_avx2;
    }
    return buffer_zero_sse2;
}

#elif defined(__aarch64__) && defined(__ARM_NEON)

#define RAWSTD_NEON_REASSOC_BARRIER(vec0, vec1) asm("" : "+w"(vec0), "+w"(vec1))

bool buffer_zero_neon(const void* buf, size_t len) noexcept {
    const auto* b = static_cast<const uint8_t*>(buf);
    uint32x4_t t0 = vorrq_u32(
        vreinterpretq_u32_u8(vld1q_u8(b)),
        vreinterpretq_u32_u8(vld1q_u8(b + len - 16))
    );
    const uintptr_t addr = reinterpret_cast<uintptr_t>(b);
    const auto* p =
        reinterpret_cast<const uint32x4_t*>((addr + 16) & ~uintptr_t{15});
    const auto* e =
        reinterpret_cast<const uint32x4_t*>((addr + len - 1) & ~uintptr_t{15});

    uint32x4_t t1 = vorrq_u32(e[-7], e[-6]);
    uint32x4_t t2 = vorrq_u32(e[-5], e[-4]);
    uint32x4_t t3 = vorrq_u32(e[-3], e[-2]);
    t0 = vorrq_u32(t0, e[-1]);
    RAWSTD_NEON_REASSOC_BARRIER(t0, t1);
    RAWSTD_NEON_REASSOC_BARRIER(t2, t3);
    t0 = vorrq_u32(t0, t1);
    t2 = vorrq_u32(t2, t3);
    RAWSTD_NEON_REASSOC_BARRIER(t0, t2);
    t0 = vorrq_u32(t0, t2);

    do {
        if (__builtin_expect(vmaxvq_u32(t0) != 0, 0)) {
            return false;
        }
        t0 = vorrq_u32(p[0], p[1]);
        t1 = vorrq_u32(p[2], p[3]);
        t2 = vorrq_u32(p[4], p[5]);
        t3 = vorrq_u32(p[6], p[7]);
        RAWSTD_NEON_REASSOC_BARRIER(t0, t1);
        RAWSTD_NEON_REASSOC_BARRIER(t2, t3);
        t0 = vorrq_u32(t0, t1);
        t2 = vorrq_u32(t2, t3);
        RAWSTD_NEON_REASSOC_BARRIER(t0, t2);
        t0 = vorrq_u32(t0, t2);
        p += 8;
    } while (p < e - 7);

    return vmaxvq_u32(t0) == 0;
}

using AccelFn = bool (*)(const void*, size_t) noexcept;

AccelFn select_accel() noexcept {
    return buffer_zero_neon;
}

#else

using AccelFn = bool (*)(const void*, size_t) noexcept;

AccelFn select_accel() noexcept {
    return buffer_is_zero_int_ge256;
}

#endif

} // namespace

extern "C" {

bool rawstd_buffer_is_zero_ge256(const void* buf, size_t len) {
    static const AccelFn accel = select_accel();
    return accel(buf, len);
}

bool rawstd_buffer_is_zero_lt256(const void* buf, size_t len) {
    return buffer_is_zero_int_lt256(buf, len);
}

bool rawstd_buffer_is_zero_ool(const void* buf, size_t len) {
    if (len == 0) {
        return true;
    }
    if (!rawstd_buffer_is_zero_sample3(static_cast<const uint8_t*>(buf), len)) {
        return false;
    }
    if (len >= 256) {
        return rawstd_buffer_is_zero_ge256(buf, len);
    }
    return buffer_is_zero_int_lt256(buf, len);
}

} // extern "C"
