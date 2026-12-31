#include <rawstd/erasure_code.hpp>

#include <array>
#include <cstring>
#include <stdexcept>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define RAWSTD_X86_64 1
#endif

namespace rawstd {

namespace {

struct GfTables {
    std::array<uint8_t, 512> exp{};
    std::array<uint8_t, 256> log{};
    // Precomputed 256 x 256 multiplication table (64 KiB)
    std::array<std::array<uint8_t, 256>, 256> mul{};
    // Precomputed 16-byte split nibble tables for SIMD vpshufb (8 KiB total,
    // fits in L1d cache!)
    alignas(32) std::array<std::array<uint8_t, 16>, 256> lo_tbl{};
    alignas(32) std::array<std::array<uint8_t, 16>, 256> hi_tbl{};

    GfTables() {
        uint16_t x = 1;
        for (int i = 0; i < 255; ++i) {
            exp[i] = static_cast<uint8_t>(x);
            log[x] = static_cast<uint8_t>(i);
            x <<= 1;
            if (x & 0x100u)
                x ^= 0x11du;
        }
        for (int i = 255; i < 512; ++i)
            exp[i] = exp[i - 255];

        for (int a = 1; a < 256; ++a) {
            for (int b = 1; b < 256; ++b) {
                mul[a][b] = exp[static_cast<int>(log[a]) + log[b]];
            }
            for (int nib = 0; nib < 16; ++nib) {
                lo_tbl[a][nib] = mul[a][nib];
                hi_tbl[a][nib] = mul[a][nib << 4];
            }
        }
    }
};

const GfTables& gf() {
    static const GfTables tables;
    return tables;
}

inline uint8_t gf_mul(uint8_t a, uint8_t b) noexcept {
    return gf().mul[a][b];
}

inline uint8_t gf_inv(uint8_t a) noexcept {
    if (a == 0)
        return 0;
    const auto& t = gf();
    return t.exp[255 - t.log[a]];
}

#ifdef RAWSTD_X86_64
bool cpu_has_avx2() noexcept {
    static const bool supported = []() {
        __builtin_cpu_init();
        return __builtin_cpu_supports("avx2") != 0;
    }();
    return supported;
}

__attribute__((target("avx2"))) void
xor_buf_avx2(uint8_t* dst, const uint8_t* src, size_t len) noexcept {
    size_t i = 0;
    for (; i + 64 <= len; i += 64) {
        __m256i d0 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        __m256i s0 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        __m256i d1 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i + 32));
        __m256i s1 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i + 32));
        _mm256_storeu_si256(
            reinterpret_cast<__m256i*>(dst + i), _mm256_xor_si256(d0, s0)
        );
        _mm256_storeu_si256(
            reinterpret_cast<__m256i*>(dst + i + 32), _mm256_xor_si256(d1, s1)
        );
    }
    for (; i + 32 <= len; i += 32) {
        __m256i d0 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        __m256i s0 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        _mm256_storeu_si256(
            reinterpret_cast<__m256i*>(dst + i), _mm256_xor_si256(d0, s0)
        );
    }
    for (; i < len; ++i)
        dst[i] ^= src[i];
}

__attribute__((target("avx2"))) void gf_mul_buf_avx2(
    uint8_t* dst, const uint8_t* src, const uint8_t* lo, const uint8_t* hi,
    size_t len
) noexcept {
    const __m128i lo128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(lo));
    const __m128i hi128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(hi));
    const __m256i lo256 = _mm256_broadcastsi128_si256(lo128);
    const __m256i hi256 = _mm256_broadcastsi128_si256(hi128);
    const __m256i mask0f = _mm256_set1_epi8(0x0f);

    size_t i = 0;
    for (; i + 64 <= len; i += 64) {
        __m256i v0 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        __m256i v1 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i + 32));
        __m256i l0 = _mm256_and_si256(v0, mask0f);
        __m256i h0 = _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask0f);
        __m256i l1 = _mm256_and_si256(v1, mask0f);
        __m256i h1 = _mm256_and_si256(_mm256_srli_epi16(v1, 4), mask0f);
        __m256i r0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(lo256, l0), _mm256_shuffle_epi8(hi256, h0)
        );
        __m256i r1 = _mm256_xor_si256(
            _mm256_shuffle_epi8(lo256, l1), _mm256_shuffle_epi8(hi256, h1)
        );
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i), r0);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i + 32), r1);
    }
    for (; i + 32 <= len; i += 32) {
        __m256i v0 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        __m256i l0 = _mm256_and_si256(v0, mask0f);
        __m256i h0 = _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask0f);
        __m256i r0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(lo256, l0), _mm256_shuffle_epi8(hi256, h0)
        );
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i), r0);
    }
    for (; i < len; ++i) {
        uint8_t x = src[i];
        dst[i] = lo[x & 0x0fu] ^ hi[x >> 4];
    }
}

__attribute__((target("avx2"))) void gf_mul_xor_avx2(
    uint8_t* dst, const uint8_t* src, const uint8_t* lo, const uint8_t* hi,
    size_t len
) noexcept {
    const __m128i lo128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(lo));
    const __m128i hi128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(hi));
    const __m256i lo256 = _mm256_broadcastsi128_si256(lo128);
    const __m256i hi256 = _mm256_broadcastsi128_si256(hi128);
    const __m256i mask0f = _mm256_set1_epi8(0x0f);

    size_t i = 0;
    for (; i + 64 <= len; i += 64) {
        __m256i v0 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        __m256i v1 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i + 32));
        __m256i d0 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        __m256i d1 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i + 32));
        __m256i l0 = _mm256_and_si256(v0, mask0f);
        __m256i h0 = _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask0f);
        __m256i l1 = _mm256_and_si256(v1, mask0f);
        __m256i h1 = _mm256_and_si256(_mm256_srli_epi16(v1, 4), mask0f);
        __m256i r0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(lo256, l0), _mm256_shuffle_epi8(hi256, h0)
        );
        __m256i r1 = _mm256_xor_si256(
            _mm256_shuffle_epi8(lo256, l1), _mm256_shuffle_epi8(hi256, h1)
        );
        _mm256_storeu_si256(
            reinterpret_cast<__m256i*>(dst + i), _mm256_xor_si256(d0, r0)
        );
        _mm256_storeu_si256(
            reinterpret_cast<__m256i*>(dst + i + 32), _mm256_xor_si256(d1, r1)
        );
    }
    for (; i + 32 <= len; i += 32) {
        __m256i v0 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        __m256i d0 =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(dst + i));
        __m256i l0 = _mm256_and_si256(v0, mask0f);
        __m256i h0 = _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask0f);
        __m256i r0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(lo256, l0), _mm256_shuffle_epi8(hi256, h0)
        );
        _mm256_storeu_si256(
            reinterpret_cast<__m256i*>(dst + i), _mm256_xor_si256(d0, r0)
        );
    }
    for (; i < len; ++i) {
        uint8_t x = src[i];
        dst[i] ^= lo[x & 0x0fu] ^ hi[x >> 4];
    }
}

// Fused zero-allocation delta + m-parity multiply in a single pass!
__attribute__((target("avx2"))) void encode_delta_avx2(
    const uint8_t* old_buf, const uint8_t* new_buf, uint8_t m,
    const uint8_t* coeffs, uint8_t* const* parity_delta_ptrs, size_t len
) noexcept {
    const auto& t = gf();
    const __m256i mask0f = _mm256_set1_epi8(0x0f);
    __m256i lo256[4];
    __m256i hi256[4];
    for (uint8_t p = 0; p < m; ++p) {
        uint8_t c = coeffs[p];
        if (c == 1) {
            continue;
        }
        lo256[p] = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            reinterpret_cast<const __m128i*>(t.lo_tbl[c].data())
        ));
        hi256[p] = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            reinterpret_cast<const __m128i*>(t.hi_tbl[c].data())
        ));
    }

    size_t i = 0;
    for (; i + 32 <= len; i += 32) {
        __m256i dv = _mm256_xor_si256(
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(old_buf + i)),
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(new_buf + i))
        );
        __m256i lv = _mm256_and_si256(dv, mask0f);
        __m256i hv = _mm256_and_si256(_mm256_srli_epi16(dv, 4), mask0f);
        for (uint8_t p = 0; p < m; ++p) {
            __m256i r = (coeffs[p] == 1)
                            ? dv
                            : _mm256_xor_si256(
                                  _mm256_shuffle_epi8(lo256[p], lv),
                                  _mm256_shuffle_epi8(hi256[p], hv)
                              );
            _mm256_storeu_si256(
                reinterpret_cast<__m256i*>(parity_delta_ptrs[p] + i), r
            );
        }
    }
    for (; i < len; ++i) {
        uint8_t d = old_buf[i] ^ new_buf[i];
        for (uint8_t p = 0; p < m; ++p) {
            parity_delta_ptrs[p][i] =
                (coeffs[p] == 1) ? d : t.mul[coeffs[p]][d];
        }
    }
}
// Fused single-pass AVX2 encoder for m == 2 (e.g. 4+2, 5+2, 8+2, 10+2):
// row 0 (P) has all-1 coefficients so P is pure XOR while Q uses vpshufb
// split-nibble GF(2^8) multiplication. Reads each data buffer once and
// accumulates both parity buffers in YMM registers before writing once.
__attribute__((target("avx2"))) void encode_full_m2_xor_p0_avx2(
    uint8_t k, const uint8_t* const* data_ptrs, uint8_t* p0_out,
    uint8_t* p1_out, const uint8_t* c1, size_t len
) noexcept {
    const auto& t = gf();
    const __m256i mask0f = _mm256_set1_epi8(0x0f);
    __m256i lo1[16], hi1[16];
    for (uint8_t d = 0; d < k; ++d) {
        lo1[d] = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            reinterpret_cast<const __m128i*>(t.lo_tbl[c1[d]].data())
        ));
        hi1[d] = _mm256_broadcastsi128_si256(_mm_loadu_si128(
            reinterpret_cast<const __m128i*>(t.hi_tbl[c1[d]].data())
        ));
    }

    size_t i = 0;
    for (; i + 64 <= len; i += 64) {
        __m256i v0 = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(data_ptrs[0] + i)
        );
        __m256i v1 = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(data_ptrs[0] + i + 32)
        );
        __m256i a0 = v0;
        __m256i a1 = v1;
        __m256i l0 = _mm256_and_si256(v0, mask0f);
        __m256i h0 = _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask0f);
        __m256i l1 = _mm256_and_si256(v1, mask0f);
        __m256i h1 = _mm256_and_si256(_mm256_srli_epi16(v1, 4), mask0f);
        __m256i b0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(lo1[0], l0), _mm256_shuffle_epi8(hi1[0], h0)
        );
        __m256i b1 = _mm256_xor_si256(
            _mm256_shuffle_epi8(lo1[0], l1), _mm256_shuffle_epi8(hi1[0], h1)
        );
        for (uint8_t d = 1; d < k; ++d) {
            v0 = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(data_ptrs[d] + i)
            );
            v1 = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(data_ptrs[d] + i + 32)
            );
            a0 = _mm256_xor_si256(a0, v0);
            a1 = _mm256_xor_si256(a1, v1);
            l0 = _mm256_and_si256(v0, mask0f);
            h0 = _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask0f);
            l1 = _mm256_and_si256(v1, mask0f);
            h1 = _mm256_and_si256(_mm256_srli_epi16(v1, 4), mask0f);
            b0 = _mm256_xor_si256(
                b0, _mm256_xor_si256(
                        _mm256_shuffle_epi8(lo1[d], l0),
                        _mm256_shuffle_epi8(hi1[d], h0)
                    )
            );
            b1 = _mm256_xor_si256(
                b1, _mm256_xor_si256(
                        _mm256_shuffle_epi8(lo1[d], l1),
                        _mm256_shuffle_epi8(hi1[d], h1)
                    )
            );
        }
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(p0_out + i), a0);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(p0_out + i + 32), a1);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(p1_out + i), b0);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(p1_out + i + 32), b1);
    }
    for (; i + 32 <= len; i += 32) {
        __m256i v0 = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(data_ptrs[0] + i)
        );
        __m256i a0 = v0;
        __m256i l0 = _mm256_and_si256(v0, mask0f);
        __m256i h0 = _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask0f);
        __m256i b0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(lo1[0], l0), _mm256_shuffle_epi8(hi1[0], h0)
        );
        for (uint8_t d = 1; d < k; ++d) {
            v0 = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(data_ptrs[d] + i)
            );
            a0 = _mm256_xor_si256(a0, v0);
            l0 = _mm256_and_si256(v0, mask0f);
            h0 = _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask0f);
            b0 = _mm256_xor_si256(
                b0, _mm256_xor_si256(
                        _mm256_shuffle_epi8(lo1[d], l0),
                        _mm256_shuffle_epi8(hi1[d], h0)
                    )
            );
        }
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(p0_out + i), a0);
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(p1_out + i), b0);
    }
    for (; i < len; ++i) {
        uint8_t a = 0, b = 0;
        for (uint8_t d = 0; d < k; ++d) {
            uint8_t x = data_ptrs[d][i];
            a ^= x;
            b ^= t.mul[c1[d]][x];
        }
        p0_out[i] = a;
        p1_out[i] = b;
    }
}
#endif

} // namespace

CauchyRS::CauchyRS(uint8_t k, uint8_t m) : k_(k), m_(m) {
    if (k < 2 || m < 1 || static_cast<unsigned>(k) + m > 32)
        throw std::invalid_argument("invalid CauchyRS (k, m) parameters");
    parity_.resize(static_cast<size_t>(m) * k);
    // Systematic Cauchy matrix normalized so row 0 (P) is all-1s (pure XOR):
    //   G[p][d] = (k ^ d) / ((k + p) ^ d).
    // Scaling each column d by nonzero (k ^ d) preserves the MDS property
    // while avoiding GF multiplies for P on full-stripe and delta writes.
    for (uint8_t d = 0; d < k; ++d) {
        parity_[d] = 1;
    }
    for (uint8_t p = 1; p < m; ++p) {
        for (uint8_t d = 0; d < k; ++d) {
            uint8_t scale = static_cast<uint8_t>(k ^ d);
            uint8_t inv = gf_inv(static_cast<uint8_t>((k + p) ^ d));
            parity_[static_cast<size_t>(p) * k + d] = gf_mul(inv, scale);
        }
    }
}

void CauchyRS::gf_mul_buf(
    uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len
) {
    if (coeff == 0) {
        std::memset(dst, 0, len);
        return;
    }
    if (coeff == 1) {
        if (dst != src)
            std::memcpy(dst, src, len);
        return;
    }
#ifdef RAWSTD_X86_64
    if (cpu_has_avx2() && len >= 32) {
        const auto& t = gf();
        gf_mul_buf_avx2(
            dst, src, t.lo_tbl[coeff].data(), t.hi_tbl[coeff].data(), len
        );
        return;
    }
#endif
    const uint8_t* tbl = gf().mul[coeff].data();
    for (size_t i = 0; i < len; ++i) {
        dst[i] = tbl[src[i]];
    }
}

void CauchyRS::gf_mul_xor(
    uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len
) {
    if (coeff == 0)
        return;
    if (coeff == 1) {
#ifdef RAWSTD_X86_64
        if (cpu_has_avx2() && len >= 32) {
            xor_buf_avx2(dst, src, len);
            return;
        }
#endif
        size_t i = 0;
        for (; i + 8 <= len; i += 8) {
            uint64_t a, b;
            std::memcpy(&a, dst + i, 8);
            std::memcpy(&b, src + i, 8);
            a ^= b;
            std::memcpy(dst + i, &a, 8);
        }
        for (; i < len; ++i)
            dst[i] ^= src[i];
        return;
    }
#ifdef RAWSTD_X86_64
    if (cpu_has_avx2() && len >= 32) {
        const auto& t = gf();
        gf_mul_xor_avx2(
            dst, src, t.lo_tbl[coeff].data(), t.hi_tbl[coeff].data(), len
        );
        return;
    }
#endif
    const uint8_t* tbl = gf().mul[coeff].data();
    for (size_t i = 0; i < len; ++i) {
        dst[i] ^= tbl[src[i]];
    }
}

void CauchyRS::encode_full(
    const uint8_t* const* data_ptrs, uint8_t* const* parity_ptrs, size_t len
) const {
#ifdef RAWSTD_X86_64
    if (m_ == 2 && k_ <= 16 && cpu_has_avx2() && len >= 32) {
        encode_full_m2_xor_p0_avx2(
            k_, data_ptrs, parity_ptrs[0], parity_ptrs[1], parity_.data() + k_,
            len
        );
        return;
    }
#endif
    for (uint8_t p = 0; p < m_; ++p) {
        gf_mul_buf(parity_ptrs[p], data_ptrs[0], coeff(p, 0), len);
        for (uint8_t d = 1; d < k_; ++d) {
            gf_mul_xor(parity_ptrs[p], data_ptrs[d], coeff(p, d), len);
        }
    }
}

void CauchyRS::encode_delta(
    uint8_t data_idx, const uint8_t* old_buf, const uint8_t* new_buf,
    uint8_t* const* parity_delta_ptrs, size_t len
) const {
    if (data_idx >= k_)
        throw std::out_of_range("CauchyRS::encode_delta data_idx >= k");

#ifdef RAWSTD_X86_64
    if (old_buf && new_buf && m_ <= 4 && cpu_has_avx2() && len >= 32) {
        uint8_t coeffs[4];
        for (uint8_t p = 0; p < m_; ++p)
            coeffs[p] = coeff(p, data_idx);
        encode_delta_avx2(old_buf, new_buf, m_, coeffs, parity_delta_ptrs, len);
        return;
    }
#endif

    if (!old_buf && new_buf) {
        for (uint8_t p = 0; p < m_; ++p)
            gf_mul_buf(parity_delta_ptrs[p], new_buf, coeff(p, data_idx), len);
        return;
    }
    if (old_buf && !new_buf) {
        for (uint8_t p = 0; p < m_; ++p)
            gf_mul_buf(parity_delta_ptrs[p], old_buf, coeff(p, data_idx), len);
        return;
    }
    if (!old_buf && !new_buf) {
        for (uint8_t p = 0; p < m_; ++p)
            std::memset(parity_delta_ptrs[p], 0, len);
        return;
    }

    // Scalar fallback: stack buffer for common <= 16 KiB slices
    alignas(32) uint8_t stack_delta[16384];
    std::vector<uint8_t> heap_delta;
    uint8_t* dptr = stack_delta;
    if (len > sizeof(stack_delta)) {
        heap_delta.resize(len);
        dptr = heap_delta.data();
    }
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t a, b;
        std::memcpy(&a, old_buf + i, 8);
        std::memcpy(&b, new_buf + i, 8);
        a ^= b;
        std::memcpy(dptr + i, &a, 8);
    }
    for (; i < len; ++i)
        dptr[i] = old_buf[i] ^ new_buf[i];

    for (uint8_t p = 0; p < m_; ++p) {
        gf_mul_buf(parity_delta_ptrs[p], dptr, coeff(p, data_idx), len);
    }
}

bool CauchyRS::decode(
    const uint8_t* present_indices, const uint8_t* const* present_ptrs,
    const uint8_t* missing_indices, uint8_t* const* out_ptrs,
    uint8_t num_missing, size_t len
) const {
    if (num_missing == 0 || num_missing > m_)
        return false;

    const uint8_t total = n();
    std::vector<uint8_t> a(static_cast<size_t>(k_) * k_, 0);
    std::vector<uint8_t> inv(static_cast<size_t>(k_) * k_, 0);

    uint32_t seen_mask = 0;
    for (uint8_t r = 0; r < k_; ++r) {
        uint8_t idx = present_indices[r];
        if (idx >= total || (seen_mask & (1u << idx)))
            return false;
        seen_mask |= (1u << idx);
        inv[static_cast<size_t>(r) * k_ + r] = 1;
        if (idx < k_) {
            a[static_cast<size_t>(r) * k_ + idx] = 1;
        } else {
            uint8_t p = static_cast<uint8_t>(idx - k_);
            for (uint8_t c = 0; c < k_; ++c) {
                a[static_cast<size_t>(r) * k_ + c] = coeff(p, c);
            }
        }
    }

    // Gauss-Jordan over GF(2^8)
    for (uint8_t col = 0; col < k_; ++col) {
        uint8_t piv = col;
        while (piv < k_ && a[static_cast<size_t>(piv) * k_ + col] == 0)
            ++piv;
        if (piv == k_)
            return false;
        if (piv != col) {
            for (uint8_t c = 0; c < k_; ++c) {
                std::swap(
                    a[static_cast<size_t>(col) * k_ + c],
                    a[static_cast<size_t>(piv) * k_ + c]
                );
                std::swap(
                    inv[static_cast<size_t>(col) * k_ + c],
                    inv[static_cast<size_t>(piv) * k_ + c]
                );
            }
        }
        uint8_t inv_p = gf_inv(a[static_cast<size_t>(col) * k_ + col]);
        for (uint8_t c = 0; c < k_; ++c) {
            a[static_cast<size_t>(col) * k_ + c] =
                gf_mul(a[static_cast<size_t>(col) * k_ + c], inv_p);
            inv[static_cast<size_t>(col) * k_ + c] =
                gf_mul(inv[static_cast<size_t>(col) * k_ + c], inv_p);
        }
        for (uint8_t r = 0; r < k_; ++r) {
            if (r == col)
                continue;
            uint8_t factor = a[static_cast<size_t>(r) * k_ + col];
            if (factor == 0)
                continue;
            for (uint8_t c = 0; c < k_; ++c) {
                a[static_cast<size_t>(r) * k_ + c] ^=
                    gf_mul(factor, a[static_cast<size_t>(col) * k_ + c]);
                inv[static_cast<size_t>(r) * k_ + c] ^=
                    gf_mul(factor, inv[static_cast<size_t>(col) * k_ + c]);
            }
        }
    }

    std::vector<uint8_t> dec_row(k_);
    for (uint8_t mi = 0; mi < num_missing; ++mi) {
        uint8_t midx = missing_indices[mi];
        if (midx >= total)
            return false;
        if (midx < k_) {
            for (uint8_t c = 0; c < k_; ++c)
                dec_row[c] = inv[static_cast<size_t>(midx) * k_ + c];
        } else {
            uint8_t p = static_cast<uint8_t>(midx - k_);
            for (uint8_t c = 0; c < k_; ++c) {
                uint8_t sum = 0;
                for (uint8_t d = 0; d < k_; ++d) {
                    sum ^= gf_mul(
                        coeff(p, d), inv[static_cast<size_t>(d) * k_ + c]
                    );
                }
                dec_row[c] = sum;
            }
        }

        gf_mul_buf(out_ptrs[mi], present_ptrs[0], dec_row[0], len);
        for (uint8_t c = 1; c < k_; ++c) {
            gf_mul_xor(out_ptrs[mi], present_ptrs[c], dec_row[c], len);
        }
    }

    return true;
}

} // namespace rawstd
