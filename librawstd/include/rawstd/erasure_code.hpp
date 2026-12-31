#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace rawstd {

// Deterministic Cauchy Reed-Solomon codec over GF(2^8) (poly 0x11d,
// matching ISA-L's gf_gen_cauchy1_matrix layout).
// Supports k >= 2, m >= 1, k + m <= 32.
class CauchyRS {
public:
    CauchyRS(uint8_t k, uint8_t m);

    uint8_t k() const noexcept { return k_; }
    uint8_t m() const noexcept { return m_; }
    uint8_t n() const noexcept { return static_cast<uint8_t>(k_ + m_); }

    // Cauchy coefficient g[p][d] for parity p in [0, m) and data d in [0, k).
    uint8_t coeff(uint8_t p, uint8_t d) const noexcept {
        return parity_[static_cast<size_t>(p) * k_ + d];
    }

    // Full-stripe encode: compute m parity buffers from k data buffers.
    void encode_full(
        const uint8_t* const* data_ptrs, uint8_t* const* parity_ptrs, size_t len
    ) const;

    // Partial-stripe delta encode: given old_buf and new_buf for data_idx,
    // computes parity_delta_ptrs[p] = g[p][data_idx] * (old_buf ^ new_buf)
    // for each p in [0, m). If old_buf == nullptr, treats old_buf as all zeros.
    // If new_buf == nullptr, treats new_buf as all zeros.
    void encode_delta(
        uint8_t data_idx, const uint8_t* old_buf, const uint8_t* new_buf,
        uint8_t* const* parity_delta_ptrs, size_t len
    ) const;

    // Reconstruct missing_indices (1..m shards in [0, k+m)) from any k
    // distinct present_indices in [0, k+m).
    // Returns false if arguments are invalid.
    bool decode(
        const uint8_t* present_indices, const uint8_t* const* present_ptrs,
        const uint8_t* missing_indices, uint8_t* const* out_ptrs,
        uint8_t num_missing, size_t len
    ) const;

    // Single-buffer GF(2^8) multiply-accumulate: dst[i] ^= coeff * src[i]
    static void
    gf_mul_xor(uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len);
    // Single-buffer GF(2^8) multiply: dst[i] = coeff * src[i]
    static void
    gf_mul_buf(uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len);

private:
    uint8_t k_ = 0;
    uint8_t m_ = 0;
    // Generator matrix G is (k + m) x k:
    // rows [0..k-1] = identity, rows [k..k+m-1] = parity_
    std::vector<uint8_t> parity_;
};

} // namespace rawstd
