#include <rawstd/erasure_code.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

using rawstd::CauchyRS;

void fill_pattern(std::vector<uint8_t>& buf, uint8_t seed) {
    for (size_t i = 0; i < buf.size(); ++i) {
        buf[i] =
            static_cast<uint8_t>((seed * 37u + i * 13u + (i >> 8)) & 0xFFu);
    }
}

TEST(ErasureCodeTest, InvalidParametersThrow) {
    EXPECT_THROW(CauchyRS(1, 2), std::invalid_argument);
    EXPECT_THROW(CauchyRS(4, 0), std::invalid_argument);
    EXPECT_THROW(CauchyRS(30, 3), std::invalid_argument);

    CauchyRS rs(4, 2);
    uint8_t dummy[32] = {};
    uint8_t* out[2] = {dummy, dummy};
    EXPECT_THROW(
        rs.encode_delta(4, dummy, dummy, out, sizeof(dummy)), std::out_of_range
    );
}

TEST(ErasureCodeTest, EncodeFullDeltaAndAllTwoLossDecodes) {
    constexpr size_t kBlockSize = 4096;
    for (auto [k, m] :
         std::vector<std::pair<uint8_t, uint8_t>>{{4, 2}, {5, 2}, {10, 2}}) {
        CauchyRS rs(k, m);
        for (uint8_t d = 0; d < k; ++d) {
            EXPECT_EQ(rs.coeff(0, d), 1u);
        }

        const uint8_t n = rs.n();
        std::vector<std::vector<uint8_t>> shards(
            n, std::vector<uint8_t>(kBlockSize)
        );
        for (uint8_t d = 0; d < k; ++d) {
            fill_pattern(shards[d], static_cast<uint8_t>(d + 1));
        }

        std::vector<const uint8_t*> dptrs(k);
        std::vector<uint8_t*> pptrs(m);
        for (uint8_t d = 0; d < k; ++d) {
            dptrs[d] = shards[d].data();
        }
        for (uint8_t p = 0; p < m; ++p) {
            pptrs[p] = shards[k + p].data();
        }

        rs.encode_full(dptrs.data(), pptrs.data(), kBlockSize);

        // Verify delta-RMW matches full re-encode.
        std::vector<uint8_t> new_d0(kBlockSize);
        fill_pattern(new_d0, 0x99);
        std::vector<std::vector<uint8_t>> deltas(
            m, std::vector<uint8_t>(kBlockSize)
        );
        std::vector<uint8_t*> del_ptrs(m);
        for (uint8_t p = 0; p < m; ++p) {
            del_ptrs[p] = deltas[p].data();
        }
        rs.encode_delta(
            0, shards[0].data(), new_d0.data(), del_ptrs.data(), kBlockSize
        );

        std::vector<std::vector<uint8_t>> delta_updated = shards;
        delta_updated[0] = new_d0;
        for (uint8_t p = 0; p < m; ++p) {
            for (size_t i = 0; i < kBlockSize; ++i) {
                delta_updated[k + p][i] ^= deltas[p][i];
            }
        }

        shards[0] = new_d0;
        rs.encode_full(dptrs.data(), pptrs.data(), kBlockSize);
        for (uint8_t s = 0; s < n; ++s) {
            EXPECT_EQ(shards[s], delta_updated[s]);
        }

        // Verify ALL 2-shard loss combinations reconstruct identically.
        for (uint8_t m1 = 0; m1 < n; ++m1) {
            for (uint8_t m2 = m1 + 1; m2 < n; ++m2) {
                std::vector<uint8_t> pres_idx;
                std::vector<const uint8_t*> pres_ptrs;
                for (uint8_t s = 0; s < n; ++s) {
                    if (s == m1 || s == m2) {
                        continue;
                    }
                    pres_idx.push_back(s);
                    pres_ptrs.push_back(shards[s].data());
                }
                uint8_t miss_idx[2] = {m1, m2};
                std::vector<uint8_t> out0(kBlockSize), out1(kBlockSize);
                uint8_t* out_ptrs[2] = {out0.data(), out1.data()};
                ASSERT_TRUE(rs.decode(
                    pres_idx.data(), pres_ptrs.data(), miss_idx, out_ptrs, 2,
                    kBlockSize
                ));
                EXPECT_EQ(out0, shards[m1]);
                EXPECT_EQ(out1, shards[m2]);
            }
        }
    }
}

TEST(ErasureCodeTest, UnalignedLengthsAndNullDeltaEndpoints) {
    CauchyRS rs(4, 3);
    for (size_t len :
         {size_t{1}, size_t{17}, size_t{31}, size_t{32}, size_t{63}, size_t{97},
          size_t{131}}) {
        std::vector<std::vector<uint8_t>> shards(6, std::vector<uint8_t>(len));
        for (uint8_t d = 0; d < 4; ++d) {
            fill_pattern(shards[d], static_cast<uint8_t>(d + 7));
        }
        const uint8_t* dptrs[4] = {
            shards[0].data(), shards[1].data(), shards[2].data(),
            shards[3].data()
        };
        uint8_t* pptrs[3] = {shards[4].data(), shards[5].data(), nullptr};
        std::vector<uint8_t> p2(len);
        pptrs[2] = p2.data();
        rs.encode_full(dptrs, pptrs, len);

        // Null old_buf treats old as zeros, null new_buf treats new as zeros.
        std::vector<uint8_t> zeros(len, 0);
        std::vector<std::vector<uint8_t>> d_null(3, std::vector<uint8_t>(len));
        std::vector<std::vector<uint8_t>> d_zero(3, std::vector<uint8_t>(len));
        uint8_t* dn_ptrs[3] = {
            d_null[0].data(), d_null[1].data(), d_null[2].data()
        };
        uint8_t* dz_ptrs[3] = {
            d_zero[0].data(), d_zero[1].data(), d_zero[2].data()
        };
        rs.encode_delta(2, nullptr, shards[2].data(), dn_ptrs, len);
        rs.encode_delta(2, zeros.data(), shards[2].data(), dz_ptrs, len);
        EXPECT_EQ(d_null, d_zero);

        rs.encode_delta(2, shards[2].data(), nullptr, dn_ptrs, len);
        rs.encode_delta(2, shards[2].data(), zeros.data(), dz_ptrs, len);
        EXPECT_EQ(d_null, d_zero);
    }
}

} // namespace
