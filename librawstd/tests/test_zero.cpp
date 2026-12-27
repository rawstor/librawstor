#include "rawstd/zero.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

namespace {

TEST(ZeroTest, lengths_and_alignments) {
    std::vector<uint8_t> backing(8192 + 64, 0);
    const size_t lengths[] = {0,   1,   2,   3,   4,   7,    8,    9,    15,
                              16,  31,  32,  63,  64,  127,  128,  255,  256,
                              257, 300, 511, 512, 513, 1024, 4096, 4097, 8192};
    for (size_t off :
         {size_t{0}, size_t{1}, size_t{7}, size_t{15}, size_t{16}, size_t{31},
          size_t{32}, size_t{63}}) {
        uint8_t* p = backing.data() + off;
        for (size_t len : lengths) {
            EXPECT_TRUE(rawstd_buffer_is_zero(p, len))
                << "off=" << off << " len=" << len;
            EXPECT_TRUE(rawstd_buffer_is_zero_ool(p, len))
                << "off=" << off << " len=" << len;
            if (len == 0) {
                continue;
            }
            std::vector<size_t> probes = {0, len - 1, len / 2};
            if (len > 2) {
                probes.push_back(1);
                probes.push_back(len - 2);
            }
            if (len > 32) {
                probes.push_back(15);
                probes.push_back(16);
                probes.push_back(31);
                probes.push_back(32);
                probes.push_back(len - 17);
                probes.push_back(len - 33);
            }
            if (len >= 256) {
                probes.push_back(127);
                probes.push_back(128);
                probes.push_back(255);
                probes.push_back(len - 129);
                probes.push_back(len - 256);
            }
            for (size_t pos : probes) {
                if (pos >= len) {
                    continue;
                }
                p[pos] = 0x01;
                EXPECT_FALSE(rawstd_buffer_is_zero(p, len))
                    << "off=" << off << " len=" << len << " pos=" << pos;
                EXPECT_FALSE(rawstd_buffer_is_zero_ool(p, len))
                    << "off=" << off << " len=" << len << " pos=" << pos;
                p[pos] = 0;
            }
        }
    }
}

TEST(ZeroTest, exhaustive_unaligned_512) {
    std::vector<uint8_t> backing(512 + 32, 0);
    uint8_t* p = backing.data() + 13;
    for (size_t pos = 0; pos < 512; ++pos) {
        p[pos] = 0x80;
        EXPECT_FALSE(rawstd_buffer_is_zero(p, 512)) << "pos=" << pos;
        p[pos] = 0;
    }
    EXPECT_TRUE(rawstd_buffer_is_zero(p, 512));
}

TEST(ZeroTest, iovec_zero_and_nonzero) {
    std::vector<uint8_t> a(4096, 0);
    std::vector<uint8_t> b(4096, 0);
    const iovec iov[] = {
        {.iov_base = a.data(), .iov_len = 0},
        {.iov_base = a.data(), .iov_len = a.size()},
        {.iov_base = b.data(), .iov_len = b.size()},
    };
    EXPECT_TRUE(rawstd_iov_is_zero(iov, 3, 8192));
    EXPECT_TRUE(rawstd_iov_is_zero(iov, 3, 0));

    // Non-zero byte beyond `size` is ignored.
    b[4095] = 0x55;
    EXPECT_TRUE(rawstd_iov_is_zero(iov, 3, 4096));
    EXPECT_FALSE(rawstd_iov_is_zero(iov, 3, 8192));

    b[4095] = 0;
    a[123] = 0x01;
    EXPECT_FALSE(rawstd_iov_is_zero(iov, 3, 8192));
}

} // namespace
