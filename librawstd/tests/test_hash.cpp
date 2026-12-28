#include "rawstd/hash.h"

#include "config.h"

#ifdef RAWSTOR_WITH_LIBXXHASH
#include <xxhash.h>
#endif

#include <gtest/gtest.h>

#include <bit>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

TEST(HashTest, scalar) {
    const char* buf = "hello world";
    uint64_t hash = rawstd_hash_scalar(buf, strlen(buf));
#ifdef RAWSTOR_WITH_LIBXXHASH
    EXPECT_EQ(hash, 0xd447b1ea40e6988b);
#else
    EXPECT_EQ(hash, static_cast<uint64_t>(0));
#endif
}

TEST(HashTest, vector) {
    const char* s1 = "hello";
    const char* s2 = " ";
    const char* s3 = "world";
    const iovec iov[] = {
        {
            .iov_base = const_cast<char*>(s1),
            .iov_len = strlen(s1),
        },
        {
            .iov_base = const_cast<char*>(s2),
            .iov_len = strlen(s2),
        },
        {
            .iov_base = const_cast<char*>(s3),
            .iov_len = strlen(s3),
        }
    };
    uint64_t hash;
    int res = rawstd_hash_vector(iov, 3, &hash);
    EXPECT_EQ(res, 0);
#ifdef RAWSTOR_WITH_LIBXXHASH
    EXPECT_EQ(hash, 0xd447b1ea40e6988b);
#else
    EXPECT_EQ(hash, static_cast<uint64_t>(0));
#endif
}

TEST(HashTest, matches_reference_across_sizes_and_apis) {
    const size_t sizes[] = {
        0,   1,   3,    15,   16,    17,    128,    240,
        241, 256, 1024, 4096, 16384, 65536, 262144,
    };
    for (size_t sz : sizes) {
        std::vector<uint8_t> buf(sz);
        for (size_t i = 0; i < sz; ++i) {
            buf[i] = static_cast<uint8_t>((i * 131u + 17u) & 0xffu);
        }
        const void* ptr = sz > 0 ? buf.data() : nullptr;

        uint64_t scalar_h = rawstd_hash_scalar(ptr, sz);
#ifdef RAWSTOR_WITH_LIBXXHASH
        uint64_t ref_h = XXH3_64bits(ptr, sz);
        EXPECT_EQ(scalar_h, ref_h) << "size=" << sz;
#else
        EXPECT_EQ(scalar_h, 0u) << "size=" << sz;
#endif

        // Single-entry vector fast path.
        iovec single_iov{const_cast<void*>(ptr), sz};
        uint64_t single_h = 0;
        EXPECT_EQ(rawstd_hash_vector(&single_iov, 1, &single_h), 0);
        EXPECT_EQ(single_h, scalar_h) << "size=" << sz;

        // Multi-entry vector path (up to 16 uneven slices).
        std::vector<iovec> parts;
        if (sz == 0) {
            uint64_t empty_h = 0;
            EXPECT_EQ(rawstd_hash_vector(nullptr, 0, &empty_h), 0);
            EXPECT_EQ(empty_h, scalar_h);
        } else {
            size_t off = 0;
            size_t step = std::max<size_t>(1, sz / 16);
            while (off < sz) {
                size_t take = std::min(step, sz - off);
                parts.push_back({buf.data() + off, take});
                off += take;
                step = step + 7;
            }
            uint64_t vec_h = 0;
            EXPECT_EQ(
                rawstd_hash_vector(
                    parts.data(), static_cast<unsigned int>(parts.size()),
                    &vec_h
                ),
                0
            );
            EXPECT_EQ(vec_h, scalar_h) << "size=" << sz;

            // Streaming update + updatev + digest.
            RawstdHashState* st = rawstd_hash_create();
            ASSERT_NE(st, nullptr);
            rawstd_hash_updatev(
                st, parts.data(), static_cast<unsigned int>(parts.size())
            );
            EXPECT_EQ(rawstd_hash_digest(st), scalar_h) << "size=" << sz;
            rawstd_hash_delete(st);

            RawstdHashState* st2 = rawstd_hash_create();
            ASSERT_NE(st2, nullptr);
            for (const auto& iv : parts) {
                rawstd_hash_update(st2, iv.iov_base, iv.iov_len);
            }
            EXPECT_EQ(rawstd_hash_digest(st2), scalar_h) << "size=" << sz;
            rawstd_hash_delete(st2);
        }
    }
}

TEST(HashTest, stable) {
    const char* buf = "hello world";
    // The same value with or without libxxhash.
    EXPECT_EQ(rawstd_hash_stable(buf, strlen(buf)), 0x7c6d8c019b6ee5d5ull);
    EXPECT_EQ(rawstd_hash_stable(nullptr, 0), 0xefd01f60ba992926ull);
}

TEST(HashTest, stable_spreads_similar_keys) {
    // Keys differing in their last byte only, as consecutive ids do.
    constexpr unsigned keys = 4096;
    constexpr unsigned buckets = 16;
    unsigned counts[buckets] = {};
    double flipped = 0;
    uint64_t previous = 0;
    for (unsigned i = 0; i < keys; ++i) {
        unsigned char key[16] = {};
        key[14] = static_cast<unsigned char>(i >> 8);
        key[15] = static_cast<unsigned char>(i);
        uint64_t hash = rawstd_hash_stable(key, sizeof(key));
        ++counts[hash >> 60];
        if (i != 0) {
            flipped += std::popcount(hash ^ previous);
        }
        previous = hash;
    }
    for (unsigned count : counts) {
        EXPECT_GT(count, keys / buckets * 3 / 4);
        EXPECT_LT(count, keys / buckets * 5 / 4);
    }
    // About half of the bits change between neighbouring keys.
    double average = flipped / (keys - 1);
    EXPECT_GT(average, 28.0);
    EXPECT_LT(average, 36.0);
}

} // unnamed namespace
