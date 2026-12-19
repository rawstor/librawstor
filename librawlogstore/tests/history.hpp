#pragma once

#include <rawlogstore/store.hpp>

#include <algorithm>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <random>
#include <vector>

namespace {

unsigned history_seed = 0, history_step = 0;

[[noreturn]] void
test_assertion_failed(const char* expression, const char* file, int line) {
    if (history_seed)
        std::cerr << "history seed " << history_seed << " step " << history_step
                  << '\n';
    std::cerr << file << ':' << line << ": check failed: " << expression
              << '\n';
    std::abort();
}

} // namespace

#undef assert
#define assert(expression)                                                     \
    ((expression) ? static_cast<void>(0)                                       \
                  : test_assertion_failed(#expression, __FILE__, __LINE__))

namespace {
using namespace rawlog;

// Keep AU-based test scenarios readable while exercising the public byte API.
static bool write_aus(
    Store& store, uint32_t id, uint32_t lba, const void* data, uint16_t count
) {
    const uint64_t au = store.config().au_size;
    return store.write_bytes(id, lba * au, data, count * au);
}

std::vector<uint8_t>
make_pattern(uint32_t au_size, uint16_t len_aus, uint64_t seed) {
    std::vector<uint8_t> buf(static_cast<size_t>(len_aus) * au_size);
    uint64_t x = seed ^ 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < buf.size(); i += 8) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        uint64_t v = x * 0x2545F4914F6CDD1DULL;
        std::memcpy(buf.data() + i, &v, std::min<size_t>(8, buf.size() - i));
    }
    return buf;
}

struct CrashModel {
    using Block = std::vector<uint8_t>;
    using Image = std::vector<Block>;
    Image live;
    std::map<uint64_t, Image> snaps;
    // Only the last prepared value for each LBA matters at commit.
    std::map<uint64_t, std::map<uint32_t, Block>> pending_tx;

    void commit(uint64_t tx) {
        for (const auto& [lba, data] : pending_tx.at(tx))
            live[lba] = data;
        pending_tx.erase(tx);
    }
    Image second;

    bool matches(Store& store) const {
        (void)store.stats(); // Also check physical ownership in test builds.
        auto ids = store.list_objects();
        std::sort(ids.begin(), ids.end());
        const auto expected = second.empty() ? std::vector<uint32_t>{1}
                                             : std::vector<uint32_t>{1, 2};
        if (ids != expected ||
            (!second.empty() && !store.list_snapshots(2).empty()))
            return false;
        auto snapshots = store.list_snapshots(1);
        auto txs = store.list_pending_txs();
        std::sort(snapshots.begin(), snapshots.end());
        std::sort(txs.begin(), txs.end());
        auto same_keys = [](const auto& keys, const auto& map) {
            return std::equal(
                keys.begin(), keys.end(), map.begin(), map.end(),
                [](auto key, const auto& entry) { return key == entry.first; }
            );
        };
        if (!same_keys(snapshots, snaps) || !same_keys(txs, pending_tx))
            return false;
        Block got(4096);
        auto check = [&](uint32_t id, const Image& image, uint64_t gen) {
            for (uint32_t i = 0; i < image.size(); ++i)
                if (!store.read(id, i, got.data(), 1, gen) || got != image[i])
                    return false;
            return true;
        };
        for (const auto& [gen, image] : snaps)
            if (!check(1, image, gen))
                return false;
        return check(1, live, kGenInfinity) && check(2, second, kGenInfinity);
    }

    // Consume a disposable recovery to verify hidden prepared data too.
    void check_pending(Store& store) const {
        auto expected = *this;
        while (!expected.pending_tx.empty()) {
            auto tx = expected.pending_tx.begin()->first;
            assert(store.commit(tx));
            expected.commit(tx);
            assert(expected.matches(store));
        }
    }
};

void mutate(
    Store& store, CrashModel& model, std::mt19937_64& ops, unsigned step
) {
    const auto count = 1 + ops() % 4;
    for (unsigned i = 0; i < count; ++i) {
        const auto action = ops() % 10;
        const auto tx = 1 + ops() % 3;
        const auto lba = static_cast<uint32_t>(ops() % model.live.size());
        auto data = make_pattern(4096, 1, step * 10 + i);
        if (action < 3) {
            assert(store.prepare(tx, 1, lba, data.data(), 1));
            model.pending_tx[tx][lba] = data;
        } else if (action < 5 && model.pending_tx.contains(tx)) {
            if (action == 3) {
                assert(store.commit(tx));
                model.commit(tx);
            } else {
                assert(store.abort(tx));
                model.pending_tx.erase(tx);
            }
        } else if (action == 5 && model.snaps.size() < 4) {
            uint64_t gen;
            assert(store.create_snapshot(1, gen));
            assert(model.snaps.emplace(gen, model.live).second);
        } else if (action == 6 && !model.snaps.empty()) {
            auto it = model.snaps.begin();
            std::advance(it, ops() % model.snaps.size());
            assert(store.delete_snapshot(1, it->first));
            model.snaps.erase(it);
        } else if (action == 7) {
            assert(store.discard(1, lba, 1));
            model.live[lba].assign(4096, 0);
        } else {
            assert(write_aus(store, 1, lba, data.data(), 1));
            model.live[lba] = data;
        }
        assert(model.matches(store));
    }
}

} // namespace
