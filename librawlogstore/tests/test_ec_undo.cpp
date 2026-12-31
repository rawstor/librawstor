#include <rawio/queue.hpp>
#include <rawlogstore/store.hpp>
#include <rawstd/erasure_code.hpp>

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unistd.h>
#include <vector>

using namespace rawlog;
using rawstd::CauchyRS;

namespace {

constexpr uint32_t kAuSize = 4096;
constexpr uint32_t kObjId = 1;
constexpr uint32_t kChunkAus = 256; // 1 MiB per shard

void fill_pattern(std::vector<uint8_t>& buf, uint8_t seed) {
    for (size_t i = 0; i < buf.size(); ++i)
        buf[i] =
            static_cast<uint8_t>((seed * 37u + i * 13u + (i >> 8)) & 0xFFu);
}

// Helper: real multi-shard EC cluster backed by N real librawlogstore::Store
// files in /dev/shm
struct EcShardNode {
    std::string path;
    std::unique_ptr<RawDevice> dev;
    std::unique_ptr<Store> store;
};

struct EcCluster {
    uint8_t k = 5;
    uint8_t m = 2;
    uint8_t n = 7;
    CauchyRS rs;
    std::string dir;
    std::unique_ptr<rawio::Queue> q_ptr;
    rawio::Queue& q;
    std::vector<EcShardNode> nodes;
    uint32_t epoch = 1;
    uint64_t next_seq = 1;

    EcCluster(uint8_t k_, uint8_t m_, const std::string& tag) :
        k(k_),
        m(m_),
        n(static_cast<uint8_t>(k_ + m_)),
        rs(k_, m_),
        dir("/dev/shm/rawstor-ec-test-" + tag + "-" + std::to_string(getpid())),
        q_ptr(rawio::Queue::create(128)),
        q(*q_ptr) {
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        nodes.resize(n);
        StoreFormatConfig cfg{};
        cfg.au_size = kAuSize;
        cfg.seg_aus = 64;
        cfg.total_bytes = 4ULL << 20; // 4 MiB per shard in /dev/shm

        for (uint8_t i = 0; i < n; ++i) {
            nodes[i].path = dir + "/shard_" + std::to_string(i) + ".raw";
            nodes[i].dev = std::make_unique<RawDevice>(
                nodes[i].path, cfg.total_bytes, /*direct_io=*/false
            );
            nodes[i].store = sync_run(q, Store::format(q, *nodes[i].dev, cfg));
            assert(nodes[i].store != nullptr);
            assert(
                sync_run(q, nodes[i].store->create_object(q, kObjId, kChunkAus))
            );
            assert(sync_run(q, nodes[i].store->flush(q)));
        }
    }

    ~EcCluster() {
        for (auto& node : nodes) {
            node.store.reset();
            node.dev.reset();
        }
        std::filesystem::remove_all(dir);
    }

    // Reopen shard i (simulating crash / power loss if unflushed!)
    void reopen(uint8_t i) {
        nodes[i].store.reset();
        nodes[i].dev.reset();
        nodes[i].dev =
            std::make_unique<RawDevice>(nodes[i].path, 0, /*direct_io=*/false);
        OpenStatus st = OpenStatus::Corrupt;
        nodes[i].store = sync_run(q, Store::open(q, *nodes[i].dev, &st));
        assert(st == OpenStatus::Ok && nodes[i].store != nullptr);
    }

    std::vector<uint8_t> read_shard(uint8_t i, uint32_t lba_au) {
        std::vector<uint8_t> buf(kAuSize);
        auto res =
            sync_run(q, nodes[i].store->read(q, kObjId, lba_au, buf.data(), 1));
        assert(res.error == 0);
        return buf;
    }

    // Full-stripe write to `alive_mask` (subset of all shards)
    uint64_t write_full_stripe(
        uint32_t stripe_lba, const std::vector<std::vector<uint8_t>>& data,
        uint32_t deliver_mask, uint32_t flush_mask
    ) {
        assert(data.size() == k);
        std::vector<std::vector<uint8_t>> par(m, std::vector<uint8_t>(kAuSize));
        std::vector<const uint8_t*> dptrs(k);
        std::vector<uint8_t*> pptrs(m);
        for (uint8_t d = 0; d < k; ++d)
            dptrs[d] = data[d].data();
        for (uint8_t p = 0; p < m; ++p)
            pptrs[p] = par[p].data();
        rs.encode_full(dptrs.data(), pptrs.data(), kAuSize);

        uint64_t seq = next_seq++;
        uint32_t ws = (1u << n) - 1u;
        for (uint8_t s = 0; s < n; ++s) {
            if (!(deliver_mask & (1u << s)))
                continue;
            const uint8_t* ptr = (s < k) ? data[s].data() : par[s - k].data();
            assert(sync_run(
                q, nodes[s].store->ec_put(
                       q, kObjId, stripe_lba, ptr, 1, epoch, seq, ws
                   )
            ));
            if (flush_mask & (1u << s))
                assert(sync_run(q, nodes[s].store->flush(q)));
        }
        return seq;
    }

    // 4 KiB partial overwrite of data shard `d` using ec_put + ec_put_xor
    uint64_t write_partial(
        uint32_t stripe_lba, uint8_t d, const std::vector<uint8_t>& new_data,
        uint32_t ws_mask, uint32_t deliver_mask, uint32_t flush_mask,
        const std::vector<uint8_t>* explicit_old = nullptr
    ) {
        std::vector<uint8_t> old_data =
            explicit_old ? *explicit_old : read_shard(d, stripe_lba);
        std::vector<std::vector<uint8_t>> deltas(
            m, std::vector<uint8_t>(kAuSize)
        );
        std::vector<uint8_t*> del_ptrs(m);
        for (uint8_t p = 0; p < m; ++p)
            del_ptrs[p] = deltas[p].data();
        rs.encode_delta(
            d, old_data.data(), new_data.data(), del_ptrs.data(), kAuSize
        );

        uint64_t seq = next_seq++;
        if ((ws_mask & (1u << d)) && (deliver_mask & (1u << d))) {
            assert(sync_run(
                q, nodes[d].store->ec_put(
                       q, kObjId, stripe_lba, new_data.data(), 1, epoch, seq,
                       ws_mask
                   )
            ));
            if (flush_mask & (1u << d))
                assert(sync_run(q, nodes[d].store->flush(q)));
        }
        for (uint8_t p = 0; p < m; ++p) {
            uint8_t ps = static_cast<uint8_t>(k + p);
            if ((ws_mask & (1u << ps)) && (deliver_mask & (1u << ps))) {
                assert(sync_run(
                    q, nodes[ps].store->ec_put_xor(
                           q, kObjId, stripe_lba, deltas[p].data(), 1, epoch,
                           seq, ws_mask
                       )
                ));
                if (flush_mask & (1u << ps))
                    assert(sync_run(q, nodes[ps].store->flush(q)));
            }
        }
        return seq;
    }

    // RFC #1000 barriered recovery on `alive_mask` (>= k shards)
    void recover(uint32_t alive_mask) {
        ++epoch;
        std::vector<uint8_t> alive;
        for (uint8_t s = 0; s < n; ++s) {
            if (alive_mask & (1u << s))
                alive.push_back(s);
        }
        assert(alive.size() >= k);

        std::vector<EcUndoState> states(n);
        uint64_t global_trimmed = 0;
        // Map seq -> (ws, lba)
        std::map<uint64_t, std::pair<uint32_t, uint32_t>> all_seqs;
        for (uint8_t s : alive) {
            assert(nodes[s].store->ec_list_undo(kObjId, states[s]));
            global_trimmed = std::max(global_trimmed, states[s].trimmed_seq);
            for (const auto& e : states[s].entries) {
                all_seqs[e.seq] = {e.write_set, e.lba_au};
            }
        }

        auto shard_has_seq = [&](uint8_t s, uint64_t seq) {
            if (seq <= states[s].trimmed_seq)
                return true;
            for (const auto& e : states[s].entries) {
                if (e.seq == seq)
                    return true;
            }
            return false;
        };

        // Detect rollbacks + per-stripe cascade (Invariant 2)
        std::set<uint64_t> must_rb;
        std::set<uint32_t> cascaded_stripes;
        for (const auto& [seq, info] : all_seqs) {
            auto [ws, lba] = info;
            if (seq <= global_trimmed)
                continue;
            if (cascaded_stripes.count(lba)) {
                must_rb.insert(seq);
                continue;
            }
            bool missing = false;
            for (uint8_t s : alive) {
                if ((ws & (1u << s)) && !shard_has_seq(s, seq)) {
                    missing = true;
                    break;
                }
            }
            if (missing) {
                must_rb.insert(seq);
                cascaded_stripes.insert(lba);
            }
        }

        // Apply rollbacks in descending seq order
        for (auto it = all_seqs.rbegin(); it != all_seqs.rend(); ++it) {
            uint64_t seq = it->first;
            if (!must_rb.count(seq))
                continue;
            for (uint8_t s : alive) {
                assert(sync_run(
                    q, nodes[s].store->ec_rollback(q, kObjId, epoch, seq)
                ));
            }
        }

        uint64_t max_kept = global_trimmed;
        for (const auto& [seq, _] : all_seqs) {
            if (!must_rb.count(seq))
                max_kept = std::max(max_kept, seq);
        }
        for (uint8_t s : alive) {
            if (max_kept > 0)
                assert(sync_run(
                    q, nodes[s].store->ec_trim_undo(q, kObjId, epoch, max_kept)
                ));
            assert(sync_run(q, nodes[s].store->flush(q)));
        }
    }

    // Verify ALL C(|alive|, k) subsets decode to the exact same K data blocks
    std::vector<std::vector<uint8_t>>
    verify_no_write_hole(uint32_t stripe_lba, uint32_t alive_mask) {
        std::vector<uint8_t> alive;
        for (uint8_t s = 0; s < n; ++s) {
            if (alive_mask & (1u << s))
                alive.push_back(s);
        }
        assert(alive.size() >= k);
        std::vector<std::vector<uint8_t>> vals(n);
        for (uint8_t s : alive)
            vals[s] = read_shard(s, stripe_lba);

        std::vector<std::vector<uint8_t>> ref;
        std::vector<bool> sel(alive.size(), false);
        std::fill(sel.begin(), sel.begin() + k, true);
        do {
            std::vector<uint8_t> pres_idx;
            std::vector<const uint8_t*> pres_ptrs;
            for (size_t i = 0; i < alive.size(); ++i) {
                if (sel[i]) {
                    pres_idx.push_back(alive[i]);
                    pres_ptrs.push_back(vals[alive[i]].data());
                }
            }
            // Decode all K data blocks
            std::vector<std::vector<uint8_t>> decoded(
                k, std::vector<uint8_t>(kAuSize)
            );
            std::vector<uint8_t> miss_idx;
            std::vector<uint8_t*> miss_ptrs;
            for (uint8_t d = 0; d < k; ++d) {
                auto it = std::find(pres_idx.begin(), pres_idx.end(), d);
                if (it != pres_idx.end()) {
                    decoded[d] = vals[d];
                } else {
                    miss_idx.push_back(d);
                    miss_ptrs.push_back(decoded[d].data());
                }
            }
            if (!miss_idx.empty()) {
                assert(rs.decode(
                    pres_idx.data(), pres_ptrs.data(), miss_idx.data(),
                    miss_ptrs.data(), static_cast<uint8_t>(miss_idx.size()),
                    kAuSize
                ));
            }
            if (ref.empty()) {
                ref = decoded;
            } else {
                assert(ref == decoded && "WRITE HOLE DETECTED!");
            }
        } while (std::prev_permutation(sel.begin(), sel.end()));
        return ref;
    }
};

// 2. End-to-end fault injection on REAL librawlogstore::Store instances (5+2 &
// 10+2)
void test_ec_logstore_fault_injection(uint8_t k, uint8_t m) {
    EcCluster cl(k, m, std::to_string(k) + "p" + std::to_string(m));
    const uint32_t all_mask = (1u << cl.n) - 1u;

    // Initial full-stripe write on stripe 0 (flushed & trimmed)
    std::vector<std::vector<uint8_t>> init_data(
        k, std::vector<uint8_t>(kAuSize)
    );
    for (uint8_t d = 0; d < k; ++d)
        fill_pattern(init_data[d], static_cast<uint8_t>(10 + d));
    uint64_t s0 = cl.write_full_stripe(0, init_data, all_mask, all_mask);
    for (uint8_t s = 0; s < cl.n; ++s) {
        assert(sync_run(
            cl.q, cl.nodes[s].store->ec_trim_undo(cl.q, kObjId, cl.epoch, s0)
        ));
        assert(sync_run(cl.q, cl.nodes[s].store->flush(cl.q)));
    }
    assert(cl.verify_no_write_hole(0, all_mask) == init_data);

    // Test 2a: Idempotent TCP retry of ec_put_xor (must NOT double-XOR!)
    std::vector<uint8_t> d0_v1(kAuSize);
    fill_pattern(d0_v1, 0x41);
    uint32_t ws_d0 = (1u << 0) | (1u << k) | (1u << (k + 1));
    uint64_t s1 = cl.write_partial(0, 0, d0_v1, ws_d0, ws_d0, ws_d0);
    // Simulate TCP retry of the exact same seq=s1 on parity P with arbitrary
    // delta
    std::vector<uint8_t> bogus_delta(kAuSize, 0xFF);
    assert(sync_run(
        cl.q, cl.nodes[k].store->ec_put_xor(
                  cl.q, kObjId, 0, bogus_delta.data(), 1, cl.epoch, s1, ws_d0
              )
    ));
    auto expect_v1 = init_data;
    expect_v1[0] = d0_v1;
    assert(cl.verify_no_write_hole(0, all_mask) == expect_v1);

    // Test 2b: Partial TRIM (Invariant 5) — only D0 trims s1, P & Q don't, then
    // crash+reopen!
    assert(sync_run(
        cl.q, cl.nodes[0].store->ec_trim_undo(cl.q, kObjId, cl.epoch, s1)
    ));
    assert(sync_run(cl.q, cl.nodes[0].store->flush(cl.q)));
    for (uint8_t s = 0; s < cl.n; ++s)
        cl.reopen(s);
    cl.recover(all_mask);
    assert(cl.verify_no_write_hole(0, all_mask) == expect_v1);

    // Test 2c: Uncommitted partial write (only D0 and P got s2, Q didn't) ->
    // reopen -> rollback!
    std::vector<uint8_t> d0_v2(kAuSize);
    fill_pattern(d0_v2, 0x52);
    uint32_t partial_deliv = (1u << 0) | (1u << k); // Q missing!
    cl.write_partial(0, 0, d0_v2, ws_d0, partial_deliv, partial_deliv);
    for (uint8_t s = 0; s < cl.n; ++s)
        cl.reopen(s);
    cl.recover(all_mask);
    assert(cl.verify_no_write_hole(0, all_mask) == expect_v1);

    // Test 2d: Attack 2 (Buffered seq A lost on D0 power loss, seq B flushed on
    // D1,P,Q) -> cascade rollback!
    std::vector<uint8_t> d0_v3(kAuSize), d1_v3(kAuSize);
    fill_pattern(d0_v3, 0x63);
    fill_pattern(d1_v3, 0x74);
    uint32_t ws_d1 = (1u << 1) | (1u << k) | (1u << (k + 1));
    // sA: buffered (flush_mask = 0!) on D0, P, Q
    cl.write_partial(0, 0, d0_v3, ws_d0, ws_d0, /*flush_mask=*/0);
    // sB: flushed on D1, P, Q (which also flushes sA on P, Q, NOT on D0!)
    cl.write_partial(0, 1, d1_v3, ws_d1, ws_d1, ws_d1);
    // Power loss on all shards: D0 drops un-flushed sA!
    for (uint8_t s = 0; s < cl.n; ++s)
        cl.reopen(s);
    cl.recover(all_mask);
    // Both sA and sB must cascade-rollback cleanly to expect_v1!
    assert(cl.verify_no_write_hole(0, all_mask) == expect_v1);

    // Test 2e: Degraded write (Q dead) + 2nd failure (D0 dies after ACK) ->
    // ACKed write survives!
    uint32_t alive_minus_q = all_mask & ~(1u << (k + 1));
    uint32_t ws_deg = (1u << 0) | (1u << k);
    std::vector<uint8_t> d0_v4(kAuSize);
    fill_pattern(d0_v4, 0x85);
    cl.write_partial(0, 0, d0_v4, ws_deg, ws_deg, ws_deg);
    // Now D0 ALSO fails (2 simultaneous failures: D0 and Q!)
    uint32_t alive_minus_d0_q = alive_minus_q & ~(1u << 0);
    for (uint8_t s = 0; s < cl.n; ++s) {
        if (alive_minus_d0_q & (1u << s))
            cl.reopen(s);
    }
    cl.recover(alive_minus_d0_q);
    auto expect_v4 = expect_v1;
    expect_v4[0] = d0_v4;
    assert(cl.verify_no_write_hole(0, alive_minus_d0_q) == expect_v4);

    std::cout << "[PASS] test_ec_logstore_fault_injection (" << int(k) << "+"
              << int(m) << " real librawlogstore::Store, 0 write holes)\n";
}

} // namespace

int main() {
    {
        EcCluster cl(2, 1, "trim");
        auto& store = *cl.nodes.front().store;
        assert(sync_run(cl.q, store.ec_trim_undo(cl.q, kObjId, 1, 1)));
        auto first = store.flush(cl.q);
        assert(!first.done());
        assert(sync_run(cl.q, store.ec_trim_undo(cl.q, kObjId, 1, 2)));
        assert(sync_run(cl.q, std::move(first)));
        EcUndoState report{};
        assert(store.ec_list_undo(kObjId, report));
        assert(report.trimmed_seq == 1);
        assert(sync_run(cl.q, store.flush(cl.q)));
        assert(store.ec_list_undo(kObjId, report));
        assert(report.trimmed_seq == 2);
    }
    test_ec_logstore_fault_injection(5, 2);
    test_ec_logstore_fault_injection(10, 2);
    std::cout << "ALL EC UNDO-LOG TESTS PASSED!\n";
    return 0;
}
