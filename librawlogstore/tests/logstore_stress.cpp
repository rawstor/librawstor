#include "test_devices.hpp"

#include <barrier>
#include <charconv>
#include <string_view>
#include <thread>

#include "history.hpp"

namespace {
using namespace rawlog;

bool positive(std::string_view text, unsigned& value) {
    auto [end, err] = std::from_chars(text.begin(), text.end(), value);
    return err == std::errc{} && end == text.end() && value;
}

void run(unsigned seed, unsigned steps) {
    history_seed = seed;
    std::cerr << "logstore_stress " << seed << " " << steps << '\n';
    std::mt19937_64 ops(seed), faults(seed + 1000ULL);
    StoreFormatConfig cfg{4096, 64, 2ULL << 20};
    auto dev = std::make_unique<FaultInjectDevice>(cfg.total_bytes);
    auto store = Store::format(dev.get(), cfg);
    assert(store && store->create_object(1, 16) && store->create_object(2, 2));
    assert(store->flush());
    CrashModel model;
    model.live.assign(16, CrashModel::Block(4096));
    model.second.assign(2, CrashModel::Block(4096));

    // Commit on a disposable copy so the next wave can use the recovered
    // device with its original pending transactions.
    auto check_pending = [&] {
        if (model.pending_tx.empty())
            return;
        auto copy = dev->simulate_clean_power_loss();
        auto probe = Store::open(copy.get());
        assert(probe);
        model.check_pending(*probe);
    };

    // Two writers race on the same staging buffer. Disjoint LBAs make
    // the expected contents independent of the host scheduler.
    std::barrier phase(2);
    auto marker = [&](unsigned side) {
        auto& block = model.second[side];
        assert(write_aus(*store, 2, side, block.data(), 1));
    };
    std::thread peer([&] {
        for (unsigned i = 0; i < steps; ++i) {
            phase.arrive_and_wait();
            marker(1);
            phase.arrive_and_wait();
        }
    });
    unsigned crashes = 0, repeated = 0, compactions = 0, compaction_cuts = 0;
    for (unsigned i = 0; i < steps; ++i) {
        history_step = i + 1;
        const auto prior = model;
        mutate(*store, model, ops, history_step);
        // A unique marker distinguishes a prepare-only update even
        // when it replaces a pending value under the same transaction ID.
        for (auto& block : model.second)
            block = make_pattern(4096, 1, ops());
        phase.arrive_and_wait();
        marker(0);
        phase.arrive_and_wait();
        assert(model.matches(*store));

        std::unique_ptr<FaultInjectDevice> cut;
        // Each copy of this callback samples one durability barrier
        // uniformly, even when recovery or compaction takes several.
        auto sample_barrier = [&, barriers = 0u]() mutable {
            if (faults() % ++barriers == 0)
                cut = dev->simulate_power_loss(faults);
        };
        if (faults() % 4 == 0) {
            dev->before_flush = [&] {
                if (!cut)
                    cut = dev->simulate_power_loss(faults);
            };
        }
        assert(store->flush());
        dev->before_flush = {};
        if (cut) {
            ++crashes;
            store.reset();
            dev = std::move(cut);
            dev->before_flush = sample_barrier;
            store = Store::open(dev.get());
            assert(store);
            dev->before_flush = {};
            if (prior.matches(*store))
                model = prior;
            assert(model.matches(*store));
            if (cut) {
                ++repeated;
                store.reset();
                dev = std::move(cut);
                store = Store::open(dev.get());
                assert(store && model.matches(*store));
            }
            check_pending();
        }
        if (store->stats().meta_segments > 1 && ops() % 4 == 0) {
            dev->before_flush = sample_barrier;
            assert(store->compact_meta_log());
            dev->before_flush = {};
            ++compactions;
            store.reset();
            if (cut) {
                ++compaction_cuts;
                dev = std::move(cut);
            }
            store = Store::open(dev.get());
            assert(store && model.matches(*store));
            check_pending();
        }
    }
    peer.join();
    store.reset();
    store = Store::open(dev.get());
    assert(store && model.matches(*store));
    model.check_pending(*store);
    std::cout << "seed=" << seed << " steps=" << steps << " crashes=" << crashes
              << " recovery_crashes=" << repeated
              << " compactions=" << compactions
              << " compaction_crashes=" << compaction_cuts << '\n';
}
} // namespace

int main(int argc, char** argv) {
    unsigned seed, steps;
    if (argc != 3 || !positive(argv[1], seed) || !positive(argv[2], steps)) {
        std::cerr << "usage: logstore_stress SEED STEPS\n";
        return 2;
    }
    run(seed, steps);
}
