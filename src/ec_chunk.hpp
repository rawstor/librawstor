#ifndef RAWSTOR_EC_CHUNK_HPP
#define RAWSTOR_EC_CHUNK_HPP

#include "backend.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/erasure_code.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <array>
#include <cstdint>
#include <memory>
#include <set>
#include <vector>

namespace rawstor {

struct EcConfig {
    uint8_t k = 5;
    uint8_t m = 2;
    uint32_t strip_size = 16384;    // 16 KiB default for 5+2; 4 KiB for 10+2
    uint32_t rotation_stripes = 16; // R = 16 rotating parity
    uint64_t logical_size = 0;      // multiple of k * strip_size

    uint8_t total_shards() const noexcept {
        return static_cast<uint8_t>(k + m);
    }
    uint64_t stripe_bytes() const noexcept {
        return static_cast<uint64_t>(k) * strip_size;
    }
    uint64_t shard_size() const noexcept { return logical_size / k; }
    bool valid() const noexcept {
        if (k < 2 || m < 1 || total_shards() > 32)
            return false;
        if (strip_size < 4096 || (strip_size % 4096) != 0 ||
            (strip_size & (strip_size - 1)) != 0)
            return false;
        if (rotation_stripes == 0)
            return false;
        if (logical_size == 0 || (logical_size % stripe_bytes()) != 0)
            return false;
        return true;
    }
};

// Single-writer write-hole-free Erasure Coding chunk engine over k+m Backends
// (ost:// over raw:// or direct raw://), implementing the 6 TLA+-verified
// invariants of RFC #1000.
class EcChunk final {
public:
    EcChunk(
        rawio::Queue& queue, std::vector<rawstd::URI> uris, RawstdUUID id,
        EcConfig cfg
    );
    ~EcChunk() = default;

    EcChunk(const EcChunk&) = delete;
    EcChunk& operator=(const EcChunk&) = delete;

    // Create all k+m shard chunks on the target backends.
    static rawstd::Task<void> create(
        rawio::Queue& queue, const std::vector<rawstd::URI>& uris,
        const RawstdUUID& id, const EcConfig& cfg, const RawstdUUID& owner = {}
    );

    // Open reachable shards, bind object (or RO version), and run barriered
    // recovery when writable.
    rawstd::Task<void> open(
        uint32_t initial_epoch = 1, bool readonly = false,
        const RawstdUUID& version_id = {}
    );

    // Gracefully close all open shard backends.
    rawstd::Task<void> close();

    // Barriered recovery (Invariants 2, 4, 5, 6): bumps epoch, queries all
    // reachable undo logs, learns fresh boot_ids, cascades & rolls back
    // incomplete writes, fsyncs, and advances trimmed_seq.
    rawstd::Task<void> recover();

    // Read [offset, offset + size) (4 KiB aligned). Healthy reads hit 1 data
    // OST; degraded reads reconstruct transparently from k surviving shards.
    rawstd::Task<size_t> pread(void* buf, size_t size, uint64_t offset);
    rawstd::Task<size_t>
    preadv(iovec* iov, unsigned int niov, size_t size, uint64_t offset);

    // Write [offset, offset + size) (4 KiB aligned). Full-stripe writes use the
    // 0-pre-read fastpath; partial overwrites do 1-RTT delta RMW. Automatically
    // triggers recover() and retries on shard failure or OST reboot (-ESTALE).
    rawstd::Task<size_t>
    pwrite(const void* buf, size_t size, uint64_t offset, bool sync = true);
    rawstd::Task<size_t> pwritev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync = true
    );

    // Flush all alive shards and advance durable_trimmed_seq_.
    rawstd::Task<void> flush();

    // Test/diagnostic accessors
    uint32_t epoch() const noexcept { return _epoch; }
    uint64_t durable_trimmed_seq() const noexcept {
        return _durable_trimmed_seq;
    }
    uint32_t alive_mask() const noexcept;
    const EcConfig& config() const noexcept { return _cfg; }

    // Drop a shard's local handle (simulating disconnect/failure in tests).
    rawstd::Task<void> disconnect_shard(size_t shard_idx);

private:
    struct Shard {
        rawstd::URI uri;
        std::shared_ptr<Backend> backend;
        uint64_t boot_id = 0;
        uint64_t sent_trimmed_seq = 0;
        bool alive = false;
    };

    rawio::Queue& _queue;
    std::vector<Shard> _shards;
    RawstdUUID _id;
    RawstdUUID _session_id;
    RawstdUUID _version_id{};
    bool _readonly = false;
    EcConfig _cfg;
    rawstd::CauchyRS _rs;

    uint32_t _epoch = 0;
    uint64_t _next_seq = 1;
    uint64_t _durable_trimmed_seq = 0;
    uint64_t _next_durable_seq = 1;
    std::set<uint64_t> _durable_seqs;
    std::vector<uint64_t> _buffered_seqs;
    size_t _buffered_undo_bytes = 0;
    bool _auto_flushing = false;
    bool _needs_recover = false;

    static constexpr size_t kMaxBufferedUndo = 8192;
    static constexpr size_t kMaxBufferedUndoBytes = 32ULL << 20;

    // Per-stripe serialization (Invariant 1): zero-allocation striped gates.
    static constexpr size_t kStripeGates = 4096;
    std::array<rawstd::Gate, kStripeGates> _stripe_gates;
    rawstd::Gate _recover_gate;

    uint64_t _piggyback_trimmed_seq(size_t shard_idx) noexcept;

    uint8_t _shard_for_slot(uint64_t stripe_idx, uint8_t slot) const noexcept;
    rawstd::Task<void> _connect_shard(size_t idx);
    rawstd::Task<void> _close_shard(size_t idx);

    rawstd::Task<void> _read_strip_slice(
        uint64_t stripe_idx, uint8_t data_slot, uint32_t in_strip, uint32_t len,
        void* out, bool lock_stripe = true
    );
    rawstd::Task<bool> _read_coalesced_window_iov(
        uint64_t s0, uint32_t cnt, iovec* iov, unsigned int niov,
        size_t iov_byte_off
    );
    rawstd::Task<void>
    _write_full_stripe(uint64_t stripe_idx, const uint8_t* data, bool sync);
    rawstd::Task<void> _write_full_stripes_coalesced(
        uint64_t s0, uint32_t cnt, const uint8_t* data, bool sync
    );
    rawstd::Task<void> _write_full_stripes_coalesced_iov(
        uint64_t s0, uint32_t cnt, const iovec* iov, unsigned int niov,
        size_t iov_byte_off, bool sync
    );
    rawstd::Task<void> _write_partial_stripe(
        uint64_t stripe_idx, uint32_t in_stripe, uint32_t len,
        const uint8_t* data, bool sync
    );

    void _mark_seq_durable(uint64_t seq);
};

} // namespace rawstor

#endif // RAWSTOR_EC_CHUNK_HPP
