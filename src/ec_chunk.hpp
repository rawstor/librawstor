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
#include <span>
#include <vector>

namespace rawstor {

struct EcConfig {
    static constexpr size_t footer_size = 4096;
    uint8_t k = 5;
    uint8_t m = 2;
    uint32_t strip_size = 16384;
    uint32_t rotation_stripes = 8;
    uint64_t logical_size = 0; // multiple of k * strip_size

    uint8_t total_shards() const noexcept {
        return static_cast<uint8_t>(k + m);
    }
    uint64_t stripe_bytes() const noexcept {
        return static_cast<uint64_t>(k) * strip_size;
    }
    uint8_t rotation_step() const noexcept;
    uint8_t rotation_offset(const RawstdUUID& id) const noexcept;
    uint64_t shard_size() const noexcept { return logical_size / k; }
    bool valid_layout() const noexcept {
        if (k < 2 || m < 1 || k <= m || k + m > 32)
            return false;
        if (strip_size < 4096 || (strip_size % 4096) != 0 ||
            (strip_size & (strip_size - 1)) != 0)
            return false;
        return rotation_stripes != 0 && stripe_bytes() <= UINT32_MAX;
    }
    bool valid() const noexcept {
        return valid_layout() && logical_size &&
               logical_size % stripe_bytes() == 0;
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
    rawstd::Task<void> close(bool clean = true);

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
    uint64_t known_zero_writes() const noexcept { return _known_zero_writes; }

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
    uint8_t _rotation_offset;
    uint8_t _rotation_step;

    uint64_t _generation = 0;
    uint32_t _members = 0;
    bool _fresh_clean_gen1 = false;
    rawstd::Task<void> _load_members();
    rawstd::Task<void> _publish_members(uint32_t members, bool clean);
    rawstd::Task<void> _rebuild(uint32_t returning);
    uint32_t _write_mask() const;

    struct BufferedWrite {
        uint64_t seq = 0;
        uint64_t commit_order = 0;
        uint64_t stripe_begin = 0;
        uint64_t stripe_end = 0;
        uint32_t dirty_shards = 0;
        size_t undo_bytes = 0;
        bool durable = false;
    };

    uint32_t _epoch = 0;
    uint64_t _next_seq = 1;
    uint64_t _durable_trimmed_seq = 0;
    uint64_t _next_durable_seq = 1;
    std::set<uint64_t> _durable_seqs;
    std::vector<BufferedWrite> _buffered_writes;
    uint64_t _buffered_commit_gen = 0;
    size_t _buffered_undo_bytes = 0;
    bool _auto_flushing = false;
    bool _needs_recover = false;

    static constexpr size_t kMaxBufferedUndo = 8192;
    static constexpr size_t kMaxBufferedUndoBytes = 32ULL << 20;
    static constexpr uint64_t kMaxKnownZeroAus = 128ULL * 1024 * 1024;

    uint64_t _known_zero_aus = 0;
    std::vector<uint64_t> _known_zero_bits;
    uint64_t _known_zero_writes = 0;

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
    rawstd::Task<void> _write_shard_iovs(
        uint64_t s0, size_t shard_len, const std::span<const iovec>* shards,
        bool sync
    );
    rawstd::Task<void> _write_partial_stripe(
        uint64_t stripe_idx, uint32_t in_stripe, uint32_t len,
        const uint8_t* data, bool sync
    );

    void _mark_seq_durable(uint64_t seq, bool prune = true);
    void _record_buffered_write(
        uint64_t seq, uint64_t stripe_begin, uint64_t stripe_end,
        uint32_t dirty_shards, size_t undo_bytes
    );
    uint32_t
    _dep_shards_for_stripes(uint64_t stripe_begin, uint64_t stripe_end) const;
    void _note_shards_flushed(uint32_t flushed_mask, uint64_t cut_order);
    void _prune_buffered_writes() noexcept;

    void _reset_known_zero(bool all_zero);
    bool
    _range_is_known_zero(uint64_t au_begin, uint64_t au_count) const noexcept;
    void _clear_known_zero(uint64_t au_begin, uint64_t au_count) noexcept;
    void _set_known_zero(uint64_t au_begin, uint64_t au_count);
};

} // namespace rawstor

#endif // RAWSTOR_EC_CHUNK_HPP
