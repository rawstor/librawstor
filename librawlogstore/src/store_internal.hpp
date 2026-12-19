#pragma once

#include <rawlogstore/adaptive_map.hpp>
#include <rawlogstore/store.hpp>
#include <rawlogstore/types.hpp>

#include <rawstd/coro.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <coroutine>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <thread>
#include <unordered_map>
#include <vector>
#include <xxhash.h>

namespace rawlog {

#ifdef RAWLOG_TESTING
namespace test_hooks {
void rmw_lock_contended();
}
#endif

class RmwMutex {
public:
    void lock() {
#ifdef RAWLOG_TESTING
        while (!mutex_.try_lock()) {
            test_hooks::rmw_lock_contended();
            std::this_thread::yield();
        }
#else
        mutex_.lock();
#endif
    }

    void unlock() { mutex_.unlock(); }

private:
    std::mutex mutex_;
};

// Writer-preferring RWLock (prevents reader floods from starving writers on
// Linux/glibc)
class WriterPrefRwLock {
public:
    WriterPrefRwLock() {
        pthread_rwlockattr_t attr;
        pthread_rwlockattr_init(&attr);
        pthread_rwlockattr_setkind_np(
            &attr, PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP
        );
        pthread_rwlock_init(&rw_, &attr);
        pthread_rwlockattr_destroy(&attr);
    }
    ~WriterPrefRwLock() { pthread_rwlock_destroy(&rw_); }

    WriterPrefRwLock(const WriterPrefRwLock&) = delete;
    WriterPrefRwLock& operator=(const WriterPrefRwLock&) = delete;

    void lock() { pthread_rwlock_wrlock(&rw_); }
    void unlock() { pthread_rwlock_unlock(&rw_); }
    void lock_shared() { pthread_rwlock_rdlock(&rw_); }
    void unlock_shared() { pthread_rwlock_unlock(&rw_); }

private:
    pthread_rwlock_t rw_{};
};

struct ReadGuard {
    WriterPrefRwLock& lk;
    explicit ReadGuard(WriterPrefRwLock& m) : lk(m) { lk.lock_shared(); }
    ~ReadGuard() { lk.unlock_shared(); }
};

struct WriteGuard {
    WriterPrefRwLock& lk;
    bool locked = true;
    explicit WriteGuard(WriterPrefRwLock& m) : lk(m) { lk.lock(); }
    ~WriteGuard() {
        if (locked)
            lk.unlock();
    }
    void unlock() {
        if (locked) {
            lk.unlock();
            locked = false;
        }
    }
    void lock() {
        if (!locked) {
            lk.lock();
            locked = true;
        }
    }
};

struct Store::Impl {
    Impl(BlockDevice* dev, const StoreFormatConfig& cfg);

    // Format a fresh device with superblock pair and empty meta-log.

    // Open and crash-recover an existing store from device.

    // Object / chunk lifecycle & per-chunk metadata blob (stored atomically in
    // meta-log)
    bool create_object(uint32_t obj_id, uint32_t size_aus);
    bool delete_object(uint32_t obj_id, bool require_pristine = false);
    std::vector<uint32_t> list_objects() const;
    // The optional sequence identifies this exact update even when the
    // subsequent flush fails during post-fsync maintenance.
    bool set_object_meta(
        uint32_t obj_id, const void* data, uint32_t len,
        uint64_t* sequence = nullptr
    );
    TryStatus try_create_object(uint32_t obj_id, uint32_t size_aus);
    TryStatus try_create_object_with_meta(
        uint32_t obj_id, uint32_t size_aus, const void* data, uint32_t len,
        uint64_t* sequence = nullptr
    );
    TryStatus try_delete_object(uint32_t obj_id, bool require_pristine = false);
    TryStatus try_set_object_meta(
        uint32_t obj_id, const void* data, uint32_t len,
        uint64_t* sequence = nullptr
    );
    bool is_flushed(uint64_t sequence) const {
        return sequence != 0 &&
               flushed_seq_.load(std::memory_order_acquire) >= sequence;
    }
    bool get_object_meta(uint32_t obj_id, std::vector<uint8_t>& out) const;

    // Byte-addressed write with atomic read-modify-write for unaligned ranges
    // and deferred sub-AU coalescing (e.g. 4 KiB on 64 KiB HDD).
    // With 4 KiB AUs, aligned writes up to 4 MiB are staged as one unit
    // and replayed in one metadata batch. Larger writes can leave a prefix.
    // Success means buffered. A failed flush does not roll back the write.
    WriteResult write_bytes(
        uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
    );
    // Byte-addressed read from 4 KiB-aligned ranges.
    bool read_bytes(
        uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
        uint64_t snap_gen = kGenInfinity
    );
    void write_bytes_async(
        AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, const void* buf,
        size_t len, std::function<void(WriteResult)> cb
    );
    std::optional<WriteResult> try_write_bytes(
        uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
    );
    void read_bytes_async(
        AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, void* buf,
        size_t len, std::function<void(IoResult)> cb,
        uint64_t snap_gen = kGenInfinity
    );
    Store::DirectReadPlan begin_direct_read(
        uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
        uint64_t snap_gen = kGenInfinity
    );

    // Unmap / TRIM logical range (frees physical AUs or preserves in active
    // snapshot history)
    bool discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus);
    TryStatus try_discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus);

    // Single read from live (snap_gen == kGenInfinity) or from a specific RO
    // snapshot
    bool read(
        uint32_t obj_id, uint32_t lba_au, void* buf, uint16_t len_aus,
        uint64_t snap_gen = kGenInfinity
    );

    // Non-blocking async read onto caller's AsyncIoQueue (plugs directly into
    // rawstor-ost rawio::Queue)
    void read_async(
        AsyncIoQueue* q, uint32_t obj_id, uint32_t lba_au, void* buf,
        uint16_t len_aus, std::function<void(IoResult)> cb,
        uint64_t snap_gen = kGenInfinity
    );

    // 2-phase staged writes & EC RMW primitives (write-hole-free, multi-attach
    // safe)
    bool prepare(
        uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* buf,
        uint16_t len_aus
    );
    bool swap_write(
        uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* new_buf,
        uint16_t len_aus, void* out_delta_buf
    );
    bool xor_apply(
        uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* delta_buf,
        uint16_t len_aus
    );
    bool commit(uint64_t tx_id);
    bool abort(uint64_t tx_id);

    // Inspect uncommitted prepared transactions (e.g., after crash recovery for
    // EC_PENDING)
    std::vector<uint64_t> list_pending_txs() const;

    // Linear RO snapshots (O(1) create, ZFS-style birth_gen/death_gen +
    // deadlist delete)
    bool create_snapshot(uint32_t obj_id, uint64_t& out_snap_gen);
    void create_snapshot_async(
        AsyncIoQueue* q, uint32_t obj_id,
        std::function<void(bool ok, uint64_t snap_gen)> cb
    );
    bool delete_snapshot(uint32_t obj_id, uint64_t snap_gen);
    TryStatus try_delete_snapshot(uint32_t obj_id, uint64_t snap_gen);
    std::vector<uint64_t> list_snapshots(uint32_t obj_id) const;
    void on_writable(AsyncIoQueue* q, std::function<void()> cb);

    // A failed device write or barrier permanently stops mutations on this
    // instance. Only reopening the device can establish a new recovery point.
    bool faulted() const { return faulted_.load(std::memory_order_acquire); }

    // Durability flush: submits data + meta in parallel, then issues one FSYNC.
    bool flush();

    // Non-blocking async flush onto caller's AsyncIoQueue (with automatic
    // group-commit piggybacking). A piggybacked callback can run on the current
    // flush leader's thread, so queue-bound continuations must marshal
    // themselves back onto their own event loop.
    void flush_async(AsyncIoQueue* q, std::function<void(bool ok)> cb);

    // Explicit incremental meta-log compaction (also triggered automatically on
    // flush)
    bool compact_meta_log();

    const StoreFormatConfig& config() const { return cfg_; }
    StoreStats stats() const;

#ifdef RAWLOG_TESTING
    void check_allocator() const;
#endif

    // Flat slab pool for snapshot history, with no per-entry allocation.
    class HistoryPool {
    public:
        static constexpr uint32_t kInvalidNode = 0xFFFFFFFFu;
        static constexpr uint32_t kEmptyLba = 0xFFFFFFFFu;

        struct Node {
            uint32_t pba = kInvalidPba;
            uint32_t next = kInvalidNode;
            uint32_t birth_gen = 0;
            uint32_t death_gen = 0;
        };
        static_assert(sizeof(Node) == 16);

        struct Bucket {
            uint32_t lba = kEmptyLba;
            uint32_t head = kInvalidNode;
        };
        static_assert(sizeof(Bucket) == 8);

        void insert(
            uint32_t lba, uint32_t pba, uint32_t birth_gen, uint32_t death_gen,
            bool dedup = false
        ) {
            if (buckets_.empty() || (bucket_used_ + 1) * 2 >= buckets_.size()) {
                rehash(buckets_.empty() ? 64 : buckets_.size() * 2);
            }
            uint32_t mask = static_cast<uint32_t>(buckets_.size() - 1);
            uint32_t idx = hash_lba(lba) & mask;
            while (buckets_[idx].lba != kEmptyLba && buckets_[idx].lba != lba) {
                idx = (idx + 1) & mask;
            }
            if (buckets_[idx].lba == kEmptyLba) {
                buckets_[idx].lba = lba;
                buckets_[idx].head = kInvalidNode;
                bucket_used_++;
            } else if (dedup) {
                bool found = false;
                uint32_t cur = buckets_[idx].head;
                while (cur != kInvalidNode) {
                    auto& n = nodes_[cur];
                    // COMPACT_HIST carries the actual lifetime. Replay can
                    // infer a different birth after the last snapshot was
                    // deleted, or a later death if PREPARE rotated away.
                    if (n.pba == pba && found) {
                        // Only one incarnation can own the physical block.
                        n.death_gen = n.birth_gen;
                    } else if (n.pba == pba) {
                        n.birth_gen = birth_gen;
                        n.death_gen = death_gen;
                        found = true;
                    } else if (n.birth_gen < death_gen &&
                               birth_gen < n.death_gen) {
                        // A rotated PREPARE can leave a later PUT visible
                        // past COMMIT. The compacted version supersedes that
                        // inferred mapping. Replay prunes empty intervals
                        // when rebuilding deadlists.
                        n.death_gen = std::max(n.birth_gen, birth_gen);
                    }
                    cur = n.next;
                }
                if (found)
                    return;
            }
            uint32_t nid = alloc_node();
            nodes_[nid] = {pba, buckets_[idx].head, birth_gen, death_gen};
            buckets_[idx].head = nid;
            entry_count_++;
        }

        uint32_t lookup(uint32_t lba, uint64_t snap_gen) const {
            if (bucket_used_ == 0)
                return kInvalidPba;
            uint32_t idx = find_bucket(lba);
            if (idx == kInvalidNode)
                return kInvalidPba;
            uint32_t cur = buckets_[idx].head;
            while (cur != kInvalidNode) {
                const auto& n = nodes_[cur];
                if (n.birth_gen <= snap_gen && snap_gen < n.death_gen) {
                    return n.pba;
                }
                cur = n.next;
            }
            return kInvalidPba;
        }

        bool find_pba(
            uint32_t lba, uint32_t pba, uint32_t& out_birth, uint32_t& out_death
        ) const {
            if (bucket_used_ == 0)
                return false;
            uint32_t idx = find_bucket(lba);
            if (idx == kInvalidNode)
                return false;
            uint32_t cur = buckets_[idx].head;
            while (cur != kInvalidNode) {
                const auto& n = nodes_[cur];
                if (n.pba == pba) {
                    out_birth = n.birth_gen;
                    out_death = n.death_gen;
                    return true;
                }
                cur = n.next;
            }
            return false;
        }

        bool erase(
            uint32_t lba, uint32_t pba, uint32_t birth_gen, uint32_t death_gen
        ) {
            if (bucket_used_ == 0)
                return false;
            uint32_t mask = static_cast<uint32_t>(buckets_.size() - 1);
            uint32_t idx = find_bucket(lba);
            if (idx == kInvalidNode)
                return false;

            uint32_t prev = kInvalidNode;
            uint32_t cur = buckets_[idx].head;
            while (cur != kInvalidNode) {
                const auto& n = nodes_[cur];
                if (n.pba == pba && n.birth_gen == birth_gen &&
                    n.death_gen == death_gen) {
                    if (prev == kInvalidNode) {
                        buckets_[idx].head = n.next;
                    } else {
                        nodes_[prev].next = n.next;
                    }
                    free_node(cur);
                    entry_count_--;
                    if (buckets_[idx].head == kInvalidNode) {
                        erase_bucket_backward_shift(idx, mask);
                        bucket_used_--;
                    }
                    return true;
                }
                prev = cur;
                cur = n.next;
            }
            return false;
        }

        template <typename Fn>
        void for_each(Fn&& cb) const {
            for (const auto& b : buckets_) {
                if (b.lba == kEmptyLba)
                    continue;
                uint32_t cur = b.head;
                while (cur != kInvalidNode) {
                    const auto& n = nodes_[cur];
                    cb(b.lba, n.pba, n.birth_gen, n.death_gen);
                    cur = n.next;
                }
            }
        }

        uint64_t size() const { return entry_count_; }
        uint64_t ram_bytes() const {
            return buckets_.capacity() * sizeof(Bucket) +
                   nodes_.capacity() * sizeof(Node);
        }

    private:
        static uint32_t hash_lba(uint32_t lba) {
            uint32_t x = lba * 0x9E3779B1u;
            return x ^ (x >> 16);
        }

        uint32_t find_bucket(uint32_t lba) const {
            uint32_t mask = static_cast<uint32_t>(buckets_.size() - 1);
            uint32_t idx = hash_lba(lba) & mask;
            while (buckets_[idx].lba != kEmptyLba) {
                if (buckets_[idx].lba == lba)
                    return idx;
                idx = (idx + 1) & mask;
            }
            return kInvalidNode;
        }

        void rehash(size_t new_cap) {
            std::vector<Bucket> nb(new_cap, Bucket{});
            uint32_t mask = static_cast<uint32_t>(new_cap - 1);
            for (const auto& b : buckets_) {
                if (b.lba == kEmptyLba)
                    continue;
                uint32_t idx = hash_lba(b.lba) & mask;
                while (nb[idx].lba != kEmptyLba)
                    idx = (idx + 1) & mask;
                nb[idx] = b;
            }
            buckets_ = std::move(nb);
        }

        void erase_bucket_backward_shift(uint32_t hole, uint32_t mask) {
            uint32_t cur = (hole + 1) & mask;
            while (buckets_[cur].lba != kEmptyLba) {
                uint32_t ideal = hash_lba(buckets_[cur].lba) & mask;
                // Check if hole lies cyclically between ideal and cur
                bool move = (hole <= cur) ? (ideal <= hole || ideal > cur)
                                          : (ideal <= hole && ideal > cur);
                if (move) {
                    buckets_[hole] = buckets_[cur];
                    hole = cur;
                }
                cur = (cur + 1) & mask;
            }
            buckets_[hole] = Bucket{};
        }

        uint32_t alloc_node() {
            if (free_head_ != kInvalidNode) {
                uint32_t id = free_head_;
                free_head_ = nodes_[id].next;
                return id;
            }
            uint32_t id = static_cast<uint32_t>(nodes_.size());
            nodes_.push_back(Node{});
            return id;
        }

        void free_node(uint32_t id) {
            nodes_[id].next = free_head_;
            free_head_ = id;
        }

        std::vector<Bucket> buckets_;
        std::vector<Node> nodes_;
        uint32_t free_head_ = kInvalidNode;
        size_t bucket_used_ = 0;
        uint64_t entry_count_ = 0;
    };

    struct DeadlistEntry {
        uint32_t lba_au = 0;
        uint32_t pba_au = 0;
        uint32_t birth_gen = 0;
        uint32_t death_gen = 0;
    };
    static_assert(sizeof(DeadlistEntry) == 16);

    struct ObjMetaValue {
        std::vector<uint8_t> blob;
        uint64_t lsn = 0;
    };

    struct ObjectState {
        uint32_t id = 0;
        uint32_t cur_gen = 0;
        uint64_t incarnation = 0;
        AdaptiveMap live;

        bool contains(uint32_t lba, uint16_t count) const {
            return count && lba < live.size_aus() &&
                   count <= live.size_aus() - lba;
        }
        bool has_generation(uint64_t gen) const {
            return gen == kGenInfinity ||
                   std::binary_search(
                       alive_snaps.begin(), alive_snaps.end(), gen
                   );
        }
        uint32_t resolve_pba(uint32_t lba, uint64_t gen) const {
            auto current = live.lookup(lba);
            if (gen == kGenInfinity ||
                (current.pba != kInvalidPba && current.birth_gen <= gen))
                return current.pba;
            return history.lookup(lba, gen);
        }

        uint64_t compact_bytes() const {
            return live.compact_bytes() + history.size() * sizeof(MetaRecord);
        }
        std::vector<uint32_t> alive_snaps; // strictly ascending
        HistoryPool history;
        std::unordered_map<uint32_t, std::vector<DeadlistEntry>>
            deadlists;     // keyed by snap_gen
        ObjMetaValue meta; // per-chunk META (state, ballots, owner, EC params)
    };

    struct PendingObjMeta {
        uint32_t obj_id = 0;
        std::vector<uint8_t> blob;
    };

    struct SubAuEntry {
        std::vector<uint8_t> data;
        std::vector<uint64_t>
            dirty_words; // bit i = 4 KiB slice i within AU is dirty
        uint32_t dirty_count = 0;
        uint64_t generation = 0;

        void init(uint32_t au_size, uint32_t slices_per_au) {
            data.assign(au_size, 0);
            dirty_words.assign((slices_per_au + 63) / 64, 0ULL);
            dirty_count = 0;
        }
        bool test(uint32_t s) const {
            return (dirty_words[s >> 6] & (1ULL << (s & 63))) != 0;
        }
        void apply_to(uint8_t* dst) const {
            for (size_t off = 0; off < data.size(); off += kBlockAlign) {
                if (test(off / kBlockAlign))
                    std::memcpy(dst + off, data.data() + off, kBlockAlign);
            }
        }
        void set(uint32_t s) {
            uint64_t bit = 1ULL << (s & 63);
            if ((dirty_words[s >> 6] & bit) == 0) {
                dirty_words[s >> 6] |= bit;
                ++dirty_count;
            }
        }
    };

    struct PhysRun {
        uint32_t pba = 0;
        uint16_t len = 0;
    };

    // Zero-heap-alloc small vector for allocation runs on the write hot path
    struct SmallRuns {
        static constexpr size_t kInline = 8;
        PhysRun inline_buf[kInline];
        size_t count = 0;
        std::vector<PhysRun> overflow;

        void clear() {
            count = 0;
            overflow.clear();
        }
        void push_back(PhysRun r) {
            if (count < kInline) {
                inline_buf[count++] = r;
            } else {
                overflow.push_back(r);
                ++count;
            }
        }
        size_t size() const { return count; }
        const PhysRun& operator[](size_t i) const {
            return (i < kInline) ? inline_buf[i] : overflow[i - kInline];
        }
    };

    struct QuarantinedRun {
        uint32_t pba = 0;
        uint16_t len = 0;
        uint64_t free_after_lsn = UINT64_MAX;
        uint8_t staging_idx = 0;
    };

    struct SegmentInfo {
        uint32_t live_aus = 0; // includes quarantined AUs until drained; ==
                               // seg_aus for META segs
        uint8_t bucket = 0;
        bool is_meta = false;
        uint32_t prev = kInvalidSeg;
        uint32_t next = kInvalidSeg;
    };

    struct MetaSegEntry {
        uint32_t seg_id = 0;
        uint64_t first_lsn = 0;
    };

    static constexpr uint32_t kInvalidSeg = 0xFFFFFFFFu;
    static constexpr uint32_t kNumBuckets =
        17; // 0 = FREE, 1..15 = partial, 16 = FULL/META
    static constexpr uint32_t kReservedMetaFreeSegs =
        2; // reserve 2 FREE segs so meta-log never starves

    struct StagingBuffer {
        static constexpr uint32_t kHashSize =
            4096; // 4x kMaxStagingSlots (load <= 25%)
        static constexpr uint32_t kHashMask = kHashSize - 1;
        static constexpr uint32_t kNoMeta = 0xFFFFFFFFu;

        struct HashEntry {
            uint32_t pba = kInvalidPba;
            uint32_t slot = 0;
            uint32_t meta_idx = kNoMeta;
        };

        AlignedBuffer buf;
        uint32_t used = 0;
        std::atomic<uint32_t> slot_cursor{
            0
        }; // lock-free slot reservation for parallel memcpy
        std::atomic<uint32_t> writers_in_flight{
            0
        }; // flush waits for 0 before submitting I/O
        std::vector<uint32_t> slot_to_pba;
        std::vector<HashEntry> hash_tab;
        std::vector<uint16_t> dirty_hash_slots;
        std::vector<MetaRecord> meta;
        std::unordered_map<uint32_t, ObjMetaValue> obj_metas;
        uint64_t max_seq = 0;

        bool is_empty() const {
            return meta.empty() && used == 0 && obj_metas.empty();
        }

        StagingBuffer() = default;
        void init(uint32_t slots, uint32_t au_size) {
            buf = AlignedBuffer(
                static_cast<size_t>(slots) * au_size, kBlockAlign
            );
            slot_to_pba.assign(slots, kInvalidPba);
            hash_tab.assign(kHashSize, HashEntry{});
            dirty_hash_slots.reserve(slots);
            meta.reserve(slots);
            used = 0;
            max_seq = 0;
            slot_cursor.store(0, std::memory_order_relaxed);
            writers_in_flight.store(0, std::memory_order_relaxed);
        }
        void clear() {
            for (uint32_t i = 0; i < used; ++i) {
                slot_to_pba[i] = kInvalidPba;
            }
            used = 0;
            max_seq = 0;
            slot_cursor.store(0, std::memory_order_relaxed);
            for (uint16_t idx : dirty_hash_slots) {
                hash_tab[idx].pba = kInvalidPba;
            }
            dirty_hash_slots.clear();
            meta.clear();
            // Clearing an empty hash table still zeroes all retained buckets.
            if (!obj_metas.empty())
                obj_metas.clear();
        }
        static uint32_t hash_pba(uint32_t pba) {
            uint32_t x = pba * 0x9E3779B1u;
            return (x ^ (x >> 16)) & kHashMask;
        }
        void insert_pba(uint32_t pba, uint32_t slot, uint32_t meta_idx) {
            uint32_t idx = hash_pba(pba);
            while (hash_tab[idx].pba != kInvalidPba &&
                   hash_tab[idx].pba != pba) {
                idx = (idx + 1) & kHashMask;
            }
            if (hash_tab[idx].pba == kInvalidPba) {
                dirty_hash_slots.push_back(static_cast<uint16_t>(idx));
            }
            hash_tab[idx] = {pba, slot, meta_idx};
        }
        const HashEntry* find_pba(uint32_t pba) const {
            if (used == 0)
                return nullptr;
            uint32_t idx = hash_pba(pba);
            while (hash_tab[idx].pba != kInvalidPba) {
                if (hash_tab[idx].pba == pba)
                    return &hash_tab[idx];
                idx = (idx + 1) & kHashMask;
            }
            return nullptr;
        }
    };

    // Internal unlocked helpers (caller holds mu_ unless noted)
    uint64_t pba_to_disk_offset(uint32_t pba_au) const;
    uint64_t seg_to_disk_offset(uint32_t seg_id) const;
    uint8_t compute_seg_bucket(uint32_t seg) const;
    void bucket_insert(uint32_t seg, uint8_t b);
    void bucket_remove(uint32_t seg);
    void update_seg_bucket(uint32_t seg);
    void rebuild_segment_buckets();

    void set_used_bits(uint32_t pba_au, uint16_t len_aus);
    void clear_used_bits(uint32_t pba_au, uint16_t len_aus);
    bool is_used_bit(uint32_t pba_au) const;

    bool alloc_aus_locked(uint16_t want_aus, SmallRuns& out_runs);
    uint32_t alloc_meta_seg_locked();
    void mark_meta_segment(uint32_t seg);
    void free_meta_seg_locked(uint32_t seg_id);
    void quarantine_run(uint32_t pba_au, uint16_t len_aus, uint8_t staging_idx);
    void assign_quarantine_lsn(uint8_t staging_idx, uint64_t batch_lsn);
    void drain_quarantine(bool wait_for_readers = false);

    void apply_live_overwrite(
        ObjectState& obj, uint32_t lba_au, uint16_t len_aus, uint32_t pba_au,
        uint32_t birth_gen, bool track_quarantine, uint8_t staging_idx
    );
    void apply_live_discard(
        ObjectState& obj, uint32_t lba_au, uint16_t len_aus,
        bool track_quarantine, uint8_t staging_idx
    );

    // Double-buffered flush & incremental meta-segment compaction (caller owns
    // flush lane)
    struct FilteredMetaSeg {
        std::vector<MetaRecord> coalesced_recs;
        std::vector<CompactDenseRegion> keep_dense;
        std::vector<PendingObjMeta> keep_obj_metas;
        bool skipped_dirty = false;
        bool corrupt = false;
    };
    struct MetaLogCheckpoint {
        size_t chain_size = 0;
        uint32_t head_off = 0;
        uint64_t next_lsn = 0;
    };
    inline void record_staged_seq_locked(StagingBuffer& stg) {
        uint64_t seq = staged_seq_.fetch_add(1, std::memory_order_acq_rel) + 1;
        if (seq > stg.max_seq)
            stg.max_seq = seq;
    }
    MetaLogCheckpoint save_meta_log_checkpoint() const;
    void rollback_meta_log_checkpoint(const MetaLogCheckpoint& cp);
    void collect_staging_data_reqs(
        StagingBuffer& flushing, std::vector<IoRequest>& reqs
    ) const;
    Superblock make_superblock(const MetaSegEntry& tail);
    struct StagingReservation {
        uint64_t generation = 0;
        uint32_t slot = UINT32_MAX;
        unsigned misses = 0;
    };
    void reserve_retry(
        StagingReservation& retry, uint64_t generation, uint16_t count
    );
    // Whole-AU staging is internal. Its caller owns the RMW stripe and
    // coordinates replacement of any dirty slices for this AU.
    bool
    write(uint32_t obj_id, uint32_t lba_au, const void* buf, uint16_t len_aus);
    enum class WriteAction { Error, NoSpace, Submit, Flush, Drain, Quiesced };
    bool write(
        uint32_t obj_id, uint32_t lba_au, const void* buf, uint16_t len_aus,
        bool allow_sync_flush, WriteAction& action,
        StagingReservation* reservation = nullptr,
        uint64_t expected_incarnation = 0
    );
    bool valid_byte_range(
        uint32_t obj_id, uint64_t offset, size_t len,
        uint64_t* out_incarnation = nullptr, uint64_t expected_incarnation = 0
    ) const;
    bool write_bytes_impl(
        uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len,
        bool allow_sync_flush, WriteAction& action,
        size_t* completed_bytes = nullptr,
        StagingReservation* reservation = nullptr,
        uint64_t expected_incarnation = 0, uint64_t* out_incarnation = nullptr
    );
    bool retry_sync_write_action(WriteAction action);
    bool prepare_impl(
        uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* buf,
        uint16_t len_aus, bool allow_sync_flush, WriteAction& action,
        bool reject_overlapping_pending = false
    );
    bool write_unaligned_bytes(
        uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len,
        WriteAction& action, uint64_t expected_incarnation = 0
    );
    rawstd::DetachedTask run_async_write_bytes(
        AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, const void* buf,
        size_t len, size_t completed_bytes, WriteAction action,
        std::function<void(WriteResult)> cb, uint64_t expected_incarnation
    );
    rawstd::DetachedTask run_async_write_unaligned(
        AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, const void* buf,
        size_t len, std::function<void(WriteResult)> cb,
        uint64_t expected_incarnation
    );
    rawstd::DetachedTask run_create_snapshot_async(
        AsyncIoQueue* q, uint32_t obj_id,
        std::function<void(bool ok, uint64_t snap_gen)> cb
    );
    rawstd::DetachedTask run_async_read_bytes(
        AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, void* buf,
        size_t len, std::function<void(IoResult)> cb, uint64_t snap_gen,
        uint64_t expected_incarnation
    );
    bool try_read_cached(
        uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
        uint64_t expected_incarnation = 0
    ) const;

    struct ReadOverlay {
        struct Slice {
            uint32_t offset;
            uint8_t bytes[kBlockAlign];

            Slice(uint32_t off, const uint8_t* src) : offset(off) {
                std::memcpy(bytes, src, kBlockAlign);
            }
        };

        uint32_t offset;
        uint32_t length;
        std::vector<Slice> slices;

        void apply_to(uint8_t* dst) const {
            for (const auto& slice : slices)
                std::memcpy(dst + slice.offset, slice.bytes, kBlockAlign);
        }
    };

    void capture_overlay_locked(
        uint32_t obj_id, uint32_t lba_au, ReadOverlay& overlay
    ) const;
    void read_async_impl(
        AsyncIoQueue* q, uint32_t obj_id, uint32_t lba_au, void* buf,
        uint16_t len_aus, std::function<void(IoResult)> cb, uint64_t snap_gen,
        ReadOverlay* overlay, bool track_async_reader = true,
        uint64_t expected_incarnation = 0
    );
    bool flush_sub_au_cache();
    rawstd::Task<bool>
    flush_sub_au_cache_async(AsyncIoQueue* q, bool holds_flush_lane = true);
    bool submit_pending_io(
        bool do_fsync, uint64_t want_seq = 0, bool reclaim_quarantine = false
    );
    rawstd::Task<bool> flush_wave(
        AsyncIoQueue* q, bool do_fsync, uint64_t& done_seq,
        bool allow_auto_compact
    );
    inline void wait_if_compact_quiesced() {
        if (__builtin_expect(
                !compact_quiesce_.load(std::memory_order_relaxed), 1
            ))
            return;
        wait_compact_quiesce_slow();
    }
    void wait_compact_quiesce_slow();
    bool enqueue_meta_batch(
        uint32_t flags, const void* payload, uint32_t payload_bytes,
        uint32_t record_count, std::vector<AlignedBuffer>& owned_bufs,
        std::vector<IoRequest>& reqs, uint64_t& out_batch_lsn
    );
    FilteredMetaSeg
    parse_and_filter_meta_seg(const uint8_t* seg_data, uint64_t start_lsn);
    struct AsyncQuiesceGuard {
        explicit AsyncQuiesceGuard(Impl* s) : store(s) {}
        Impl* store;
        ~AsyncQuiesceGuard();
    };
    rawstd::Task<bool> compact_oldest_meta_seg(
        AsyncIoQueue* q, bool manual = false, bool* out_skipped_dirty = nullptr
    );
    bool should_auto_compact(bool rolled_over) const;
    bool should_force_compact_quiesce() const;
    bool has_pending_quarantine() const;
    bool write_superblock();
    bool write_recovery_barrier();
    bool lookup_staged_slot(uint32_t pba, uint8_t* dst) const;

    // Recovery helpers
    bool replay_meta_log(const Superblock& sb);
    enum class DataVerifyStatus : uint8_t { Ok, Mismatch, IoError };
    DataVerifyStatus
    verify_batch_data_hashes(const std::vector<MetaRecord>& recs);
    struct ReplayState;
    bool apply_replay_record(const MetaRecord& rec, ReplayState& state);
    void mark_recovered_range(uint32_t pba_au, uint16_t len_aus);
    void rebuild_allocator_from_ram();

    BlockDevice* dev_ = nullptr;
    StoreFormatConfig cfg_;
    uint64_t data_offset_ = 8192;
    uint32_t seg_bytes_ = 0;
    uint32_t total_segments_ = 0;
    uint32_t total_data_aus_ = 0;

    // Lock ordering: ALWAYS flush lane ownership BEFORE mu_!
    mutable WriterPrefRwLock mu_;
    std::atomic<bool> faulted_{false};
    // Low 32 bits: active disk readers. High 32 bits: active async readers.
    static constexpr uint64_t kDiskReaderBit = 1ULL;
    static constexpr uint64_t kAsyncReaderBit = 1ULL << 32;
    mutable std::atomic<uint64_t> active_readers_{0};

    void pin_reader(bool async_reader) const noexcept {
        active_readers_.fetch_add(
            async_reader ? (kAsyncReaderBit | kDiskReaderBit) : kDiskReaderBit,
            std::memory_order_acq_rel
        );
    }
    void unpin_reader(bool async_reader) const noexcept {
        active_readers_.fetch_sub(
            async_reader ? (kAsyncReaderBit | kDiskReaderBit) : kDiskReaderBit,
            std::memory_order_acq_rel
        );
    }
    uint32_t disk_reader_count() const noexcept {
        return static_cast<uint32_t>(
            active_readers_.load(std::memory_order_acquire)
        );
    }

    // Group-commit sequence counters for flush piggybacking
    std::atomic<uint64_t> staged_seq_{0};
    uint64_t written_seq_ = 0;
    std::atomic<uint64_t> flushed_seq_{0};

    // Superblock & dynamic linked META-segment chain (owned by the flush lane)
    uint64_t sb_seqno_ = 0;
    uint64_t journal_seed_ = 0;
    std::deque<MetaSegEntry>
        meta_chain_;             // front = meta_tail_seg, back = meta_head_seg
    uint32_t meta_head_off_ = 0; // byte offset inside meta_chain_.back()
    uint64_t next_lsn_ = 1;
    uint64_t durable_lsn_ = 0;
    bool recovery_barrier_needed_ = true;
    bool post_open_rollover_fence_ = false;
    bool replay_io_error_ = false;
    // Maximum durable_lsn carried by a metadata batch that is durable itself.
    uint64_t reusable_lsn_ = 0;

    // O(1) Bucketed Segment Allocator state (rebuilt from meta-log on mount)
    std::vector<uint64_t> used_bitmap_;
    std::vector<SegmentInfo> segments_;
    std::array<uint32_t, kNumBuckets> bucket_head_{};
    uint32_t nonempty_bucket_mask_ = 0;
    uint32_t free_seg_count_ = 0;
    uint32_t active_seg_ = 0;
    uint32_t active_cursor_ = 0;
    uint32_t threaded_seg_ = kInvalidSeg;
    uint32_t threaded_word_cursor_ = 0;
    uint32_t free_aus_ = 0;
    std::deque<QuarantinedRun> quarantine_;
    size_t quarantine_lsn_scan_begin_ = 0;
    uint64_t quarantined_aus_ = 0;

    // RAM metadata state
    uint64_t compact_bytes_ = 0;
    std::unordered_map<uint32_t, ObjectState> objects_;
    uint64_t next_incarnation_ = 1;
    std::unordered_map<uint64_t, std::vector<PendingTxExtent>> pending_txs_;

    // Double-buffered RAM write staging (4 KiB-aligned for O_DIRECT / io_uring)
    static constexpr uint32_t kMaxStagingSlots = 1024;
    static constexpr uint32_t kStagingBytes = 8u << 20;
    const uint32_t staging_slots_;
    StagingBuffer staging_[2];
    uint8_t active_staging_ = 0;
    std::atomic<uint64_t> staging_generation_{0};
    uint32_t next_reserved_slots_ = 0; // protected by mu_

    int8_t retry_flushing_idx_ =
        -1; // >=0 when a failed flush batch is retained for retry

    // Striped per-LBA RMW locks for concurrent multi-attach EC swap_write /
    // xor_apply and serializing sub-AU cache flushes with overlapping full-AU
    // writes.
    static constexpr size_t kNumRmwLocks = 2048;
    std::array<RmwMutex, kNumRmwLocks> rmw_locks_;
    std::array<std::atomic<uint64_t>, kNumRmwLocks> rmw_gen_{};
    static size_t rmw_stripe(uint32_t obj_id, uint32_t lba_au) {
        return (static_cast<size_t>(obj_id) * 31 + lba_au) & (kNumRmwLocks - 1);
    }
    void bump_rmw_gen(uint32_t obj_id, uint32_t lba_au, uint32_t count = 1) {
        const uint32_t n =
            std::min<uint32_t>(count, static_cast<uint32_t>(kNumRmwLocks));
        for (uint32_t i = 0; i < n; ++i) {
            rmw_gen_[rmw_stripe(obj_id, lba_au + i)].fetch_add(
                1, std::memory_order_release
            );
        }
    }
    struct RmwRangeLock {
        std::array<RmwMutex, kNumRmwLocks>* locks;
        size_t first;
        size_t main_end;
        size_t wrap_end;

        RmwRangeLock(
            std::array<RmwMutex, kNumRmwLocks>& arr, size_t start, size_t count
        ) :
            locks(&arr),
            first(start),
            main_end(
                std::min(start + std::min(count, kNumRmwLocks), kNumRmwLocks)
            ),
            wrap_end(
                start + std::min(count, kNumRmwLocks) > kNumRmwLocks
                    ? start + std::min(count, kNumRmwLocks) - kNumRmwLocks
                    : 0
            ) {
            for (size_t i = 0; i < wrap_end; ++i)
                (*locks)[i].lock();
            for (size_t i = first; i < main_end; ++i)
                (*locks)[i].lock();
        }
        RmwRangeLock(const RmwRangeLock&) = delete;
        RmwRangeLock& operator=(const RmwRangeLock&) = delete;
        ~RmwRangeLock() {
            for (size_t i = main_end; i > first; --i)
                (*locks)[i - 1].unlock();
            for (size_t i = wrap_end; i > 0; --i)
                (*locks)[i - 1].unlock();
        }
    };
    RmwRangeLock lock_rmw_range(uint32_t obj_id, uint32_t lba, uint16_t count) {
        return RmwRangeLock(rmw_locks_, rmw_stripe(obj_id, lba), count);
    }
    struct RmwStripeSetLock {
        std::array<RmwMutex, kNumRmwLocks>* locks;
        std::vector<size_t> stripes;

        RmwStripeSetLock(
            std::array<RmwMutex, kNumRmwLocks>& arr,
            std::vector<size_t> sorted_unique_stripes
        ) :
            locks(&arr),
            stripes(std::move(sorted_unique_stripes)) {
            for (size_t s : stripes)
                (*locks)[s].lock();
        }
        RmwStripeSetLock(const RmwStripeSetLock&) = delete;
        RmwStripeSetLock& operator=(const RmwStripeSetLock&) = delete;
        ~RmwStripeSetLock() {
            for (auto it = stripes.rbegin(); it != stripes.rend(); ++it)
                (*locks)[*it].unlock();
        }
    };

    // Deferred sub-AU write-back coalescing cache (for au_size > 4 KiB, e.g. 64
    // KiB HDD)
    static constexpr size_t kMaxSubAuCacheBytes = 64ULL << 20;
    mutable std::mutex sub_au_mu_;
    std::unordered_map<uint64_t, SubAuEntry>
        sub_au_cache_; // key = (obj_id << 32) | lba_au
    size_t sub_au_cache_bytes_ = 0;
    uint64_t next_sub_au_generation_ = 0;
    std::atomic<size_t> sub_au_active_{0};

    // Unified flush-lane coordinator (serializes sync flush(),
    // compact_meta_log(), and non-blocking flush_async() without holding a
    // mutex across async I/O)
    struct AsyncFlushWaiter {
        uint64_t want_seq = 0;
        uint64_t min_wave_id = 0;
        AsyncIoQueue* q = nullptr;
        std::thread::id thread_id{};
        bool do_fsync = true;
        bool drain_sub_au = true;
        std::function<void(bool)> cb;
        std::shared_ptr<AsyncCompletion> start_next;
        std::shared_ptr<std::atomic<bool>> promoted;
    };
    std::mutex flush_lane_mu_;
    std::condition_variable flush_lane_cv_;
    bool flush_in_progress_ = false;
    uint64_t active_flush_wave_id_ = 0;
    AsyncIoQueue* active_flush_q_ = nullptr;
    std::thread::id active_flush_thread_{};
    std::vector<AsyncFlushWaiter> async_flush_waiters_;

    // Brief write-quiesce gate used ONLY when urgent compaction must drain
    // active staging Isolated on its own cache line to prevent false sharing
    // with flush_lane_mu_ on 4T/8T writes.
    alignas(64) std::atomic<bool> compact_quiesce_{false};
    alignas(64) std::mutex quiesce_mu_;
    std::condition_variable quiesce_cv_;
    std::vector<std::shared_ptr<AsyncCompletion>> quiesce_waiters_;

    struct LaneReleaseGuard {
        Impl* s;
        bool& ok_ref;
        uint64_t& seq_ref;
        bool did_fsync;
        ~LaneReleaseGuard() {
            s->release_flush_lane(ok_ref, seq_ref, {}, did_fsync);
        }
    };

    bool acquire_sync_flush_lane(bool piggyback, uint64_t want_seq);
    void release_flush_lane(
        bool last_ok, uint64_t done_seq,
        std::function<void(bool)> leader_cb = {}, bool did_fsync = true,
        bool did_drain_sub_au = false
    );
    rawstd::DetachedTask run_async_flush_wave(
        AsyncIoQueue* q, bool do_fsync, bool drain_sub_au,
        std::function<void(bool)> cb
    );
    void submit_async(
        AsyncIoQueue* q, bool do_fsync, bool drain_sub_au, uint64_t want_seq,
        std::function<void(bool)> cb
    );
    void start_async_flush_wave(
        AsyncIoQueue* q, bool do_fsync, bool drain_sub_au,
        std::function<void(bool)> cb
    );

    AlignedBuffer meta_io_buf_;
    bool meta_io_buf_in_reqs_ = false;

    // Telemetry
    StoreStats stats_;
    mutable std::atomic<uint64_t> reads_total_{0};
};

namespace detail {

// Scope this guard to a device write or barrier. Submission can throw
// before a completion arrives. Either failure leaves persistence uncertain.
class WriteAttempt {
public:
    explicit WriteAttempt(std::atomic<bool>& faulted) : faulted_(faulted) {}
    ~WriteAttempt() {
        if (!ok_)
            faulted_.store(true, std::memory_order_release);
    }
    bool finish(bool ok) {
        ok_ = ok;
        return ok;
    }

private:
    std::atomic<bool>& faulted_;
    bool ok_ = false;
};

class AsyncOpAwaitable {
public:
    bool await_ready() const noexcept { return done_; }
    void await_suspend(std::coroutine_handle<> h) noexcept { h_ = h; }
    int await_resume() const noexcept { return err_; }

    void complete(int err) noexcept {
        err_ = err;
        done_ = true;
        if (h_)
            h_.resume();
    }

private:
    std::coroutine_handle<> h_{};
    int err_ = 0;
    bool done_ = false;
};

inline uint64_t compute_batch_hash(
    uint64_t seed, const MetaBatchHeader& hdr, const void* payload,
    size_t payload_bytes
) {
    XXH3_state_t* st = XXH3_createState();
    XXH3_64bits_reset_withSeed(st, seed);
    MetaBatchHeader tmp = hdr;
    tmp.header_and_body_hash = 0;
    XXH3_64bits_update(st, &tmp, sizeof(tmp));
    if (payload_bytes > 0 && payload) {
        XXH3_64bits_update(st, payload, payload_bytes);
    }
    uint64_t h = XXH3_64bits_digest(st);
    XXH3_freeState(st);
    return h;
}

struct DecodedMetaBatch {
    MetaBatchHeader hdr{};
    const MetaRecord* recs = nullptr;
    const CompactDenseRegion* dense = nullptr;
    ObjMetaHeader obj_meta{};
    const uint8_t* obj_meta_blob = nullptr;
};

inline bool decode_meta_batch(
    const uint8_t* seg_data, uint32_t seg_bytes, uint32_t pos,
    uint64_t expected_lsn, uint64_t seed, DecodedMetaBatch& out
) {
    std::memcpy(&out.hdr, seg_data + pos, sizeof(out.hdr));
    if (out.hdr.magic != kMetaBatchMagic || out.hdr.lsn != expected_lsn ||
        out.hdr.total_bytes < kBlockAlign ||
        (out.hdr.total_bytes % kBlockAlign) != 0 ||
        out.hdr.total_bytes > seg_bytes - pos) {
        return false;
    }

    const size_t payload_offset = pos + sizeof(MetaBatchHeader);
    const uint8_t* payload = seg_data + payload_offset;
    const size_t payload_capacity =
        out.hdr.total_bytes - sizeof(MetaBatchHeader);
    size_t payload_bytes = 0;
    if (out.hdr.flags == kBatchFlagNormal) {
        if (out.hdr.record_count > payload_capacity / sizeof(MetaRecord)) {
            return false;
        }
        payload_bytes =
            static_cast<size_t>(out.hdr.record_count) * sizeof(MetaRecord);
        out.recs = reinterpret_cast<const MetaRecord*>(payload);
    } else if (out.hdr.flags == kBatchFlagDenseRegion) {
        if (out.hdr.record_count >
            payload_capacity / sizeof(CompactDenseRegion)) {
            return false;
        }
        payload_bytes = static_cast<size_t>(out.hdr.record_count) *
                        sizeof(CompactDenseRegion);
        out.dense = reinterpret_cast<const CompactDenseRegion*>(payload);
    } else if (out.hdr.flags == kBatchFlagObjMeta) {
        if (payload_capacity < sizeof(ObjMetaHeader)) {
            return false;
        }
        std::memcpy(&out.obj_meta, payload, sizeof(out.obj_meta));
        if (out.obj_meta.blob_len > payload_capacity - sizeof(ObjMetaHeader)) {
            return false;
        }
        payload_bytes = sizeof(ObjMetaHeader) + out.obj_meta.blob_len;
        const size_t blob_offset = payload_offset + sizeof(ObjMetaHeader);
        out.obj_meta_blob = seg_data + blob_offset;
    } else {
        return false;
    }

    return compute_batch_hash(seed, out.hdr, payload, payload_bytes) ==
           out.hdr.header_and_body_hash;
}

inline uint32_t max_normal_records_per_batch(uint32_t seg_bytes) {
    const uint32_t batch_bytes =
        std::min<uint32_t>(256 * 1024, seg_bytes - 2 * kBlockAlign);
    return (batch_bytes - static_cast<uint32_t>(sizeof(MetaBatchHeader))) /
           static_cast<uint32_t>(sizeof(MetaRecord));
}

} // namespace detail
} // namespace rawlog
