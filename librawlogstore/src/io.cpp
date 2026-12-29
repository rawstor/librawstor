#include <rawlogstore/store.hpp>

#include "store_internal.hpp"
#ifdef RAWLOG_TESTING
#include "test_hooks.hpp"
#endif

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <optional>
#include <xxhash.h>

namespace rawlog {

namespace {
constexpr size_t direct_write_min_bytes = 128 * 1024;
} // namespace

TryStatus
Store::Impl::try_discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus) {
    if (len_aus == 0)
        return TryStatus::Error;
    if (compact_quiesce_.load(std::memory_order_acquire))
        return TryStatus::Busy;
    auto rlocks = lock_rmw_range(obj_id, lba_au, len_aus);
    std::unique_lock lk(mu_);
    if (compact_quiesce_.load(std::memory_order_acquire))
        return TryStatus::Busy;
    if (faulted())
        return TryStatus::Error;
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return TryStatus::Error;
    auto& obj = it->second;
    if (!obj.contains(lba_au, len_aus))
        return TryStatus::Error;

    apply_live_discard(
        obj, lba_au, len_aus, /*track_quarantine=*/true, active_staging_
    );

    MetaRecord rec{};
    rec.op = static_cast<uint8_t>(MetaOp::DISCARD);
    rec.len_aus = len_aus;
    rec.obj_id = obj_id;
    rec.lba_au = lba_au;
    auto& stg = staging_[active_staging_];
    stg.push_meta(rec);
    record_staged_seq_locked(stg);
    {
        std::lock_guard<std::mutex> slk(sub_au_mu_);
        const uint64_t base_key = static_cast<uint64_t>(obj_id) << 32;
        for (uint32_t i = 0; i < len_aus; ++i) {
            auto sit = sub_au_cache_.find(base_key | (lba_au + i));
            if (sit != sub_au_cache_.end()) {
                sub_au_cache_bytes_ -= sit->second.data.size();
                sub_au_cache_.erase(sit);
                sub_au_active_.fetch_sub(1, std::memory_order_release);
            }
        }
    }
    bump_rmw_gen(obj_id, lba_au, len_aus);
    return TryStatus::Ok;
}

rawstd::Task<bool> Store::Impl::discard(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, uint16_t len_aus
) {
    for (;;) {
        auto st = try_discard(obj_id, lba_au, len_aus);
        if (st != TryStatus::Busy)
            co_return st == TryStatus::Ok;
        co_await wait_writable(q);
    }
}

void Store::Impl::reserve_retry(
    StagingReservation& retry, uint64_t generation, uint16_t count
) {
    // Let short bursts use the whole buffer. Reserving on every miss
    // leaves slots idle while the owning event loops are still asleep.
    // A request larger than half a buffer cannot share it with another
    // request of the same size, so allow a longer burst in that case.
    const unsigned max_misses = count > staging_slots_ / 2 ? 16 : 8;
    if (++retry.misses < max_misses || retry.generation == generation + 1)
        return;

    std::unique_lock lk(mu_);
    if (staging_generation_.load(std::memory_order_relaxed) != generation ||
        count > staging_slots_ - next_reserved_slots_)
        return;

    // Assign disjoint ranges before publishing the next buffer. A stalled
    // event loop may waste its range but cannot hold up a flush.
    retry.generation = generation + 1;
    retry.slot = next_reserved_slots_;
    next_reserved_slots_ += count;
}

bool Store::Impl::write(
    uint32_t obj_id, uint32_t lba_au, const void* buf, uint16_t len_aus, bool,
    WriteAction& action, StagingReservation* reservation,
    uint64_t expected_incarnation, uint64_t* out_incarnation,
    std::optional<uint64_t> rmw_generation
) {
    action = WriteAction::Error;
    if (faulted() || len_aus == 0 || len_aus > staging_slots_ ||
        len_aus > UINT32_MAX - lba_au)
        return false;
    const auto* bytes = static_cast<const uint8_t*>(buf);

    // A physical run cannot span segments. Larger writes use per-run hashes.
    auto hash_whole = [&]() -> uint64_t {
        if (len_aus > cfg_.seg_aus)
            return 0;
        return XXH3_64bits(bytes, static_cast<size_t>(len_aus) * cfg_.au_size);
    };

    for (;;) {
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            if (reservation)
                *reservation = {};
            action = WriteAction::Quiesced;
            return false;
        }
        const auto generation =
            staging_generation_.load(std::memory_order_acquire);
        const uint8_t sidx = generation & 1;
        auto& stg = staging_[sidx];
        stg.writers_in_flight.fetch_add(1, std::memory_order_acq_rel);
        struct WriterPin {
            std::atomic<uint32_t>* count;
            void release() noexcept {
                if (count) {
                    count->fetch_sub(1, std::memory_order_acq_rel);
                    count = nullptr;
                }
            }
            ~WriterPin() { release(); }
        } writer_pin{&stg.writers_in_flight};
        if (staging_generation_.load(std::memory_order_acquire) != generation) {
            continue;
        }

        // Only a writer pinned in the designated generation may use
        // the reserved range. An intervening flush expires the ticket.
        uint32_t base_slot = 0;
        bool reserved = false;
        if (reservation && reservation->generation == generation &&
            reservation->slot <= staging_slots_ &&
            len_aus <= staging_slots_ - reservation->slot) {
            base_slot = reservation->slot;
            reserved = true;
        } else {
            uint32_t cursor = stg.slot_cursor.load(std::memory_order_acquire);
            while (cursor <= staging_slots_ &&
                   len_aus <= staging_slots_ - cursor) {
                if (stg.slot_cursor.compare_exchange_weak(
                        cursor, cursor + len_aus, std::memory_order_acq_rel,
                        std::memory_order_acquire
                    )) {
                    base_slot = cursor;
                    reserved = true;
                    break;
                }
            }
        }
        if (!reserved) {
            writer_pin.release();
            if (reservation)
                reserve_retry(*reservation, generation, len_aus);
            action = WriteAction::Submit;
            return false;
        }

        // A full buffer forces an async retry of this same range.
        // Hash only after the reservation succeeds, still outside mu_.
        const uint64_t whole_hash = hash_whole();
        std::memcpy(
            stg.buf.bytes() + static_cast<size_t>(base_slot) * cfg_.au_size,
            bytes, static_cast<size_t>(len_aus) * cfg_.au_size
        );

        bool need_quarantine_flush = false;
        bool retry_after_flip = false;
        bool ok = false;
        {
            std::unique_lock lk(mu_);
            // Direct writes publish under mu_ without taking RMW stripes.
            // Revalidate the sector inside the same critical section.
            if (rmw_generation && rmw_gen_[rmw_stripe(obj_id, lba_au)].load(
                                      std::memory_order_relaxed
                                  ) != *rmw_generation) {
                action = WriteAction::Conflict;
                return false;
            }
            if (staging_generation_.load(std::memory_order_acquire) !=
                generation) {
                // Buffer flipped after we pinned it; retry in the new buffer so
                // journal LSN order always matches RAM mutation order under
                // mu_.
                retry_after_flip = true;
            } else {
                auto it = objects_.find(obj_id);
                if (!faulted() && it != objects_.end() &&
                    (expected_incarnation == 0 ||
                     it->second.incarnation == expected_incarnation) &&
                    it->second.contains(lba_au, len_aus)) {
                    if (out_incarnation && *out_incarnation == 0)
                        *out_incarnation = it->second.incarnation;
                    auto& obj = it->second;

                    // Replace a complete staged PUT only. A partial overwrite
                    // or discard may have broken the mapping in its middle.
                    auto coalesce = [&]() {
                        const auto cur = obj.live.lookup(lba_au);
                        if (cur.pba == invalid_pba ||
                            cur.birth_gen != obj.cur_gen)
                            return false;
                        const auto* entry = stg.find_pba(cur.pba);
                        if (!entry || entry->meta_idx == StagingBuffer::no_meta)
                            return false;
                        const auto midx = entry->meta_idx;
                        auto& rec = stg.meta[midx];
                        if (rec.op != static_cast<uint8_t>(MetaOp::PUT) ||
                            rec.obj_id != obj_id || rec.lba_au != lba_au ||
                            rec.len_aus != len_aus || rec.pba_au != cur.pba ||
                            rec.aux0 != obj.cur_gen)
                            return false;
                        for (uint32_t i = 1; i < len_aus; ++i) {
                            if (obj.live.lookup(lba_au + i).pba != cur.pba + i)
                                return false;
                        }
                        const auto old_slot = entry->slot;
                        for (uint32_t i = 0; i < len_aus; ++i) {
                            stg.slot_to_pba[old_slot + i] = invalid_pba;
                            stg.slot_to_pba[base_slot + i] = cur.pba + i;
                            stg.insert_pba(cur.pba + i, base_slot + i, midx);
                        }
                        stg.used = std::max(stg.used, base_slot + len_aus);
                        rec.data_hash = whole_hash;
                        record_staged_seq_locked(stg);
                        return true;
                    };
                    ok = coalesce();

                    if (!ok) {
                        // mu_ is exclusive here. Overlay insertions also hold
                        // mu_ (shared) and sub_au_mu_.
                        uint32_t replaced_overlays = 0;
                        if (cfg_.au_size > block_align &&
                            sub_au_active_.load(std::memory_order_relaxed) !=
                                0) {
                            const uint64_t base_key =
                                static_cast<uint64_t>(obj_id) << 32;
                            for (uint32_t i = 0; i < len_aus; ++i) {
                                if (sub_au_cache_.contains(
                                        base_key | (lba_au + i)
                                    )) {
                                    ++replaced_overlays;
                                }
                            }
                        }
                        if (!has_data_space_locked(
                                len_aus, replaced_overlays
                            )) {
                            if (!quarantine_.empty()) {
                                stats_.quarantine_flushes++;
                                need_quarantine_flush = true;
                            } else {
                                action = WriteAction::NoSpace;
                            }
                        } else {
                            SmallRuns runs;
                            if (alloc_aus_locked(obj_id, len_aus, runs)) {
                                uint32_t cur_lba = lba_au;
                                uint32_t cur_slot = base_slot;
                                size_t off_bytes = 0;
                                for (size_t ri = 0; ri < runs.size(); ++ri) {
                                    const auto& r = runs[ri];
                                    size_t run_bytes =
                                        static_cast<size_t>(r.len) *
                                        cfg_.au_size;
                                    uint64_t dhash =
                                        (runs.size() == 1)
                                            ? whole_hash
                                            : XXH3_64bits(
                                                  bytes + off_bytes, run_bytes
                                              );

                                    uint32_t meta_idx =
                                        static_cast<uint32_t>(stg.meta.size());
                                    for (uint16_t i = 0; i < r.len; ++i) {
                                        stg.slot_to_pba[cur_slot + i] =
                                            r.pba + i;
                                        stg.insert_pba(
                                            r.pba + i, cur_slot + i, meta_idx
                                        );
                                    }
                                    if (cur_slot + r.len > stg.used) {
                                        stg.used = cur_slot + r.len;
                                    }

                                    apply_live_overwrite(
                                        obj, cur_lba, r.len, r.pba, obj.cur_gen,
                                        true, sidx
                                    );

                                    MetaRecord rec{};
                                    rec.op = static_cast<uint8_t>(MetaOp::PUT);
                                    rec.len_aus = r.len;
                                    rec.obj_id = obj_id;
                                    rec.lba_au = cur_lba;
                                    rec.pba_au = r.pba;
                                    rec.aux0 = obj.cur_gen;
                                    rec.data_hash = dhash;
                                    stg.push_meta(rec, /*cont=*/ri > 0);

                                    cur_lba += r.len;
                                    cur_slot += r.len;
                                    off_bytes += run_bytes;
                                }
                                record_staged_seq_locked(stg);
                                ok = true;
                            }
                        }
                    }
                    if (ok) {
                        if (sub_au_active_.load(std::memory_order_relaxed) !=
                            0) {
                            std::lock_guard<std::mutex> slk(sub_au_mu_);
                            const uint64_t base_key =
                                static_cast<uint64_t>(obj_id) << 32;
                            for (uint32_t i = 0; i < len_aus; ++i) {
                                auto sit =
                                    sub_au_cache_.find(base_key | (lba_au + i));
                                if (sit != sub_au_cache_.end()) {
                                    sub_au_cache_bytes_ -=
                                        sit->second.data.size();
                                    sub_au_cache_.erase(sit);
                                    sub_au_active_.fetch_sub(
                                        1, std::memory_order_release
                                    );
                                }
                            }
                        }
                        stats_.writes_total++;
                        stats_.write_aus_total += len_aus;
                        bump_rmw_gen(obj_id, lba_au, len_aus);
                    }
                }
            }
        }

        writer_pin.release();
        if (ok)
            return true;
        if (retry_after_flip)
            continue;
        if (need_quarantine_flush) {
            if (reservation)
                *reservation = {};
            action = WriteAction::Flush;
            return false;
        }
        return false;
    }
}

rawstd::Task<bool> Store::Impl::flush_sub_au_cache(
    rawio::Queue& q, bool holds_flush_lane, std::optional<uint32_t> only_obj_id
) {
    if (faulted())
        co_return false;
    if (sub_au_active_.load(std::memory_order_acquire) == 0)
        co_return true;

    std::vector<uint64_t> keys;
    {
        std::lock_guard<std::mutex> lk(sub_au_mu_);
        if (sub_au_cache_.empty())
            co_return true;
        keys.reserve(sub_au_cache_.size());
        for (const auto& kv : sub_au_cache_) {
            if (!only_obj_id ||
                static_cast<uint32_t>(kv.first >> 32) == *only_obj_id) {
                keys.push_back(kv.first);
            }
        }
    }
    if (keys.empty())
        co_return true;

    uint32_t slices_per_au = cfg_.au_size / block_align;
    AlignedBuffer base_buf(cfg_.au_size, block_align);

    for (uint64_t key : keys) {
        uint32_t obj_id = static_cast<uint32_t>(key >> 32);
        uint32_t lba_au = static_cast<uint32_t>(key & 0xFFFFFFFFu);
        int retry_flushes = 0;
        constexpr int max_retry_flushes = 4;

        for (;;) {
            std::unique_lock<RmwMutex> rlk(
                rmw_locks_[rmw_stripe(obj_id, lba_au)]
            );
            SubAuEntry snapshot;
            {
                std::lock_guard<std::mutex> lk(sub_au_mu_);
                auto it = sub_au_cache_.find(key);
                if (it == sub_au_cache_.end())
                    break;
                snapshot = it->second;
            }

            if (snapshot.dirty_count != slices_per_au) {
                rlk.unlock();
                auto r = co_await read_impl(
                    q, obj_id, lba_au, base_buf.ptr, 1, gen_infinity, nullptr,
                    snapshot.incarnation, /*include_sub_au=*/false
                );
                if (!r) {
                    // If the object was deleted or the cache entry was
                    // superseded while reading, skip it instead of failing
                    // unrelated flushes.
                    std::lock_guard<std::mutex> lk(sub_au_mu_);
                    auto it = sub_au_cache_.find(key);
                    if (it == sub_au_cache_.end() ||
                        it->second.incarnation != snapshot.incarnation)
                        break;
                    co_return false;
                }
                rlk.lock();
                {
                    std::lock_guard<std::mutex> lk(sub_au_mu_);
                    auto it = sub_au_cache_.find(key);
                    if (it == sub_au_cache_.end() ||
                        it->second.incarnation != snapshot.incarnation)
                        break;
                    if (it->second.generation != snapshot.generation)
                        continue;
                }
                snapshot.apply_to(base_buf.bytes());
            }

            const void* data = snapshot.dirty_count == slices_per_au
                                   ? snapshot.data.data()
                                   : base_buf.ptr;
            WriteAction action;
            bool ok = write(
                obj_id, lba_au, data, 1, /*allow_sync_flush=*/false, action,
                nullptr, snapshot.incarnation
            );
            if (ok) {
                break;
            }
            if (action == WriteAction::Error) {
                std::lock_guard<std::mutex> lk(sub_au_mu_);
                auto it = sub_au_cache_.find(key);
                if (it == sub_au_cache_.end() ||
                    it->second.incarnation != snapshot.incarnation)
                    break;
            }
            if (action == WriteAction::Quiesced) {
                rlk.unlock();
                co_await wait_writable(q);
                continue;
            }
            if (retry_flushes >= max_retry_flushes ||
                (action != WriteAction::Flush && action != WriteAction::Submit))
                co_return false;

            ++retry_flushes;
            rlk.unlock();
            uint64_t dummy_seq = flushed_seq_.load(std::memory_order_acquire);
            bool flushed =
                holds_flush_lane
                    ? co_await flush_wave(
                          q, /*do_fsync=*/true, dummy_seq,
                          /*allow_auto_compact=*/false
                      )
                    : co_await submit_flush(
                          q, /*do_fsync=*/true, /*drain_sub_au=*/false,
                          staged_seq_.load(std::memory_order_acquire),
                          /*reclaim_quarantine=*/true
                      );
            if (!flushed) {
                co_return false;
            }
            if (action == WriteAction::Flush &&
                co_await wait_quarantine_reclaim(q) != 0) {
                co_return false;
            }
        }
    }
    co_return true;
}

rawstd::Task<int> Store::Impl::wait_quarantine_reclaim(rawio::Queue& q) {
    // A further fsync cannot release an already durable run. Allow
    // outstanding reads to complete without blocking either queue.
    for (unsigned delay = 50;; delay *= 2) {
        {
            std::unique_lock lk(mu_);
            const auto before = quarantine_.size();
            drain_quarantine();
            if (quarantine_.size() < before || quarantine_.empty() ||
                quarantine_.front().free_after_lsn > reusable_lsn_)
                co_return 0;
        }
        if (delay > 6400)
            co_return EAGAIN;
        try {
            co_await q.timeout(delay);
        } catch (const std::system_error& e) {
            co_return e.code().value() == ENOTSUP ? EAGAIN : EIO;
        }
    }
}

rawstd::Task<int>
Store::Impl::retry_write_action(rawio::Queue& q, WriteAction action) {
    if (action == WriteAction::Quiesced) {
        co_await wait_writable(q);
        co_return faulted() ? EIO : 0;
    }
    if (action == WriteAction::Submit || action == WriteAction::Drain) {
        bool ok = co_await submit_flush(
            q, /*do_fsync=*/false, action == WriteAction::Drain, 0
        );
        co_return ok ? 0 : EIO;
    }
    if (action == WriteAction::Flush) {
        if (!co_await submit_flush(
                q, /*do_fsync=*/true, /*drain_sub_au=*/false,
                staged_seq_.load(std::memory_order_acquire),
                /*reclaim_quarantine=*/true
            ))
            co_return EIO;
        co_return co_await wait_quarantine_reclaim(q);
    }
    co_return EIO;
}

bool Store::Impl::valid_byte_range(
    uint32_t obj_id, uint64_t offset, size_t len, uint64_t* out_incarnation,
    uint64_t expected_incarnation
) const {
    std::shared_lock lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return false;
    if (expected_incarnation != 0 &&
        it->second.incarnation != expected_incarnation)
        return false;
    const uint64_t bytes =
        static_cast<uint64_t>(it->second.live.size_aus()) * cfg_.au_size;
    if (offset > bytes || len > bytes - offset)
        return false;
    if (out_incarnation)
        *out_incarnation = it->second.incarnation;
    return true;
}

bool Store::Impl::write_bytes_impl(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len, bool,
    WriteAction& action, size_t* completed_bytes,
    StagingReservation* reservation, uint64_t expected_incarnation,
    uint64_t* out_incarnation, bool try_lock_rmw
) {
    action = WriteAction::Error;
    if (completed_bytes)
        *completed_bytes = 0;
    if (faulted() || len == 0 || len > UINT64_MAX - byte_off) {
        return false;
    }
    // A single aligned AU is validated under the write lock in write().
    // Larger requests must validate the entire range before the first batch.
    const bool single = cfg_.au_size == block_align && len == block_align &&
                        byte_off % block_align == 0;
    uint64_t incarnation = expected_incarnation;
    if (single) {
        if (byte_off / block_align >= UINT32_MAX)
            return false;
    } else if (!valid_byte_range(
                   obj_id, byte_off, len, &incarnation, expected_incarnation
               )) {
        return false;
    }
    if (out_incarnation && incarnation != 0)
        *out_incarnation = incarnation;

    if ((byte_off % block_align) != 0 || (len % block_align) != 0) {
        return false;
    }

    const auto* bytes = static_cast<const uint8_t*>(buf);

    // Reserve the entire request whenever it fits in one staging buffer.
    // Splitting it earlier can expose a prefix on ENOSPC or submit failure.
    if (cfg_.au_size == block_align) {
        static_assert(max_staging_slots <= UINT16_MAX);
        size_t pos = 0;
        while (pos < len) {
            uint32_t lba =
                static_cast<uint32_t>((byte_off + pos) / block_align);
            auto count = static_cast<uint16_t>(
                std::min<size_t>(staging_slots_, (len - pos) / block_align)
            );
            size_t first = rmw_stripe(obj_id, lba);
            for (;;) {
                bool wrote = false;
                if (count == 1) {
                    std::unique_lock<RmwMutex> lock(
                        rmw_locks_[first], std::defer_lock
                    );
                    if (try_lock_rmw) {
                        if (!lock.try_lock()) {
                            action = WriteAction::Submit;
                            return false;
                        }
                    } else {
                        lock.lock();
                    }
                    wrote = write(
                        obj_id, lba, bytes + pos, 1, false, action, reservation,
                        incarnation, out_incarnation
                    );
                } else {
                    auto locks =
                        lock_rmw_range(obj_id, lba, count, try_lock_rmw);
                    if (!locks.owns_lock()) {
                        action = WriteAction::Submit;
                        return false;
                    }
                    wrote = write(
                        obj_id, lba, bytes + pos, count, false, action,
                        reservation, incarnation, out_incarnation
                    );
                }
                if (wrote)
                    break;
                return false;
            }
            if (reservation)
                *reservation = {};
            pos += count * block_align;
            if (completed_bytes)
                *completed_bytes = pos;
        }
        return true;
    }

    // Sub-AU path (e.g. 4 KiB writes on a 64 KiB+ HDD store): coalesce in RAM
    // overlay!
    uint32_t slices_per_au = cfg_.au_size / block_align;

    size_t pos = 0;
    while (pos < len) {
        uint64_t cur_off = byte_off + pos;
        uint32_t lba_au = static_cast<uint32_t>(cur_off / cfg_.au_size);
        uint32_t in_au = static_cast<uint32_t>(cur_off % cfg_.au_size);
        uint32_t take = static_cast<uint32_t>(
            std::min<size_t>(len - pos, cfg_.au_size - in_au)
        );

        if (in_au == 0 && len - pos >= cfg_.au_size) {
            auto count = static_cast<uint16_t>(
                std::min<size_t>(staging_slots_, (len - pos) / cfg_.au_size)
            );
            for (;;) {
                bool wrote = false;
                if (count == 1) {
                    std::lock_guard<RmwMutex> rlk(
                        rmw_locks_[rmw_stripe(obj_id, lba_au)]
                    );
                    wrote = write(
                        obj_id, lba_au, bytes + pos, 1, false, action,
                        reservation, incarnation, out_incarnation
                    );
                } else {
                    auto locks =
                        lock_rmw_range(obj_id, lba_au, count, try_lock_rmw);
                    if (!locks.owns_lock()) {
                        action = WriteAction::Submit;
                        return false;
                    }
                    wrote = write(
                        obj_id, lba_au, bytes + pos, count, false, action,
                        reservation, incarnation, out_incarnation
                    );
                }
                if (wrote)
                    break;
                return false;
            }
            if (reservation)
                *reservation = {};
            pos += static_cast<size_t>(count) * cfg_.au_size;
            if (completed_bytes)
                *completed_bytes = pos;
            continue;
        } else {
            uint64_t key = (static_cast<uint64_t>(obj_id) << 32) | lba_au;
            for (;;) {
                bool wrote = true;
                {
                    std::lock_guard<RmwMutex> rlk(
                        rmw_locks_[rmw_stripe(obj_id, lba_au)]
                    );
                    std::vector<uint8_t> ready_full_au;
                    {
                        std::shared_lock olk(mu_);
                        auto obj = objects_.find(obj_id);
                        if (faulted() || obj == objects_.end() ||
                            (incarnation != 0 &&
                             obj->second.incarnation != incarnation) ||
                            lba_au >= obj->second.live.size_aus()) {
                            return false;
                        }
                        std::lock_guard<std::mutex> lk(sub_au_mu_);
                        uint32_t s_start = in_au / block_align;
                        uint32_t s_count = take / block_align;
                        auto it = sub_au_cache_.find(key);
                        uint32_t new_dirty = it == sub_au_cache_.end()
                                                 ? s_count
                                                 : it->second.dirty_count;
                        if (it != sub_au_cache_.end()) {
                            for (uint32_t s = 0; s < s_count; ++s) {
                                if (!it->second.test(s_start + s))
                                    ++new_dirty;
                            }
                        }
                        if (new_dirty == slices_per_au) {
                            // Build the completed AU without mutating
                            // sub_au_cache_ so a failed write() preserves the
                            // prior cache entry.
                            ready_full_au =
                                it == sub_au_cache_.end()
                                    ? std::vector<uint8_t>(cfg_.au_size, 0)
                                    : it->second.data;
                            std::memcpy(
                                ready_full_au.data() + in_au, bytes + pos, take
                            );
                        } else if (it == sub_au_cache_.end() &&
                                   sub_au_cache_bytes_ + cfg_.au_size >
                                       max_sub_au_cache_bytes) {
                            // Enforce RAM cap atomically under sub_au_mu_.
                            action = WriteAction::Drain;
                            wrote = false;
                        } else if (it == sub_au_cache_.end() &&
                                   !has_data_space_locked(1)) {
                            action = quarantine_.empty() ? WriteAction::NoSpace
                                                         : WriteAction::Flush;
                            wrote = false;
                        } else {
                            auto& entry = sub_au_cache_[key];
                            if (entry.data.empty()) {
                                entry.init(cfg_.au_size, slices_per_au);
                                sub_au_cache_bytes_ += entry.data.size();
                                sub_au_active_.fetch_add(
                                    1, std::memory_order_release
                                );
                            }
                            entry.incarnation = obj->second.incarnation;
                            entry.generation = ++next_sub_au_generation_;
                            std::memcpy(
                                entry.data.data() + in_au, bytes + pos, take
                            );
                            for (uint32_t s = 0; s < s_count; ++s) {
                                entry.set(s_start + s);
                            }
                            staged_seq_.fetch_add(1, std::memory_order_acq_rel);
                            bump_rmw_gen(obj_id, lba_au, 1);
                        }
                    }
                    if (!ready_full_au.empty()) {
                        // Entire AU coalesced in RAM -> write directly with
                        // ZERO RMW!
                        wrote = write(
                            obj_id, lba_au, ready_full_au.data(), 1, false,
                            action, nullptr, incarnation
                        );
                    }
                }
                if (wrote)
                    break;
                return false;
            }
        }
        pos += take;
        if (completed_bytes)
            *completed_bytes = pos;
    }
    return true;
}

std::optional<WriteResult> Store::Impl::try_write_bytes(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
) {
    if ((byte_off % block_align) != 0 || (len % block_align) != 0) {
        return std::nullopt;
    }
    // Let large aligned writes take the async direct-pwrite path in
    // write_bytes() to bypass the 4 MiB staging memcpy and flush_lane_.
    if (cfg_.au_size == block_align && len >= direct_write_min_bytes &&
        (reinterpret_cast<uintptr_t>(buf) % block_align) == 0 &&
        (len / block_align) <= UINT16_MAX) {
        return std::nullopt;
    }
    // Only attempt the non-blocking fast path when the entire request fits in
    // one 4 KiB-AU staging batch and compaction is not quiescing writes.
    if (cfg_.au_size != block_align ||
        len > static_cast<size_t>(staging_slots_) * block_align ||
        compact_quiesce_.load(std::memory_order_acquire)) {
        return std::nullopt;
    }
    WriteAction action;
    size_t completed = 0;
    if (write_bytes_impl(
            obj_id, byte_off, buf, len, false, action, &completed, nullptr, 0,
            nullptr, /*try_lock_rmw=*/true
        )) {
        return WriteResult{0};
    }
    if (action == WriteAction::Error || action == WriteAction::NoSpace) {
        return WriteResult{action == WriteAction::NoSpace ? ENOSPC : EIO};
    }
    assert(completed == 0);
    return std::nullopt;
}

rawstd::Task<WriteResult> Store::Impl::write_large_direct_bytes(
    rawio::Queue& q, uint32_t obj_id, uint64_t byte_off, const void* buf,
    size_t len, uint64_t expected_incarnation
) {
    if (faulted() || len == 0 || len > UINT64_MAX - byte_off)
        co_return WriteResult{EIO};
    const uint64_t lba64 = byte_off / block_align;
    const uint64_t aus64 = len / block_align;
    if (lba64 > UINT32_MAX || aus64 == 0 || aus64 > UINT16_MAX ||
        aus64 > UINT32_MAX - lba64) {
        co_return WriteResult{EIO};
    }
    const uint32_t lba_au = static_cast<uint32_t>(lba64);
    const uint16_t len_aus = static_cast<uint16_t>(aus64);
    const auto* bytes = static_cast<const uint8_t*>(buf);

    SmallRuns runs;
    uint64_t incarnation = expected_incarnation;
    for (;;) {
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            co_await wait_writable(q);
            continue;
        }
        bool need_quarantine_flush = false;
        int err = 0;
        {
            std::unique_lock lk(mu_);
            if (compact_quiesce_.load(std::memory_order_acquire))
                continue;
            auto it = objects_.find(obj_id);
            if (faulted() || it == objects_.end() ||
                (expected_incarnation != 0 &&
                 it->second.incarnation != expected_incarnation) ||
                !it->second.contains(lba_au, len_aus)) {
                err = EIO;
            } else {
                if (incarnation == 0)
                    incarnation = it->second.incarnation;
                uint32_t reserved_aus = reserved_meta_aus_locked();
                if (free_aus_ < reserved_aus + len_aus) {
                    if (!quarantine_.empty()) {
                        stats_.quarantine_flushes++;
                        need_quarantine_flush = true;
                    } else {
                        err = ENOSPC;
                    }
                } else {
                    runs.clear();
                    if (!alloc_aus_locked(obj_id, len_aus, runs)) {
                        err = ENOSPC;
                    }
#ifdef RAWLOG_TESTING
                    else {
                        pending_direct_runs_.push_back(&runs);
                    }
#endif
                }
            }
        }
        if (err != 0)
            co_return WriteResult{err};
        if (need_quarantine_flush) {
            if (int error = co_await retry_write_action(q, WriteAction::Flush))
                co_return WriteResult{error};
            continue;
        }
        break;
    }

    auto release_uncommitted_runs = [&]() {
        std::unique_lock lk(mu_);
#ifdef RAWLOG_TESTING
        std::erase(pending_direct_runs_, &runs);
#endif
        for (size_t ri = 0; ri < runs.size(); ++ri) {
            clear_used_bits(runs[ri].pba, runs[ri].len);
        }
    };

    // Compute per-run hashes and write directly to disk outside mu_ and
    // without touching staging_ or flush_lane_.
    std::array<uint64_t, 8> inline_hashes;
    std::vector<uint64_t> overflow_hashes;
    uint64_t* run_hashes = inline_hashes.data();
    bool io_ok = false;
    try {
        if (runs.size() > inline_hashes.size()) {
            overflow_hashes.resize(runs.size());
            run_hashes = overflow_hashes.data();
        }
        if (runs.size() == 1) {
            const auto& r = runs[0];
            const size_t run_bytes = static_cast<size_t>(r.len) * cfg_.au_size;
            run_hashes[0] = XXH3_64bits(bytes, run_bytes);
            if (!faulted()) {
                detail::WriteAttempt attempt(faulted_);
                io_ok = attempt.finish(
                    co_await pwrite_exact(
                        q, fd_, pba_to_disk_offset(r.pba),
                        const_cast<uint8_t*>(bytes), run_bytes
                    )
                );
            }
        } else {
            std::vector<IoRequest> reqs;
            reqs.reserve(runs.size());
            size_t off_bytes = 0;
            for (size_t ri = 0; ri < runs.size(); ++ri) {
                const auto& r = runs[ri];
                const size_t run_bytes =
                    static_cast<size_t>(r.len) * cfg_.au_size;
                run_hashes[ri] = XXH3_64bits(bytes + off_bytes, run_bytes);
                reqs.push_back(
                    {IoRequest::Op::WRITE, pba_to_disk_offset(r.pba),
                     static_cast<uint32_t>(run_bytes),
                     const_cast<uint8_t*>(bytes + off_bytes)}
                );
                off_bytes += run_bytes;
            }
            if (!faulted()) {
                detail::WriteAttempt attempt(faulted_);
                io_ok = attempt.finish(co_await submit_batch(q, fd_, reqs));
            }
        }
    } catch (...) {
        io_ok = false;
    }

    if (!io_ok || faulted()) {
        release_uncommitted_runs();
        co_return WriteResult{EIO};
    }

    bool trigger_flush = false;
    bool trigger_reclaim = false;
    for (;;) {
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            co_await wait_writable(q);
            continue;
        }
        std::unique_lock lk(mu_);
        if (compact_quiesce_.load(std::memory_order_acquire))
            continue;
#ifdef RAWLOG_TESTING
        std::erase(pending_direct_runs_, &runs);
#endif
        auto it = objects_.find(obj_id);
        if (faulted() || it == objects_.end() ||
            it->second.incarnation != incarnation ||
            !it->second.contains(lba_au, len_aus)) {
            for (size_t ri = 0; ri < runs.size(); ++ri) {
                clear_used_bits(runs[ri].pba, runs[ri].len);
            }
            co_return WriteResult{EIO};
        }
        auto& obj = it->second;
        ++unsynced_write_gen_;
        const uint8_t sidx = active_staging_;
        auto& stg = staging_[sidx];
        uint32_t cur_lba = lba_au;
        for (size_t ri = 0; ri < runs.size(); ++ri) {
            const auto& r = runs[ri];
            apply_live_overwrite(
                obj, cur_lba, r.len, r.pba, obj.cur_gen, true, sidx
            );
            MetaRecord rec{};
            rec.op = static_cast<uint8_t>(MetaOp::PUT);
            rec.len_aus = r.len;
            rec.obj_id = obj_id;
            rec.lba_au = cur_lba;
            rec.pba_au = r.pba;
            rec.aux0 = obj.cur_gen;
            rec.data_hash = run_hashes[ri];
            stg.push_meta(rec, /*cont=*/ri > 0);
            cur_lba += r.len;
        }
        record_staged_seq_locked(stg);
        stats_.writes_total++;
        stats_.write_aus_total += len_aus;
        bump_rmw_gen(obj_id, lba_au, len_aus);
        const uint32_t reserved_aus = reserved_meta_aus_locked();
        const uint32_t proactive_headroom = std::max<uint32_t>(
            4u * staging_slots_, static_cast<uint32_t>(std::min<uint64_t>(
                                     UINT32_MAX, total_data_aus_ / 8u
                                 ))
        );
        const bool low_free = !quarantine_.empty() &&
                              free_aus_ < reserved_aus + proactive_headroom;
        if (low_free && !proactive_reclaim_in_flight_.exchange(
                            true, std::memory_order_acq_rel
                        )) {
            trigger_reclaim = true;
        } else {
            trigger_flush = (stg.meta.size() >= staging_slots_);
        }
        break;
    }

    if (trigger_reclaim) {
        struct ReclaimFlagGuard {
            std::atomic<bool>& flag;
            ~ReclaimFlagGuard() {
                flag.store(false, std::memory_order_release);
            }
        } guard{proactive_reclaim_in_flight_};
        if (!co_await submit_flush(
                q, /*do_fsync=*/true, /*drain_sub_au=*/false, /*want_seq=*/0,
                /*reclaim_quarantine=*/true
            ))
            co_return WriteResult{EIO};
        bool need_second_barrier = false;
        {
            std::shared_lock lk(mu_);
            const uint32_t reserved_aus = reserved_meta_aus_locked();
            const uint32_t proactive_headroom = std::max<uint32_t>(
                4u * staging_slots_, static_cast<uint32_t>(std::min<uint64_t>(
                                         UINT32_MAX, total_data_aus_ / 8u
                                     ))
            );
            need_second_barrier =
                !quarantine_.empty() &&
                free_aus_ < reserved_aus + proactive_headroom &&
                quarantine_.front().free_after_lsn > reusable_lsn_;
        }
        if (need_second_barrier) {
            if (!co_await submit_flush(
                    q, /*do_fsync=*/true, /*drain_sub_au=*/false,
                    /*want_seq=*/0, /*reclaim_quarantine=*/true
                ))
                co_return WriteResult{EIO};
        }
    } else if (trigger_flush) {
        if (!co_await submit_flush(
                q, /*do_fsync=*/false, /*drain_sub_au=*/false, /*want_seq=*/0,
                /*reclaim_quarantine=*/false
            ))
            co_return WriteResult{EIO};
    }
    co_return WriteResult{0};
}

rawstd::Task<WriteResult> Store::Impl::write_bytes(
    rawio::Queue& q, uint32_t obj_id, uint64_t byte_off, const void* buf,
    size_t len, uint64_t expected_incarnation
) {
    if ((byte_off % block_align) != 0 || (len % block_align) != 0) {
        uint64_t incarnation = expected_incarnation;
        if (faulted() || len == 0 || len > UINT64_MAX - byte_off ||
            !valid_byte_range(
                obj_id, byte_off, len, &incarnation, expected_incarnation
            )) {
            co_return WriteResult{EIO};
        }
        co_return co_await write_unaligned_bytes(
            q, obj_id, byte_off, buf, len, incarnation
        );
    }

    if (cfg_.au_size == block_align && len >= direct_write_min_bytes &&
        (reinterpret_cast<uintptr_t>(buf) % block_align) == 0 &&
        (len / block_align) <= UINT16_MAX) {
        co_return co_await write_large_direct_bytes(
            q, obj_id, byte_off, buf, len, expected_incarnation
        );
    }

    WriteAction action;
    size_t pos = 0;
    uint64_t incarnation = expected_incarnation;
    if (write_bytes_impl(
            obj_id, byte_off, buf, len, false, action, &pos, nullptr,
            expected_incarnation, &incarnation
        )) {
        co_return WriteResult{0};
    }
    if (action == WriteAction::Error || action == WriteAction::NoSpace) {
        co_return WriteResult{action == WriteAction::NoSpace ? ENOSPC : EIO};
    }
    if (incarnation == 0 &&
        !valid_byte_range(obj_id, byte_off, len, &incarnation)) {
        co_return WriteResult{EIO};
    }

    const auto* bytes = static_cast<const uint8_t*>(buf);
    StagingReservation reservation;
    for (;;) {
        if (int err = co_await retry_write_action(q, action))
            co_return WriteResult{err};
        size_t completed = 0;
        if (write_bytes_impl(
                obj_id, byte_off + pos, bytes + pos, len - pos, false, action,
                &completed, &reservation, incarnation
            )) {
            co_return WriteResult{0};
        }
        pos += completed;
        if (action == WriteAction::NoSpace)
            co_return WriteResult{ENOSPC};
        if (action == WriteAction::Error)
            co_return WriteResult{EIO};
    }
}

rawstd::Task<WriteResult> Store::Impl::write_unaligned_bytes(
    rawio::Queue& q, uint32_t obj_id, uint64_t byte_off, const void* buf,
    size_t len, uint64_t expected_incarnation
) {
    const auto* bytes = static_cast<const uint8_t*>(buf);
    size_t pos = 0;
    while (pos < len) {
        uint64_t cur_off = byte_off + pos;
        uint64_t sector_off = (cur_off / block_align) * block_align;
        uint32_t in_sector = static_cast<uint32_t>(cur_off - sector_off);
        uint32_t take = static_cast<uint32_t>(
            std::min<size_t>(len - pos, block_align - in_sector)
        );
        if (in_sector == 0 && take == block_align) {
            size_t aligned_len = ((len - pos) / block_align) * block_align;
            size_t done = 0;
            StagingReservation reservation;
            for (;;) {
                WriteAction action = WriteAction::Error;
                size_t completed = 0;
                if (write_bytes_impl(
                        obj_id, cur_off + done, bytes + pos + done,
                        aligned_len - done, false, action, &completed,
                        &reservation, expected_incarnation
                    )) {
                    break;
                }
                done += completed;
                if (action == WriteAction::NoSpace)
                    co_return WriteResult{ENOSPC};
                if (action == WriteAction::Error)
                    co_return WriteResult{EIO};
                if (int err = co_await retry_write_action(q, action))
                    co_return WriteResult{err};
            }
            pos += aligned_len;
            continue;
        }

        uint32_t lba_au = static_cast<uint32_t>(sector_off / cfg_.au_size);
        size_t stripe = rmw_stripe(obj_id, lba_au);
        uint64_t key = (static_cast<uint64_t>(obj_id) << 32) | lba_au;
        AlignedBuffer sector(block_align, block_align);

        for (;;) {
            if (compact_quiesce_.load(std::memory_order_acquire)) {
                co_await wait_writable(q);
                continue;
            }
            uint64_t g0 = 0;
            {
                std::lock_guard<RmwMutex> rlk(rmw_locks_[stripe]);
                g0 = rmw_gen_[stripe].load(std::memory_order_acquire);
            }
            if (!co_await read_bytes(
                    q, obj_id, sector_off, sector.ptr, block_align,
                    gen_infinity, expected_incarnation
                )) {
                co_return WriteResult{EIO};
            }
            std::memcpy(sector.bytes() + in_sector, bytes + pos, take);

            WriteAction action = WriteAction::Error;
            bool need_drain = false;
            bool need_action = false;
            bool conflict = false;
            int fail_err = 0;
            {
                std::lock_guard<RmwMutex> rlk(rmw_locks_[stripe]);
                if (rmw_gen_[stripe].load(std::memory_order_acquire) != g0) {
                    conflict = true;
                } else if (cfg_.au_size == block_align) {
#ifdef RAWLOG_TESTING
                    if (test_hooks::before_rmw_publish)
                        test_hooks::before_rmw_publish();
#endif
                    if (!write(
                            obj_id, lba_au, sector.ptr, 1, false, action,
                            nullptr, expected_incarnation, nullptr, g0
                        )) {
                        if (action == WriteAction::Conflict) {
                            conflict = true;
                        } else if (action == WriteAction::Submit ||
                                   action == WriteAction::Flush ||
                                   action == WriteAction::Quiesced) {
                            need_action = true;
                        } else {
                            fail_err =
                                action == WriteAction::NoSpace ? ENOSPC : EIO;
                        }
                    }
                } else if (compact_quiesce_.load(std::memory_order_acquire)) {
                    action = WriteAction::Quiesced;
                    need_action = true;
                } else {
                    std::shared_lock olk(mu_);
                    auto obj = objects_.find(obj_id);
                    if (faulted() || obj == objects_.end() ||
                        (expected_incarnation != 0 &&
                         obj->second.incarnation != expected_incarnation) ||
                        lba_au >= obj->second.live.size_aus()) {
                        fail_err = EIO;
                    } else {
                        std::lock_guard<std::mutex> lk(sub_au_mu_);
                        auto it = sub_au_cache_.find(key);
                        if (it == sub_au_cache_.end() &&
                            sub_au_cache_bytes_ + cfg_.au_size >
                                max_sub_au_cache_bytes) {
                            need_drain = true;
                        } else if (it == sub_au_cache_.end() &&
                                   !has_data_space_locked(1)) {
                            if (quarantine_.empty()) {
                                fail_err = ENOSPC;
                            } else {
                                action = WriteAction::Flush;
                                need_action = true;
                            }
                        } else {
                            if (it == sub_au_cache_.end()) {
                                it = sub_au_cache_.emplace(key, SubAuEntry{})
                                         .first;
                                it->second.init(
                                    cfg_.au_size, cfg_.au_size / block_align
                                );
                                sub_au_cache_bytes_ += it->second.data.size();
                                sub_au_active_.fetch_add(
                                    1, std::memory_order_release
                                );
                            }
                            it->second.incarnation = obj->second.incarnation;
                            it->second.generation = ++next_sub_au_generation_;
                            std::memcpy(
                                it->second.data.data() +
                                    (sector_off % cfg_.au_size),
                                sector.ptr, block_align
                            );
                            it->second.set(
                                static_cast<uint32_t>(
                                    (sector_off % cfg_.au_size) / block_align
                                )
                            );
                            staged_seq_.fetch_add(1, std::memory_order_acq_rel);
                            bump_rmw_gen(obj_id, lba_au, 1);
                        }
                    }
                }
            }
            if (fail_err)
                co_return WriteResult{fail_err};
            if (conflict)
                continue;
            if (need_action) {
                if (int err = co_await retry_write_action(q, action))
                    co_return WriteResult{err};
                continue;
            }
            if (need_drain) {
                if (!co_await submit_flush(
                        q, /*do_fsync=*/false, /*drain_sub_au=*/true, 0
                    ))
                    co_return WriteResult{EIO};
                continue;
            }
            break;
        }
        pos += take;
    }
    co_return WriteResult{0};
}

// A validated live read covered by one cache entry needs no base mapping.
// Copy under the cache lock so a concurrent drain cannot retire slices
// between the coverage check and the copy.
bool Store::Impl::try_read_cached(
    uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
    uint64_t expected_incarnation
) const {
    if (sub_au_active_.load(std::memory_order_acquire) == 0)
        return false;
    const auto offset = static_cast<uint32_t>(byte_off % cfg_.au_size);
    if (len > cfg_.au_size - offset)
        return false;
    const auto key =
        (static_cast<uint64_t>(obj_id) << 32) | (byte_off / cfg_.au_size);
    std::shared_lock olk(mu_);
    auto oit = objects_.find(obj_id);
    if (oit == objects_.end() ||
        (expected_incarnation != 0 &&
         oit->second.incarnation != expected_incarnation))
        return false;
    const uint64_t bytes =
        static_cast<uint64_t>(oit->second.live.size_aus()) * cfg_.au_size;
    if (byte_off > bytes || len > bytes - byte_off)
        return false;
    std::lock_guard<std::mutex> lk(sub_au_mu_);
    auto it = sub_au_cache_.find(key);
    if (it == sub_au_cache_.end())
        return false;
    const auto& entry = it->second;
    for (auto off = offset; off < offset + len; off += block_align) {
        if (!entry.test(off / block_align))
            return false;
    }
    std::memcpy(buf, entry.data.data() + offset, len);
    reads_total_.fetch_add(1, std::memory_order_relaxed);
    return true;
}

// Called under mu_ while resolving the base PBA for a single live AU.
// A drain can retire the overlay before that disk read completes.
void Store::Impl::capture_overlay_locked(
    uint32_t obj_id, uint32_t lba_au, ReadOverlay& overlay
) const {
    std::lock_guard<std::mutex> lk(sub_au_mu_);
    auto it =
        sub_au_cache_.find((static_cast<uint64_t>(obj_id) << 32) | lba_au);
    if (it == sub_au_cache_.end())
        return;

    const auto& entry = it->second;
    const auto end = overlay.offset + overlay.length;
    for (auto off = overlay.offset; off < end; off += block_align) {
        if (!entry.test(off / block_align))
            continue;
        if (overlay.slices.empty())
            overlay.slices.reserve(
                std::min(entry.dirty_count, overlay.length / block_align)
            );
        overlay.slices.emplace_back(off, entry.data.data() + off);
    }
}

rawstd::Task<IoResult> Store::Impl::read_bytes(
    rawio::Queue& q, uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
    uint64_t snap_gen, uint64_t expected_incarnation
) {
    if (!faulted() && len != 0 && (byte_off % cfg_.au_size) == 0 &&
        (len % cfg_.au_size) == 0 && byte_off / cfg_.au_size <= UINT32_MAX &&
        len / cfg_.au_size <= UINT16_MAX &&
        (snap_gen != gen_infinity ||
         sub_au_active_.load(std::memory_order_acquire) == 0)) {
        return read_impl(
            q, obj_id, static_cast<uint32_t>(byte_off / cfg_.au_size), buf,
            static_cast<uint16_t>(len / cfg_.au_size), snap_gen, nullptr,
            expected_incarnation
        );
    }
    return read_bytes_slow(
        q, obj_id, byte_off, buf, len, snap_gen, expected_incarnation
    );
}

rawstd::Task<IoResult> Store::Impl::read_bytes_slow(
    rawio::Queue& q, uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
    uint64_t snap_gen, uint64_t expected_incarnation
) {
    if (faulted() || len == 0 || (byte_off % block_align) != 0 ||
        (len % block_align) != 0) {
        co_return IoResult{EIO};
    }
    if (snap_gen == gen_infinity &&
        try_read_cached(obj_id, byte_off, buf, len, expected_incarnation)) {
        co_return IoResult{0};
    }

    uint64_t inc = expected_incarnation;
    if (!valid_byte_range(obj_id, byte_off, len, &inc, expected_incarnation)) {
        co_return IoResult{EIO};
    }

    auto* out = static_cast<uint8_t*>(buf);
    AlignedBuffer tmp(
        cfg_.au_size, block_align, AlignedBuffer::Init::Overwrite
    );
    size_t pos = 0;
    while (pos < len) {
        uint64_t cur_off = byte_off + pos;
        uint64_t au_off = (cur_off / cfg_.au_size) * cfg_.au_size;
        uint32_t lba_au = static_cast<uint32_t>(au_off / cfg_.au_size);
        uint32_t in_au = static_cast<uint32_t>(cur_off - au_off);
        uint32_t take = static_cast<uint32_t>(
            std::min<size_t>(len - pos, cfg_.au_size - in_au)
        );

        ReadOverlay overlay{in_au, take, {}};
        auto r = co_await read_impl(
            q, obj_id, lba_au, tmp.ptr, 1, snap_gen,
            snap_gen == gen_infinity ? &overlay : nullptr, inc
        );
        if (!r)
            co_return IoResult{faulted() ? EIO : r.error};
        overlay.apply_to(tmp.bytes());
        std::memcpy(out + pos, tmp.bytes() + in_au, take);
        pos += take;
    }
    co_return IoResult{faulted() ? EIO : 0};
}

bool Store::Impl::lookup_staged_slot(uint32_t pba, uint8_t* dst) const {
    for (int idx = 0; idx < 2; ++idx) {
        uint8_t sidx = static_cast<uint8_t>((active_staging_ + idx) & 1);
        const auto& stg = staging_[sidx];
        const auto* he = stg.find_pba(pba);
        if (he) {
            std::memcpy(
                dst,
                stg.buf.bytes() + static_cast<size_t>(he->slot) * cfg_.au_size,
                cfg_.au_size
            );
            return true;
        }
    }
    return false;
}

rawstd::Task<IoResult> Store::Impl::read(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, void* buf,
    uint16_t len_aus, uint64_t snap_gen
) {
    return read_impl(q, obj_id, lba_au, buf, len_aus, snap_gen, nullptr);
}

rawstd::Task<IoResult> Store::Impl::read_impl(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, void* buf,
    uint16_t len_aus, uint64_t snap_gen, ReadOverlay* overlay,
    uint64_t expected_incarnation, bool include_sub_au
) {
    if (faulted() || len_aus == 0)
        co_return IoResult{EIO};

    struct AuOverlay {
        uint8_t* dst;
        ReadOverlay overlay;
    };
    struct DiskPiece {
        uint64_t disk_off;
        uint32_t bytes;
        uint8_t* dst;
    };
    struct MergedGroup {
        size_t first_idx = 0;
        size_t count = 0;
        uint64_t disk_off = 0;
        uint32_t total_bytes = 0;
    };
    struct ReaderPin {
        const Store::Impl* store = nullptr;
        unsigned bank = 0;
        ReaderPin() = default;
        ReaderPin(const ReaderPin&) = delete;
        ReaderPin& operator=(const ReaderPin&) = delete;
        void pin(const Store::Impl* s) noexcept {
            bank = s->reader_bank_;
            s->reader_pins_[bank].fetch_add(1, std::memory_order_relaxed);
            store = s;
        }
        void release() noexcept {
            if (store) {
                store->reader_pins_[bank].fetch_sub(
                    1, std::memory_order_release
                );
                store = nullptr;
            }
        }
        ~ReaderPin() { release(); }
    } reader_pin;

    const bool aligned = (reinterpret_cast<uintptr_t>(buf) % block_align) == 0;

    // Zero-allocation fast path for contiguous aligned reads without overlays
    // (covers 4 KiB random reads, 8/16 KiB mixed reads, 128 KiB & 1 MiB seq).
    if (aligned && !overlay &&
        (len_aus == 1 || (len_aus <= 256 && snap_gen == gen_infinity)) &&
        (snap_gen != gen_infinity ||
         sub_au_active_.load(std::memory_order_acquire) == 0)) {
        uint64_t disk_off = 0;
        const size_t total_bytes = static_cast<size_t>(len_aus) * cfg_.au_size;
        bool need_disk = false;
        bool fast_handled = false;
        int fast_err = 0;
        {
            std::shared_lock lk(mu_);
            auto it = objects_.find(obj_id);
            if (it == objects_.end() ||
                (expected_incarnation != 0 &&
                 it->second.incarnation != expected_incarnation) ||
                !it->second.has_generation(snap_gen)) {
                fast_err = ENOENT;
                fast_handled = true;
            } else if (!it->second.contains(lba_au, len_aus)) {
                fast_err = EIO;
                fast_handled = true;
            } else if (len_aus == 1) {
                fast_handled = true;
                const auto& obj = it->second;
                uint32_t pba = obj.resolve_pba(lba_au, snap_gen);
                if (pba == invalid_pba) {
                    std::memset(buf, 0, cfg_.au_size);
                } else if ((staging_[0].used != 0 || staging_[1].used != 0) &&
                           lookup_staged_slot(
                               pba, static_cast<uint8_t*>(buf)
                           )) {
                    // Served directly from staging buffer.
                } else {
                    disk_off = pba_to_disk_offset(pba);
                    need_disk = true;
                    reader_pin.pin(this);
                }
            } else {
                const auto& obj = it->second;
                const bool any_staged =
                    staging_[0].used != 0 || staging_[1].used != 0;
                std::array<uint32_t, 256> pbas;
                obj.live.lookup_pbas(lba_au, len_aus, pbas.data());
                const uint32_t pba0 = pbas[0];
                if (pba0 == invalid_pba) {
                    bool all_zero = true;
                    for (uint16_t k = 1; k < len_aus; ++k) {
                        if (pbas[k] != invalid_pba) {
                            all_zero = false;
                            break;
                        }
                    }
                    if (all_zero) {
                        std::memset(buf, 0, total_bytes);
                        fast_handled = true;
                    }
                } else {
                    bool contig = true;
                    for (uint16_t k = 1; k < len_aus; ++k) {
                        if (static_cast<uint64_t>(pbas[k]) !=
                            static_cast<uint64_t>(pba0) + k) {
                            contig = false;
                            break;
                        }
                    }
                    if (contig && any_staged) {
                        for (uint16_t k = 0; k < len_aus; ++k) {
                            if (staging_[0].find_pba(pba0 + k) != nullptr ||
                                staging_[1].find_pba(pba0 + k) != nullptr) {
                                contig = false;
                                break;
                            }
                        }
                    }
                    if (contig) {
                        disk_off = pba_to_disk_offset(pba0);
                        need_disk = true;
                        fast_handled = true;
                        reader_pin.pin(this);
                    }
                }
            }
        }
        if (fast_handled) {
            if (fast_err)
                co_return IoResult{faulted() ? EIO : fast_err};
            if (!need_disk) {
                reads_total_.fetch_add(1, std::memory_order_relaxed);
                co_return IoResult{faulted() ? EIO : 0};
            }
            bool io_ok = false;
            bool need_retry = false;
            size_t short_got = 0;
            try {
                size_t got = co_await q.pread(
                    fd_, buf, total_bytes, static_cast<off_t>(disk_off)
                );
                if (got == total_bytes) {
                    io_ok = true;
                } else if (got > 0) {
                    short_got = got;
                    need_retry = true;
                }
            } catch (const std::system_error& e) {
                if (e.code().value() == EINTR)
                    need_retry = true;
            } catch (...) {
            }
            if (need_retry) {
                io_ok = co_await pread_exact(
                    q, fd_, disk_off + short_got,
                    static_cast<uint8_t*>(buf) + short_got,
                    total_bytes - short_got
                );
            }
            reader_pin.release();
            bool ok = io_ok && !faulted();
            if (ok)
                reads_total_.fetch_add(1, std::memory_order_relaxed);
            co_return IoResult{ok ? 0 : EIO};
        }
    }

    std::vector<DiskPiece> pieces;
    std::vector<MergedGroup> groups;
    std::vector<AuOverlay> au_overlays;
    pieces.reserve(std::min<size_t>(len_aus, 64));
    int error = 0;

    {
        std::shared_lock lk(mu_);
        auto it = objects_.find(obj_id);
        if (it == objects_.end() ||
            (expected_incarnation != 0 &&
             it->second.incarnation != expected_incarnation) ||
            !it->second.has_generation(snap_gen)) {
            error = ENOENT;
        } else if (!it->second.contains(lba_au, len_aus)) {
            error = EIO;
        } else {
            auto* out = static_cast<uint8_t*>(buf);
            if (overlay) {
                capture_overlay_locked(obj_id, lba_au, *overlay);
            } else if (include_sub_au && snap_gen == gen_infinity &&
                       sub_au_active_.load(std::memory_order_acquire) != 0) {
                std::lock_guard<std::mutex> slk(sub_au_mu_);
                for (uint16_t k = 0; k < len_aus; ++k) {
                    auto sit = sub_au_cache_.find(
                        (static_cast<uint64_t>(obj_id) << 32) | (lba_au + k)
                    );
                    if (sit == sub_au_cache_.end())
                        continue;
                    ReadOverlay ov{0, cfg_.au_size, {}};
                    const auto& entry = sit->second;
                    ov.slices.reserve(entry.dirty_count);
                    for (uint32_t off = 0; off < cfg_.au_size;
                         off += block_align) {
                        if (entry.test(off / block_align))
                            ov.slices.emplace_back(
                                off, entry.data.data() + off
                            );
                    }
                    if (!ov.slices.empty()) {
                        au_overlays.push_back(
                            {out + static_cast<size_t>(k) * cfg_.au_size,
                             std::move(ov)}
                        );
                    }
                }
            }
            const auto& obj = it->second;
            const bool any_staged =
                staging_[0].used != 0 || staging_[1].used != 0;

            auto is_in_any_staging = [&](uint32_t pba) -> bool {
                return any_staged && (staging_[0].find_pba(pba) != nullptr ||
                                      staging_[1].find_pba(pba) != nullptr);
            };

            // Fast batch PBA lookup for live reads up to 256 AUs.
            std::array<uint32_t, 256> fast_pbas;
            const bool use_fast_pbas =
                (snap_gen == gen_infinity && len_aus <= fast_pbas.size());
            if (use_fast_pbas) {
                obj.live.lookup_pbas(lba_au, len_aus, fast_pbas.data());
            }
            auto resolve_pba = [&](uint16_t idx) -> uint32_t {
                return use_fast_pbas ? fast_pbas[idx]
                                     : obj.resolve_pba(lba_au + idx, snap_gen);
            };

            const uint16_t max_run = static_cast<uint16_t>(
                std::min<uint64_t>(UINT16_MAX, (1ULL << 30) / cfg_.au_size)
            );
            uint16_t i = 0;
            while (i < len_aus) {
                uint32_t pba = resolve_pba(i);
                if (pba == invalid_pba) {
                    std::memset(
                        out + static_cast<size_t>(i) * cfg_.au_size, 0,
                        cfg_.au_size
                    );
                    ++i;
                    continue;
                }
                if (any_staged &&
                    lookup_staged_slot(
                        pba, out + static_cast<size_t>(i) * cfg_.au_size
                    )) {
                    ++i;
                    continue;
                }
                uint16_t run = 1;
                while (run < max_run && i + run < len_aus) {
                    uint32_t npba = resolve_pba(static_cast<uint16_t>(i + run));
                    if (npba != invalid_pba &&
                        static_cast<uint64_t>(npba) ==
                            static_cast<uint64_t>(pba) + run &&
                        !is_in_any_staging(npba)) {
                        ++run;
                    } else {
                        break;
                    }
                }
                pieces.push_back(
                    {pba_to_disk_offset(pba),
                     static_cast<uint32_t>(run) * cfg_.au_size,
                     out + static_cast<size_t>(i) * cfg_.au_size}
                );
                i = static_cast<uint16_t>(i + run);
            }

            if (pieces.size() == 1) {
                groups.push_back({0, 1, pieces[0].disk_off, pieces[0].bytes});
            } else if (pieces.size() > 1) {
                constexpr uint64_t read_gap_limit = 64 * 1024;
                constexpr uint64_t read_max_merged_span = 256 * 1024;
                constexpr size_t read_max_iovecs = 64;
                std::sort(
                    pieces.begin(), pieces.end(),
                    [](const DiskPiece& a, const DiskPiece& b) {
                        return a.disk_off < b.disk_off;
                    }
                );
                size_t idx = 0;
                while (idx < pieces.size()) {
                    size_t first = idx;
                    uint64_t g_start = pieces[idx].disk_off;
                    uint64_t g_end = g_start + pieces[idx].bytes;
                    size_t iov_cnt = 1;
                    ++idx;
                    while (idx < pieces.size()) {
                        uint64_t next_off = pieces[idx].disk_off;
                        uint64_t next_end = next_off + pieces[idx].bytes;
                        if (next_off < g_end)
                            break;
                        uint64_t gap = next_off - g_end;
                        size_t need_iovs = (gap > 0 ? 1 : 0) + 1;
                        if (gap <= read_gap_limit &&
                            (next_end - g_start) <= read_max_merged_span &&
                            iov_cnt + need_iovs <= read_max_iovecs) {
                            g_end = next_end;
                            iov_cnt += need_iovs;
                            ++idx;
                        } else {
                            break;
                        }
                    }
                    groups.push_back(
                        {first, idx - first, g_start,
                         static_cast<uint32_t>(g_end - g_start)}
                    );
                }
            }

            if (!groups.empty()) {
                reader_pin.pin(this);
            }
        }
    }

    if (error)
        co_return IoResult{faulted() ? EIO : error};
    if (groups.empty()) {
        for (const auto& ov : au_overlays)
            ov.overlay.apply_to(ov.dst);
        reads_total_.fetch_add(1, std::memory_order_relaxed);
        co_return IoResult{faulted() ? EIO : 0};
    }

    // Fast single-piece aligned read: zero extra allocations, one direct SQE.
    if (groups.size() == 1 && groups[0].count == 1 && aligned) {
        const auto& p = pieces[0];
        bool io_ok = co_await pread_exact(q, fd_, p.disk_off, p.dst, p.bytes);
        reader_pin.release();
        bool ok = io_ok && !faulted();
        if (ok) {
            for (const auto& ov : au_overlays)
                ov.overlay.apply_to(ov.dst);
            reads_total_.fetch_add(1, std::memory_order_relaxed);
        }
        co_return IoResult{ok ? 0 : EIO};
    }

    // Multi-group or unaligned read: submit all SQEs in parallel, then await
    // every accepted awaitable before releasing buffers.
    constexpr size_t gap_sink_bytes = 64 * 1024;
    void* gap_sink_ptr = nullptr;
    std::array<struct iovec, 64> inline_iovs;
    std::vector<struct iovec> overflow_iovs;
    std::vector<AlignedBuffer> bounce;
    struct GroupPlan {
        size_t group_idx = 0;
        size_t bounce_idx = SIZE_MAX;
        struct iovec* iov_base = nullptr;
        unsigned int iov_cnt = 0;
    };
    std::vector<GroupPlan> plans;
    plans.reserve(groups.size());

    size_t total_iovs = 0;
    size_t bounce_count = 0;
    for (const auto& g : groups) {
        if (g.count == 1) {
            if (!aligned)
                ++bounce_count;
        } else if (aligned) {
            uint64_t cur = g.disk_off;
            for (size_t k = 0; k < g.count; ++k) {
                const auto& p = pieces[g.first_idx + k];
                if (p.disk_off > cur) {
                    ++total_iovs;
                    if (!gap_sink_ptr) {
                        thread_local AlignedBuffer tls_gap_sink(
                            gap_sink_bytes, block_align,
                            AlignedBuffer::Init::Overwrite
                        );
                        gap_sink_ptr = tls_gap_sink.ptr;
                    }
                }
                ++total_iovs;
                cur = p.disk_off + p.bytes;
            }
        } else {
            ++bounce_count;
        }
    }
    if (bounce_count > 0)
        bounce.reserve(bounce_count);
    struct iovec* iov_cursor = nullptr;
    if (total_iovs > 0) {
        if (total_iovs <= inline_iovs.size()) {
            iov_cursor = inline_iovs.data();
        } else {
            overflow_iovs.resize(total_iovs);
            iov_cursor = overflow_iovs.data();
        }
    }

    for (size_t gi = 0; gi < groups.size(); ++gi) {
        const auto& g = groups[gi];
        GroupPlan gp;
        gp.group_idx = gi;
        if (g.count == 1) {
            if (!aligned) {
                gp.bounce_idx = bounce.size();
                bounce.emplace_back(
                    pieces[g.first_idx].bytes, block_align,
                    AlignedBuffer::Init::Overwrite
                );
            }
        } else if (aligned) {
            gp.iov_base = iov_cursor;
            uint64_t cur = g.disk_off;
            for (size_t k = 0; k < g.count; ++k) {
                const auto& p = pieces[g.first_idx + k];
                if (p.disk_off > cur) {
                    *iov_cursor++ = {
                        gap_sink_ptr, static_cast<size_t>(p.disk_off - cur)
                    };
                }
                *iov_cursor++ = {p.dst, p.bytes};
                cur = p.disk_off + p.bytes;
            }
            gp.iov_cnt = static_cast<unsigned int>(iov_cursor - gp.iov_base);
        } else {
            gp.bounce_idx = bounce.size();
            bounce.emplace_back(
                g.total_bytes, block_align, AlignedBuffer::Init::Overwrite
            );
        }
        plans.push_back(gp);
    }

    auto finish_group = [&](size_t idx,
                            rawio::Awaitable<size_t> aw) -> rawstd::Task<bool> {
        const auto& gp = plans[idx];
        const auto& g = groups[gp.group_idx];
        bool group_ok = false;
        bool retry_eintr = false;
        size_t short_got = 0;
        try {
            size_t got = co_await aw;
            if (got == g.total_bytes) {
                group_ok = true;
            } else if (got > 0 && got < g.total_bytes) {
                short_got = got;
            }
        } catch (const std::system_error& e) {
            if (e.code().value() == EINTR)
                retry_eintr = true;
        } catch (...) {
        }
        if (short_got > 0) {
            if (gp.bounce_idx != SIZE_MAX) {
                group_ok = co_await pread_exact(
                    q, fd_, g.disk_off + short_got,
                    bounce[gp.bounce_idx].bytes() + short_got,
                    g.total_bytes - short_got
                );
            } else {
                group_ok = true;
                for (size_t k = 0; k < g.count && group_ok; ++k) {
                    const auto& p = pieces[g.first_idx + k];
                    group_ok = co_await pread_exact(
                        q, fd_, p.disk_off, p.dst, p.bytes
                    );
                }
            }
        } else if (retry_eintr) {
            if (gp.bounce_idx != SIZE_MAX) {
                group_ok = co_await pread_exact(
                    q, fd_, g.disk_off, bounce[gp.bounce_idx].ptr, g.total_bytes
                );
            } else {
                group_ok = true;
                for (size_t k = 0; k < g.count && group_ok; ++k) {
                    const auto& p = pieces[g.first_idx + k];
                    group_ok = co_await pread_exact(
                        q, fd_, p.disk_off, p.dst, p.bytes
                    );
                }
            }
        }
        if (group_ok && gp.bounce_idx != SIZE_MAX) {
            const uint8_t* bptr = bounce[gp.bounce_idx].bytes();
            for (size_t k = 0; k < g.count; ++k) {
                const auto& p = pieces[g.first_idx + k];
                std::memcpy(p.dst, bptr + (p.disk_off - g.disk_off), p.bytes);
            }
        }
        co_return group_ok;
    };

    auto start_group = [&](size_t idx) -> rawstd::Task<bool> {
        const auto& gp = plans[idx];
        const auto& g = groups[gp.group_idx];
        if (g.count == 1) {
            const auto& p = pieces[g.first_idx];
            void* dst =
                (gp.bounce_idx != SIZE_MAX) ? bounce[gp.bounce_idx].ptr : p.dst;
            return finish_group(
                idx, q.pread(fd_, dst, p.bytes, static_cast<off_t>(p.disk_off))
            );
        }
        if (gp.iov_cnt > 0) {
            return finish_group(
                idx,
                q.preadv(
                    fd_, gp.iov_base, gp.iov_cnt, static_cast<off_t>(g.disk_off)
                )
            );
        }
        return finish_group(
            idx, q.pread(
                     fd_, bounce[gp.bounce_idx].ptr, g.total_bytes,
                     static_cast<off_t>(g.disk_off)
                 )
        );
    };

    bool io_ok = true;
    try {
        if (plans.size() == 1) {
            io_ok = co_await start_group(0);
        } else {
            auto results = co_await rawstd::gather(plans.size(), start_group);
            io_ok = std::find(results.begin(), results.end(), false) ==
                    results.end();
        }
    } catch (...) {
        io_ok = false;
    }

    reader_pin.release();
    bool ok = io_ok && !faulted();
    if (ok) {
        for (const auto& ov : au_overlays)
            ov.overlay.apply_to(ov.dst);
        reads_total_.fetch_add(1, std::memory_order_relaxed);
    }
    co_return IoResult{ok ? 0 : EIO};
}

} // namespace rawlog
