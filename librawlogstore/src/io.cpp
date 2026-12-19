#include <rawlogstore/store.hpp>

#include "io_batch.hpp"
#include "store_internal.hpp"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <xxhash.h>

namespace rawlog {

using detail::AsyncOpAwaitable;

TryStatus
Store::Impl::try_discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus) {
    if (len_aus == 0)
        return TryStatus::Error;
    if (compact_quiesce_.load(std::memory_order_acquire))
        return TryStatus::Busy;
    auto rlocks = lock_rmw_range(obj_id, lba_au, len_aus);
    WriteGuard lk(mu_);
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
    stg.meta.push_back(rec);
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

bool Store::Impl::discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus) {
    for (;;) {
        auto st = try_discard(obj_id, lba_au, len_aus);
        if (st != TryStatus::Busy)
            return st == TryStatus::Ok;
        wait_compact_quiesce_slow();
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

    WriteGuard lk(mu_);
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
    uint32_t obj_id, uint32_t lba_au, const void* buf, uint16_t len_aus
) {
    WriteAction action;
    return write(
        obj_id, lba_au, buf, len_aus, /*allow_sync_flush=*/true, action
    );
}

bool Store::Impl::write(
    uint32_t obj_id, uint32_t lba_au, const void* buf, uint16_t len_aus,
    bool allow_sync_flush, WriteAction& action, StagingReservation* reservation,
    uint64_t expected_incarnation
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
            if (!allow_sync_flush) {
                if (reservation)
                    *reservation = {};
                action = WriteAction::Quiesced;
                return false;
            }
            wait_compact_quiesce_slow();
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
        uint32_t base_slot;
        if (reservation && reservation->generation == generation &&
            reservation->slot < staging_slots_) {
            base_slot = reservation->slot;
        } else {
            base_slot =
                stg.slot_cursor.fetch_add(len_aus, std::memory_order_acq_rel);
        }
        if (base_slot + len_aus > staging_slots_) {
            writer_pin.release();
            if (!allow_sync_flush) {
                if (reservation)
                    reserve_retry(*reservation, generation, len_aus);
                action = WriteAction::Submit;
                return false;
            }
            if (!submit_pending_io(/*do_fsync=*/false, 0))
                return false;
            continue;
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
            WriteGuard lk(mu_);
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
                    auto& obj = it->second;

                    // Replace a complete staged PUT only. A partial overwrite
                    // or discard may have broken the mapping in its middle.
                    auto coalesce = [&]() {
                        const auto cur = obj.live.lookup(lba_au);
                        if (cur.pba == kInvalidPba ||
                            cur.birth_gen != obj.cur_gen)
                            return false;
                        const auto* entry = stg.find_pba(cur.pba);
                        if (!entry || entry->meta_idx == StagingBuffer::kNoMeta)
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
                            stg.slot_to_pba[old_slot + i] = kInvalidPba;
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
                        uint32_t reserved_aus =
                            (free_seg_count_ <= kReservedMetaFreeSegs)
                                ? (free_seg_count_ * cfg_.seg_aus)
                                : (kReservedMetaFreeSegs * cfg_.seg_aus);
                        if (free_aus_ < reserved_aus + len_aus) {
                            if (!quarantine_.empty()) {
                                stats_.quarantine_flushes++;
                                need_quarantine_flush = true;
                            } else {
                                action = WriteAction::NoSpace;
                            }
                        } else {
                            SmallRuns runs;
                            if (alloc_aus_locked(len_aus, runs)) {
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
                                    stg.meta.push_back(rec);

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
                                auto sit = sub_au_cache_.find(
                                    base_key | (lba_au + i)
                                );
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
            if (!allow_sync_flush) {
                if (reservation)
                    *reservation = {};
                action = WriteAction::Flush;
                return false;
            }
            if (!submit_pending_io(
                    /*do_fsync=*/true,
                    staged_seq_.load(std::memory_order_acquire),
                    /*reclaim_quarantine=*/true
                ))
                return false;
            WriteGuard lk2(mu_);
            drain_quarantine(/*wait_for_readers=*/true);
            if (disk_reader_count() > 0)
                return false;
            continue;
        }
        return false;
    }
}

bool Store::Impl::flush_sub_au_cache() {
    if (faulted())
        return false;
    if (sub_au_active_.load(std::memory_order_acquire) == 0)
        return true;
    SyncAsyncQueueAdapter q(dev_);
    auto task = flush_sub_au_cache_async(&q, /*holds_flush_lane=*/false);
    if (!task.done())
        std::terminate();
    try {
        return task.get();
    } catch (...) {
        return false;
    }
}

rawstd::Task<bool>
Store::Impl::flush_sub_au_cache_async(AsyncIoQueue* q, bool holds_flush_lane) {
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
            keys.push_back(kv.first);
        }
    }

    uint32_t slices_per_au = cfg_.au_size / kBlockAlign;
    AlignedBuffer base_buf(cfg_.au_size, kBlockAlign);

    for (uint64_t key : keys) {
        uint32_t obj_id = static_cast<uint32_t>(key >> 32);
        uint32_t lba_au = static_cast<uint32_t>(key & 0xFFFFFFFFu);
        int retry_flushes = 0;
        constexpr int kMaxRetryFlushes = 4;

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
                AsyncOpAwaitable op;
                read_async(q, obj_id, lba_au, base_buf.ptr, 1, [&op](bool ok) {
                    op.complete(ok ? 0 : -EIO);
                });
                if (co_await op != 0) {
                    // If the object was deleted or the cache entry was
                    // superseded while reading, skip it instead of failing
                    // unrelated flushes.
                    std::lock_guard<std::mutex> lk(sub_au_mu_);
                    if (sub_au_cache_.find(key) == sub_au_cache_.end())
                        break;
                    co_return false;
                }
                rlk.lock();
                {
                    std::lock_guard<std::mutex> lk(sub_au_mu_);
                    auto it = sub_au_cache_.find(key);
                    if (it == sub_au_cache_.end())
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
                obj_id, lba_au, data, 1, /*allow_sync_flush=*/false, action
            );
            if (ok) {
                break;
            }
            if (action == WriteAction::Error) {
                std::lock_guard<std::mutex> lk(sub_au_mu_);
                if (sub_au_cache_.find(key) == sub_au_cache_.end())
                    break;
            }
            if (action == WriteAction::Quiesced) {
                rlk.unlock();
                AsyncOpAwaitable op;
                on_writable(q, [&op]() { op.complete(0); });
                (void)co_await op;
                continue;
            }
            if (retry_flushes >= kMaxRetryFlushes ||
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
                    : submit_pending_io(
                          /*do_fsync=*/true,
                          staged_seq_.load(std::memory_order_acquire),
                          /*reclaim_quarantine=*/true
                      );
            if (!flushed) {
                co_return false;
            }
            if (holds_flush_lane && action == WriteAction::Flush) {
                WriteGuard lk(mu_);
                drain_quarantine(/*wait_for_readers=*/true);
            }
        }
    }
    co_return true;
}

bool Store::Impl::retry_sync_write_action(WriteAction action) {
    if (action == WriteAction::Quiesced) {
        wait_compact_quiesce_slow();
        return !faulted();
    }
    if (action == WriteAction::Submit) {
        return submit_pending_io(/*do_fsync=*/false, 0);
    }
    if (action == WriteAction::Flush) {
        if (!submit_pending_io(
                /*do_fsync=*/true, staged_seq_.load(std::memory_order_acquire),
                /*reclaim_quarantine=*/true
            ))
            return false;
        WriteGuard lk2(mu_);
        drain_quarantine(/*wait_for_readers=*/true);
        return disk_reader_count() == 0;
    }
    return false;
}

bool Store::Impl::write_unaligned_bytes(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len,
    WriteAction& action, uint64_t expected_incarnation
) {
    const auto* bytes = static_cast<const uint8_t*>(buf);
    size_t pos = 0;
    while (pos < len) {
        uint64_t cur_off = byte_off + pos;
        uint64_t sector_off = (cur_off / kBlockAlign) * kBlockAlign;
        uint32_t in_sector = static_cast<uint32_t>(cur_off - sector_off);
        uint32_t take = static_cast<uint32_t>(
            std::min<size_t>(len - pos, kBlockAlign - in_sector)
        );
        if (in_sector == 0 && take == kBlockAlign) {
            if (!write_bytes_impl(
                    obj_id, sector_off, bytes + pos, take, true, action,
                    nullptr, nullptr, expected_incarnation
                )) {
                return false;
            }
            pos += take;
            continue;
        }

        uint32_t lba_au = static_cast<uint32_t>(sector_off / cfg_.au_size);
        uint64_t key = (static_cast<uint64_t>(obj_id) << 32) | lba_au;
        for (;;) {
            bool need_drain = false;
            bool need_sync_action = false;
            {
                std::lock_guard<RmwMutex> rlk(
                    rmw_locks_[rmw_stripe(obj_id, lba_au)]
                );
                AlignedBuffer sector(kBlockAlign, kBlockAlign);
                if (!read_bytes(obj_id, sector_off, sector.ptr, kBlockAlign)) {
                    return false;
                }
                std::memcpy(sector.bytes() + in_sector, bytes + pos, take);

                if (cfg_.au_size == kBlockAlign) {
                    if (!write(
                            obj_id, lba_au, sector.ptr, 1, false, action,
                            nullptr, expected_incarnation
                        )) {
                        if (action == WriteAction::Submit ||
                            action == WriteAction::Flush ||
                            action == WriteAction::Quiesced) {
                            need_sync_action = true;
                        } else {
                            return false;
                        }
                    }
                } else {
                    ReadGuard olk(mu_);
                    auto obj = objects_.find(obj_id);
                    if (faulted() || obj == objects_.end() ||
                        (expected_incarnation != 0 &&
                         obj->second.incarnation != expected_incarnation) ||
                        lba_au >= obj->second.live.size_aus()) {
                        return false;
                    }
                    std::lock_guard<std::mutex> lk(sub_au_mu_);
                    auto it = sub_au_cache_.find(key);
                    if (it == sub_au_cache_.end() &&
                        sub_au_cache_bytes_ + cfg_.au_size >
                            kMaxSubAuCacheBytes) {
                        need_drain = true;
                    } else {
                        if (it == sub_au_cache_.end()) {
                            it = sub_au_cache_.emplace(key, SubAuEntry{}).first;
                            it->second.init(
                                cfg_.au_size, cfg_.au_size / kBlockAlign
                            );
                            sub_au_cache_bytes_ += it->second.data.size();
                            sub_au_active_.fetch_add(
                                1, std::memory_order_release
                            );
                        }
                        it->second.generation = ++next_sub_au_generation_;
                        std::memcpy(
                            it->second.data.data() +
                                (sector_off % cfg_.au_size),
                            sector.ptr, kBlockAlign
                        );
                        it->second.set(
                            static_cast<uint32_t>(
                                (sector_off % cfg_.au_size) / kBlockAlign
                            )
                        );
                        staged_seq_.fetch_add(1, std::memory_order_acq_rel);
                        bump_rmw_gen(obj_id, lba_au, 1);
                    }
                }
            }
            if (need_sync_action) {
                if (!retry_sync_write_action(action)) {
                    return false;
                }
                continue;
            }
            if (!need_drain) {
                break;
            }
            if (!flush_sub_au_cache()) {
                return false;
            }
        }
        pos += take;
    }
    return true;
}

WriteResult Store::Impl::write_bytes(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
) {
    WriteAction action;
    if (write_bytes_impl(obj_id, byte_off, buf, len, true, action))
        return {0};
    return {action == WriteAction::NoSpace ? ENOSPC : EIO};
}

bool Store::Impl::valid_byte_range(
    uint32_t obj_id, uint64_t offset, size_t len, uint64_t* out_incarnation,
    uint64_t expected_incarnation
) const {
    ReadGuard lk(mu_);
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
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len,
    bool allow_sync_flush, WriteAction& action, size_t* completed_bytes,
    StagingReservation* reservation, uint64_t expected_incarnation,
    uint64_t* out_incarnation
) {
    action = WriteAction::Error;
    if (completed_bytes)
        *completed_bytes = 0;
    if (faulted() || len == 0 || len > UINT64_MAX - byte_off) {
        return false;
    }
    // A single aligned AU is validated under the write lock in write().
    // Larger requests must validate the entire range before the first batch.
    const bool single = cfg_.au_size == kBlockAlign && len == kBlockAlign &&
                        byte_off % kBlockAlign == 0;
    uint64_t incarnation = expected_incarnation;
    if (single) {
        if (byte_off / kBlockAlign >= UINT32_MAX)
            return false;
    } else if (!valid_byte_range(
                   obj_id, byte_off, len, &incarnation, expected_incarnation
               )) {
        return false;
    }
    if (out_incarnation && incarnation != 0)
        *out_incarnation = incarnation;

    if ((byte_off % kBlockAlign) != 0 || (len % kBlockAlign) != 0) {
        return write_unaligned_bytes(
            obj_id, byte_off, buf, len, action, incarnation
        );
    }

    const auto* bytes = static_cast<const uint8_t*>(buf);

    // Reserve the entire request whenever it fits in one staging buffer.
    // Splitting it earlier can expose a prefix on ENOSPC or submit failure.
    if (cfg_.au_size == kBlockAlign) {
        static_assert(kMaxStagingSlots <= UINT16_MAX);
        size_t pos = 0;
        while (pos < len) {
            uint32_t lba =
                static_cast<uint32_t>((byte_off + pos) / kBlockAlign);
            auto count = static_cast<uint16_t>(
                std::min<size_t>(staging_slots_, (len - pos) / kBlockAlign)
            );
            size_t first = rmw_stripe(obj_id, lba);
            for (;;) {
                bool wrote = false;
                if (count == 1) {
                    std::lock_guard<RmwMutex> lock(rmw_locks_[first]);
                    wrote = write(
                        obj_id, lba, bytes + pos, 1, false, action, reservation,
                        incarnation
                    );
                } else {
                    auto locks = lock_rmw_range(obj_id, lba, count);
                    wrote = write(
                        obj_id, lba, bytes + pos, count, false, action,
                        reservation, incarnation
                    );
                }
                if (wrote)
                    break;
                if (!allow_sync_flush || !retry_sync_write_action(action))
                    return false;
            }
            if (reservation)
                *reservation = {};
            pos += count * kBlockAlign;
            if (completed_bytes)
                *completed_bytes = pos;
        }
        return true;
    }

    // Sub-AU path (e.g. 4 KiB writes on a 64 KiB+ HDD store): coalesce in RAM
    // overlay!
    uint32_t slices_per_au = cfg_.au_size / kBlockAlign;

    size_t pos = 0;
    while (pos < len) {
        uint64_t cur_off = byte_off + pos;
        uint32_t lba_au = static_cast<uint32_t>(cur_off / cfg_.au_size);
        uint32_t in_au = static_cast<uint32_t>(cur_off % cfg_.au_size);
        uint32_t take = static_cast<uint32_t>(
            std::min<size_t>(len - pos, cfg_.au_size - in_au)
        );

        if (in_au == 0 && take == cfg_.au_size) {
            for (;;) {
                bool wrote = false;
                {
                    std::lock_guard<RmwMutex> rlk(
                        rmw_locks_[rmw_stripe(obj_id, lba_au)]
                    );
                    wrote = write(
                        obj_id, lba_au, bytes + pos, 1, false, action, nullptr,
                        incarnation
                    );
                }
                if (wrote)
                    break;
                if (!allow_sync_flush || !retry_sync_write_action(action))
                    return false;
            }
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
                        ReadGuard olk(mu_);
                        auto obj = objects_.find(obj_id);
                        if (faulted() || obj == objects_.end() ||
                            (incarnation != 0 &&
                             obj->second.incarnation != incarnation) ||
                            lba_au >= obj->second.live.size_aus()) {
                            return false;
                        }
                        std::lock_guard<std::mutex> lk(sub_au_mu_);
                        uint32_t s_start = in_au / kBlockAlign;
                        uint32_t s_count = take / kBlockAlign;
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
                                       kMaxSubAuCacheBytes) {
                            // Enforce RAM cap atomically under sub_au_mu_.
                            action = WriteAction::Drain;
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
                if (!allow_sync_flush || !retry_sync_write_action(action))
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
    if ((byte_off % kBlockAlign) != 0 || (len % kBlockAlign) != 0) {
        return WriteResult{EINVAL};
    }
    // Only attempt the non-blocking fast path when the entire request fits in
    // one 4 KiB-AU staging batch and compaction is not quiescing writes.
    if (cfg_.au_size != kBlockAlign ||
        len > static_cast<size_t>(staging_slots_) * kBlockAlign ||
        compact_quiesce_.load(std::memory_order_acquire)) {
        return std::nullopt;
    }
    WriteAction action;
    size_t completed = 0;
    if (write_bytes_impl(
            obj_id, byte_off, buf, len, false, action, &completed
        )) {
        return WriteResult{0};
    }
    if (action == WriteAction::Error || action == WriteAction::NoSpace) {
        return WriteResult{action == WriteAction::NoSpace ? ENOSPC : EIO};
    }
    assert(completed == 0);
    return std::nullopt;
}

void Store::Impl::write_bytes_async(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, const void* buf,
    size_t len, std::function<void(WriteResult)> cb
) {
    if (!q) {
        cb({EINVAL});
        return;
    }
    if ((byte_off % kBlockAlign) != 0 || (len % kBlockAlign) != 0) {
        uint64_t incarnation = 0;
        if (faulted() || len == 0 || len > UINT64_MAX - byte_off ||
            !valid_byte_range(obj_id, byte_off, len, &incarnation)) {
            cb({EIO});
            return;
        }
        (void)run_async_write_unaligned(
            q, obj_id, byte_off, buf, len, std::move(cb), incarnation
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return;
    }
    WriteAction action;
    size_t completed = 0;
    uint64_t incarnation = 0;
    if (write_bytes_impl(
            obj_id, byte_off, buf, len, false, action, &completed, nullptr, 0,
            &incarnation
        )) {
        cb({0});
        return;
    }
    if (action == WriteAction::Error || action == WriteAction::NoSpace) {
        cb({action == WriteAction::NoSpace ? ENOSPC : EIO});
        return;
    }
    if (incarnation == 0 &&
        !valid_byte_range(obj_id, byte_off, len, &incarnation)) {
        cb({EIO});
        return;
    }
    (void)run_async_write_bytes(
        q, obj_id, byte_off, buf, len, completed, action, std::move(cb),
        incarnation
    );
    rawstd::DetachedTask::rethrow_if_pending();
}

rawstd::DetachedTask Store::Impl::run_async_write_bytes(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, const void* buf,
    size_t len, size_t pos, WriteAction action,
    std::function<void(WriteResult)> cb, uint64_t expected_incarnation
) {
    WriteResult result{EIO};
    try {
        const auto* bytes = static_cast<const uint8_t*>(buf);
        StagingReservation reservation;
        for (;;) {
            if (action == WriteAction::Quiesced) {
                AsyncOpAwaitable op;
                on_writable(q, [&op]() { op.complete(0); });
                (void)co_await op;
            } else {
                AsyncOpAwaitable op;
                auto completion =
                    q->make_completion([&op](int err) { op.complete(err); });
                try {
                    submit_async(
                        q, action == WriteAction::Flush,
                        action == WriteAction::Drain, 0, [completion](bool ok) {
                            completion->complete(ok ? 0 : -EIO);
                        }
                    );
                } catch (...) {
                    completion->complete(-EIO);
                }
                if (co_await op != 0)
                    break;
            }
            size_t completed = 0;
            if (write_bytes_impl(
                    obj_id, byte_off + pos, bytes + pos, len - pos, false,
                    action, &completed, &reservation, expected_incarnation
                )) {
                result = {0};
                break;
            }
            pos += completed;
            if (action == WriteAction::NoSpace) {
                result = {ENOSPC};
                break;
            }
            if (action == WriteAction::Error)
                break;
        }
    } catch (...) {
        result = {EIO};
    }
    cb(result);
    co_return;
}

rawstd::DetachedTask Store::Impl::run_async_write_unaligned(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, const void* buf,
    size_t len, std::function<void(WriteResult)> cb,
    uint64_t expected_incarnation
) {
    WriteResult result{EIO};
    try {
        const auto* bytes = static_cast<const uint8_t*>(buf);
        size_t pos = 0;
        bool failed = false;
        while (pos < len && !failed) {
            uint64_t cur_off = byte_off + pos;
            uint64_t sector_off = (cur_off / kBlockAlign) * kBlockAlign;
            uint32_t in_sector = static_cast<uint32_t>(cur_off - sector_off);
            uint32_t take = static_cast<uint32_t>(
                std::min<size_t>(len - pos, kBlockAlign - in_sector)
            );
            if (in_sector == 0 && take == kBlockAlign) {
                size_t aligned_len = ((len - pos) / kBlockAlign) * kBlockAlign;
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
                    if (action == WriteAction::NoSpace) {
                        result = {ENOSPC};
                        failed = true;
                        break;
                    }
                    if (action == WriteAction::Error) {
                        result = {EIO};
                        failed = true;
                        break;
                    }
                    if (action == WriteAction::Quiesced) {
                        AsyncOpAwaitable op;
                        on_writable(q, [&op]() { op.complete(0); });
                        (void)co_await op;
                    } else {
                        AsyncOpAwaitable op;
                        auto completion = q->make_completion([&op](int err) {
                            op.complete(err);
                        });
                        try {
                            submit_async(
                                q, action == WriteAction::Flush,
                                action == WriteAction::Drain, 0,
                                [completion](bool ok) {
                                    completion->complete(ok ? 0 : -EIO);
                                }
                            );
                        } catch (...) {
                            completion->complete(-EIO);
                        }
                        if (co_await op != 0) {
                            result = {EIO};
                            failed = true;
                            break;
                        }
                    }
                }
                pos += aligned_len;
                continue;
            }

            uint32_t lba_au = static_cast<uint32_t>(sector_off / cfg_.au_size);
            size_t stripe = rmw_stripe(obj_id, lba_au);
            uint64_t key = (static_cast<uint64_t>(obj_id) << 32) | lba_au;
            AlignedBuffer sector(kBlockAlign, kBlockAlign);

            for (;;) {
                if (compact_quiesce_.load(std::memory_order_acquire)) {
                    AsyncOpAwaitable op;
                    on_writable(q, [&op]() { op.complete(0); });
                    (void)co_await op;
                    continue;
                }
                uint64_t g0 = 0;
                {
                    std::lock_guard<RmwMutex> rlk(rmw_locks_[stripe]);
                    g0 = rmw_gen_[stripe].load(std::memory_order_acquire);
                }
                {
                    AsyncOpAwaitable op;
                    read_bytes_async(
                        q, obj_id, sector_off, sector.ptr, kBlockAlign,
                        [&op](IoResult r) { op.complete(r ? 0 : -EIO); }
                    );
                    if (co_await op != 0) {
                        result = {EIO};
                        failed = true;
                        break;
                    }
                }
                std::memcpy(sector.bytes() + in_sector, bytes + pos, take);

                WriteAction action = WriteAction::Error;
                bool need_drain = false;
                bool need_action = false;
                bool conflict = false;
                {
                    std::lock_guard<RmwMutex> rlk(rmw_locks_[stripe]);
                    if (rmw_gen_[stripe].load(std::memory_order_acquire) !=
                        g0) {
                        conflict = true;
                    } else if (cfg_.au_size == kBlockAlign) {
                        if (!write(
                                obj_id, lba_au, sector.ptr, 1, false, action,
                                nullptr, expected_incarnation
                            )) {
                            if (action == WriteAction::Submit ||
                                action == WriteAction::Flush ||
                                action == WriteAction::Quiesced) {
                                need_action = true;
                            } else {
                                result = {
                                    action == WriteAction::NoSpace ? ENOSPC
                                                                   : EIO
                                };
                                failed = true;
                            }
                        }
                    } else if (compact_quiesce_.load(
                                   std::memory_order_acquire
                               )) {
                        action = WriteAction::Quiesced;
                        need_action = true;
                    } else {
                        ReadGuard olk(mu_);
                        auto obj = objects_.find(obj_id);
                        if (faulted() || obj == objects_.end() ||
                            (expected_incarnation != 0 &&
                             obj->second.incarnation != expected_incarnation) ||
                            lba_au >= obj->second.live.size_aus()) {
                            result = {EIO};
                            failed = true;
                        } else {
                            std::lock_guard<std::mutex> lk(sub_au_mu_);
                            auto it = sub_au_cache_.find(key);
                            if (it == sub_au_cache_.end() &&
                                sub_au_cache_bytes_ + cfg_.au_size >
                                    kMaxSubAuCacheBytes) {
                                need_drain = true;
                            } else {
                                if (it == sub_au_cache_.end()) {
                                    it =
                                        sub_au_cache_.emplace(key, SubAuEntry{})
                                            .first;
                                    it->second.init(
                                        cfg_.au_size, cfg_.au_size / kBlockAlign
                                    );
                                    sub_au_cache_bytes_ +=
                                        it->second.data.size();
                                    sub_au_active_.fetch_add(
                                        1, std::memory_order_release
                                    );
                                }
                                it->second.generation =
                                    ++next_sub_au_generation_;
                                std::memcpy(
                                    it->second.data.data() +
                                        (sector_off % cfg_.au_size),
                                    sector.ptr, kBlockAlign
                                );
                                it->second.set(
                                    static_cast<uint32_t>(
                                        (sector_off % cfg_.au_size) /
                                        kBlockAlign
                                    )
                                );
                                staged_seq_.fetch_add(
                                    1, std::memory_order_acq_rel
                                );
                                bump_rmw_gen(obj_id, lba_au, 1);
                            }
                        }
                    }
                }
                if (failed)
                    break;
                if (conflict)
                    continue;
                if (need_action) {
                    if (action == WriteAction::Quiesced) {
                        AsyncOpAwaitable op;
                        on_writable(q, [&op]() { op.complete(0); });
                        (void)co_await op;
                    } else {
                        AsyncOpAwaitable op;
                        auto completion = q->make_completion([&op](int err) {
                            op.complete(err);
                        });
                        try {
                            submit_async(
                                q, action == WriteAction::Flush, false, 0,
                                [completion](bool ok) {
                                    completion->complete(ok ? 0 : -EIO);
                                }
                            );
                        } catch (...) {
                            completion->complete(-EIO);
                        }
                        if (co_await op != 0) {
                            result = {EIO};
                            failed = true;
                            break;
                        }
                    }
                    continue;
                }
                if (need_drain) {
                    AsyncOpAwaitable op;
                    auto completion = q->make_completion([&op](int err) {
                        op.complete(err);
                    });
                    try {
                        submit_async(
                            q, false, /*drain_sub_au=*/true, 0,
                            [completion](bool ok) {
                                completion->complete(ok ? 0 : -EIO);
                            }
                        );
                    } catch (...) {
                        completion->complete(-EIO);
                    }
                    if (co_await op != 0) {
                        result = {EIO};
                        failed = true;
                        break;
                    }
                    continue;
                }
                break;
            }
            pos += take;
        }
        if (!failed)
            result = {0};
    } catch (...) {
        result = {EIO};
    }
    cb(result);
    co_return;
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
    ReadGuard olk(mu_);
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
    for (auto off = offset; off < offset + len; off += kBlockAlign) {
        if (!entry.test(off / kBlockAlign))
            return false;
    }
    std::memcpy(buf, entry.data.data() + offset, len);
    reads_total_.fetch_add(1, std::memory_order_relaxed);
    return true;
}

bool Store::Impl::read_bytes(
    uint32_t obj_id, uint64_t byte_off, void* buf, size_t len, uint64_t snap_gen
) {
    SyncAsyncQueueAdapter q(dev_);
    bool ok = false;
    read_bytes_async(
        &q, obj_id, byte_off, buf, len,
        [&](IoResult r) { ok = static_cast<bool>(r); }, snap_gen
    );
    return ok;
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

    // Keep only dirty slices intersecting this read. Both boundaries are
    // 4 KiB aligned, including reads split at an AU boundary.
    const auto& entry = it->second;
    const auto end = overlay.offset + overlay.length;
    for (auto off = overlay.offset; off < end; off += kBlockAlign) {
        if (!entry.test(off / kBlockAlign))
            continue;
        if (overlay.slices.empty())
            overlay.slices.reserve(
                std::min(entry.dirty_count, overlay.length / kBlockAlign)
            );
        overlay.slices.emplace_back(off, entry.data.data() + off);
    }
}

void Store::Impl::read_bytes_async(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
    std::function<void(IoResult)> cb, uint64_t snap_gen
) {
    if (faulted() || !q || len == 0 || (byte_off % kBlockAlign) != 0 ||
        (len % kBlockAlign) != 0) {
        cb({EIO});
        return;
    }
    // Let read_async merge contiguous PBAs and split holes, staging slots and
    // fragmented runs (handles unaligned destinations with bounce buffers).
    if (byte_off % cfg_.au_size == 0 && len % cfg_.au_size == 0 &&
        byte_off / cfg_.au_size <= UINT32_MAX &&
        len / cfg_.au_size <= UINT16_MAX &&
        (snap_gen != kGenInfinity ||
         sub_au_active_.load(std::memory_order_acquire) == 0)) {
        read_async(
            q, obj_id, static_cast<uint32_t>(byte_off / cfg_.au_size), buf,
            static_cast<uint16_t>(len / cfg_.au_size), std::move(cb), snap_gen
        );
        return;
    }
    uint64_t incarnation = 0;
    if (!valid_byte_range(obj_id, byte_off, len, &incarnation)) {
        cb({EIO});
        return;
    }
    if (snap_gen == kGenInfinity && len < cfg_.au_size &&
        try_read_cached(obj_id, byte_off, buf, len, incarnation)) {
        cb({faulted() ? EIO : 0});
        return;
    }
    (void)run_async_read_bytes(
        q, obj_id, byte_off, buf, len, std::move(cb), snap_gen, incarnation
    );
    rawstd::DetachedTask::rethrow_if_pending();
}

Store::DirectReadPlan Store::Impl::begin_direct_read(
    uint32_t obj_id, uint64_t byte_off, void* buf, size_t len, uint64_t snap_gen
) {
    Store::DirectReadPlan plan;
    using Status = Store::DirectReadPlan::Status;
    if (faulted()) {
        plan.status = Status::Error;
        plan.error = EIO;
        return plan;
    }
    if (len == 0 || (byte_off % cfg_.au_size) != 0 ||
        (len % cfg_.au_size) != 0 ||
        (reinterpret_cast<uintptr_t>(buf) % kBlockAlign) != 0 ||
        byte_off / cfg_.au_size > UINT32_MAX ||
        len / cfg_.au_size > UINT16_MAX || len > (1ULL << 30)) {
        return plan; // Fallback
    }
    if (snap_gen == kGenInfinity &&
        sub_au_active_.load(std::memory_order_acquire) != 0) {
        return plan; // Fallback
    }

    const uint32_t lba_au = static_cast<uint32_t>(byte_off / cfg_.au_size);
    const uint16_t len_aus = static_cast<uint16_t>(len / cfg_.au_size);

    ReadGuard lk(mu_);
    if (faulted()) {
        plan.status = Status::Error;
        plan.error = EIO;
        return plan;
    }
    auto it = objects_.find(obj_id);
    if (it == objects_.end() || !it->second.has_generation(snap_gen)) {
        plan.status = Status::Error;
        plan.error = ENOENT;
        return plan;
    }
    const auto& obj = it->second;
    if (!obj.contains(lba_au, len_aus)) {
        plan.status = Status::Error;
        plan.error = EIO;
        return plan;
    }

    const uint32_t first_pba = obj.resolve_pba(lba_au, snap_gen);
    if (len_aus == 1) {
        if (first_pba == kInvalidPba) {
            std::memset(buf, 0, cfg_.au_size);
            reads_total_.fetch_add(1, std::memory_order_relaxed);
            plan.status = Status::Done;
            return plan;
        }
        if (lookup_staged_slot(first_pba, static_cast<uint8_t*>(buf))) {
            reads_total_.fetch_add(1, std::memory_order_relaxed);
            plan.status = Status::Done;
            return plan;
        }
        pin_reader(/*async_reader=*/true);
        plan.status = Status::DiskRead;
        plan.disk_off = pba_to_disk_offset(first_pba);
        plan.bytes = cfg_.au_size;
        plan.owner_ = this;
        return plan;
    }

    auto is_in_any_staging = [&](uint32_t pba) -> bool {
        return staging_[0].find_pba(pba) != nullptr ||
               staging_[1].find_pba(pba) != nullptr;
    };
    if (first_pba == kInvalidPba || is_in_any_staging(first_pba)) {
        return plan; // Fallback
    }
    for (uint16_t i = 1; i < len_aus; ++i) {
        uint32_t npba = obj.resolve_pba(lba_au + i, snap_gen);
        if (npba == kInvalidPba ||
            static_cast<uint64_t>(npba) !=
                static_cast<uint64_t>(first_pba) + i ||
            is_in_any_staging(npba)) {
            return plan; // Fallback
        }
    }
    pin_reader(/*async_reader=*/true);
    plan.status = Status::DiskRead;
    plan.disk_off = pba_to_disk_offset(first_pba);
    plan.bytes = static_cast<uint32_t>(len);
    plan.owner_ = this;
    return plan;
}

rawstd::DetachedTask Store::Impl::run_async_read_bytes(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
    std::function<void(IoResult)> cb, uint64_t snap_gen,
    uint64_t expected_incarnation
) {
    int error = 0;
    try {
        auto* out = static_cast<uint8_t*>(buf);
        AlignedBuffer tmp(
            cfg_.au_size, kBlockAlign, AlignedBuffer::Init::Overwrite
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

            AsyncOpAwaitable op;
            ReadOverlay overlay{in_au, take, {}};
            read_async_impl(
                q, obj_id, lba_au, tmp.ptr, 1,
                [&op](IoResult result) { op.complete(result.error); }, snap_gen,
                snap_gen == kGenInfinity ? &overlay : nullptr, true,
                expected_incarnation
            );
            error = co_await op;
            if (error) {
                break;
            }
            overlay.apply_to(tmp.bytes());
            std::memcpy(out + pos, tmp.bytes() + in_au, take);
            pos += take;
        }
    } catch (...) {
        error = EIO;
    }
    cb({faulted() ? EIO : error});
    co_return;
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

bool Store::Impl::read(
    uint32_t obj_id, uint32_t lba_au, void* buf, uint16_t len_aus,
    uint64_t snap_gen
) {
    SyncAsyncQueueAdapter q(dev_);
    bool ok = false;
    read_async_impl(
        &q, obj_id, lba_au, buf, len_aus,
        [&](IoResult r) { ok = static_cast<bool>(r); }, snap_gen, nullptr,
        /*track_async_reader=*/false
    );
    return ok;
}

void Store::Impl::read_async(
    AsyncIoQueue* q, uint32_t obj_id, uint32_t lba_au, void* buf,
    uint16_t len_aus, std::function<void(IoResult)> cb, uint64_t snap_gen
) {
    read_async_impl(
        q, obj_id, lba_au, buf, len_aus, std::move(cb), snap_gen, nullptr
    );
}

void Store::Impl::read_async_impl(
    AsyncIoQueue* q, uint32_t obj_id, uint32_t lba_au, void* buf,
    uint16_t len_aus, std::function<void(IoResult)> cb, uint64_t snap_gen,
    ReadOverlay* overlay, bool track_async_reader, uint64_t expected_incarnation
) {
    if (faulted() || !q || len_aus == 0) {
        cb({EIO});
        return;
    }

    struct AsyncReadState {
        AsyncReadState(
            Store::Impl* owner, size_t n, std::function<void(IoResult)> done,
            bool async_reader
        ) :
            store(owner),
            batch(n),
            cb(std::move(done)),
            async_reader(async_reader) {}

        Store::Impl* store;
        detail::IoBatch batch;
        std::function<void(IoResult)> cb;
        bool async_reader;
        std::vector<AlignedBuffer> bounce;

        void finish(int err, size_t count = 1) {
            if (!batch.finish(err, count))
                return;
            store->unpin_reader(async_reader);
            bool ok = !batch.failed() && !store->faulted();
            if (ok)
                store->reads_total_.fetch_add(1, std::memory_order_relaxed);
            cb({ok ? 0 : EIO});
        }
    };
    std::shared_ptr<AsyncReadState> st;
    struct DiskPiece {
        uint64_t disk_off;
        uint32_t bytes;
        uint8_t* dst;
    };
    std::vector<DiskPiece> pieces;
    bool aligned = (reinterpret_cast<uintptr_t>(buf) % kBlockAlign) == 0;
    int error = 0;

    {
        ReadGuard lk(mu_);
        auto it = objects_.find(obj_id);
        if (it == objects_.end() ||
            (expected_incarnation != 0 &&
             it->second.incarnation != expected_incarnation) ||
            !it->second.has_generation(snap_gen)) {
            error = ENOENT;
        } else if (!it->second.contains(lba_au, len_aus)) {
            error = EIO;
        } else {
            if (overlay)
                capture_overlay_locked(obj_id, lba_au, *overlay);
            const auto& obj = it->second;
            auto* out = static_cast<uint8_t*>(buf);

            auto is_in_any_staging = [&](uint32_t pba) -> bool {
                return staging_[0].find_pba(pba) != nullptr ||
                       staging_[1].find_pba(pba) != nullptr;
            };
            auto resolve_pba = [&](uint32_t lba) {
                return obj.resolve_pba(lba, snap_gen);
            };

            uint16_t i = 0;
            while (i < len_aus) {
                uint32_t pba = resolve_pba(lba_au + i);
                if (pba == kInvalidPba) {
                    std::memset(
                        out + static_cast<size_t>(i) * cfg_.au_size, 0,
                        cfg_.au_size
                    );
                    ++i;
                    continue;
                }
                if (lookup_staged_slot(
                        pba, out + static_cast<size_t>(i) * cfg_.au_size
                    )) {
                    ++i;
                    continue;
                }
                uint16_t run = 1;
                const uint16_t max_run = static_cast<uint16_t>(
                    std::min<uint64_t>(UINT16_MAX, (1ULL << 30) / cfg_.au_size)
                );
                while (run < max_run && i + run < len_aus) {
                    uint32_t npba = resolve_pba(lba_au + i + run);
                    if (npba != kInvalidPba &&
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

            if (!pieces.empty()) {
                st = std::make_shared<AsyncReadState>(
                    this, pieces.size(), std::move(cb), track_async_reader
                );
                pin_reader(track_async_reader);
            }
        }
    }

    if (error) {
        cb({faulted() ? EIO : error});
        return;
    }
    if (pieces.empty()) {
        reads_total_.fetch_add(1, std::memory_order_relaxed);
        cb({faulted() ? EIO : 0});
        return;
    }

    size_t submitted = 0;
    try {
        if (!aligned) {
            st->bounce.reserve(pieces.size());
            for (const auto& p : pieces)
                st->bounce.emplace_back(p.bytes, kBlockAlign);
        }
        for (const auto& p : pieces) {
            void* dst = aligned ? p.dst : st->bounce[submitted].ptr;
            q->pread(
                p.disk_off, dst, p.bytes,
                [st, dst, out = p.dst, len = p.bytes](int err) {
                    if (!err && dst != out)
                        std::memcpy(out, dst, len);
                    st->finish(err);
                }
            );
            ++submitted;
        }
    } catch (...) {
        st->finish(-EIO, 1 + pieces.size() - submitted);
        return;
    }
    st->finish(0);
}

} // namespace rawlog
