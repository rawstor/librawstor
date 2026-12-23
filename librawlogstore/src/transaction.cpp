#include <rawlogstore/store.hpp>

#include "store_internal.hpp"

#include <algorithm>
#include <cstring>
#include <xxhash.h>

namespace rawlog {

using detail::WriteAttempt;

rawstd::Task<bool> Store::Impl::swap_write(
    rawio::Queue& q, uint64_t tx_id, uint32_t obj_id, uint32_t lba_au,
    const void* new_buf, uint16_t len_aus, void* out_delta_buf
) {
    if (faulted())
        co_return false;
    if (len_aus == 0 || len_aus > UINT32_MAX - lba_au)
        co_return false;

    size_t nbytes = static_cast<size_t>(len_aus) * cfg_.au_size;
    uint64_t byte_off = static_cast<uint64_t>(lba_au) * cfg_.au_size;
    uint64_t incarnation = 0;
    if (!valid_byte_range(obj_id, byte_off, nbytes, &incarnation))
        co_return false;
    AlignedBuffer old_buf(nbytes, kBlockAlign);
    for (;;) {
        WriteAction action = WriteAction::Error;
        {
            auto guards = lock_rmw_range(obj_id, lba_au, len_aus);
            if (!co_await read_bytes(
                    q, obj_id, byte_off, old_buf.ptr, nbytes, kGenInfinity,
                    incarnation
                ))
                co_return false;

            // delta = D_old ^ D_new (64-bit word XOR)
            const auto* old64 = reinterpret_cast<const uint64_t*>(old_buf.ptr);
            const auto* new64 = reinterpret_cast<const uint64_t*>(new_buf);
            auto* del64 = reinterpret_cast<uint64_t*>(out_delta_buf);
            size_t words = nbytes / sizeof(uint64_t);
            for (size_t i = 0; i < words; ++i) {
                del64[i] = old64[i] ^ new64[i];
            }

            if (co_await prepare_impl(
                    q, tx_id, obj_id, lba_au, new_buf, len_aus, action,
                    /*reject_overlapping_pending=*/true, incarnation
                ))
                co_return true;
        }
        if (!co_await retry_write_action(q, action))
            co_return false;
    }
}

rawstd::Task<bool> Store::Impl::xor_apply(
    rawio::Queue& q, uint64_t tx_id, uint32_t obj_id, uint32_t lba_au,
    const void* delta_buf, uint16_t len_aus
) {
    if (faulted())
        co_return false;
    if (len_aus == 0 || len_aus > UINT32_MAX - lba_au)
        co_return false;

    size_t nbytes = static_cast<size_t>(len_aus) * cfg_.au_size;
    uint64_t byte_off = static_cast<uint64_t>(lba_au) * cfg_.au_size;
    uint64_t incarnation = 0;
    if (!valid_byte_range(obj_id, byte_off, nbytes, &incarnation))
        co_return false;
    AlignedBuffer p_buf(nbytes, kBlockAlign);
    for (;;) {
        WriteAction action = WriteAction::Error;
        {
            auto guards = lock_rmw_range(obj_id, lba_au, len_aus);
            if (!co_await read_bytes(
                    q, obj_id, byte_off, p_buf.ptr, nbytes, kGenInfinity,
                    incarnation
                ))
                co_return false;

            auto* p64 = reinterpret_cast<uint64_t*>(p_buf.ptr);
            const auto* del64 = reinterpret_cast<const uint64_t*>(delta_buf);
            size_t words = nbytes / sizeof(uint64_t);
            for (size_t i = 0; i < words; ++i) {
                p64[i] ^= del64[i];
            }

            if (co_await prepare_impl(
                    q, tx_id, obj_id, lba_au, p_buf.ptr, len_aus, action,
                    /*reject_overlapping_pending=*/true, incarnation
                ))
                co_return true;
        }
        if (!co_await retry_write_action(q, action))
            co_return false;
    }
}

rawstd::Task<bool> Store::Impl::prepare(
    rawio::Queue& q, uint64_t tx_id, uint32_t obj_id, uint32_t lba_au,
    const void* buf, uint16_t len_aus
) {
    for (;;) {
        WriteAction action = WriteAction::Error;
        if (co_await prepare_impl(
                q, tx_id, obj_id, lba_au, buf, len_aus, action
            ))
            co_return true;
        if (!co_await retry_write_action(q, action))
            co_return false;
    }
}

rawstd::Task<bool> Store::Impl::prepare_impl(
    rawio::Queue& q, uint64_t tx_id, uint32_t obj_id, uint32_t lba_au,
    const void* buf, uint16_t len_aus, WriteAction& action,
    bool reject_overlapping_pending, uint64_t expected_incarnation
) {
    action = WriteAction::Error;
    if (len_aus == 0 || len_aus > UINT32_MAX - lba_au)
        co_return false;
    const auto* bytes = static_cast<const uint8_t*>(buf);
    uint64_t whole_hash =
        XXH3_64bits(bytes, static_cast<size_t>(len_aus) * cfg_.au_size);

    for (;;) {
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            action = WriteAction::Quiesced;
            co_return false;
        }
        WriteGuard lk(mu_);
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            action = WriteAction::Quiesced;
            co_return false;
        }
        if (faulted())
            co_return false;
        auto it = objects_.find(obj_id);
        if (it == objects_.end())
            co_return false;
        if (expected_incarnation != 0 &&
            it->second.incarnation != expected_incarnation)
            co_return false;
        expected_incarnation = it->second.incarnation;
        if (!it->second.contains(lba_au, len_aus))
            co_return false;

        if (reject_overlapping_pending) {
            const uint64_t req_end = static_cast<uint64_t>(lba_au) + len_aus;
            for (const auto& [other_tx, tx] : pending_txs_) {
                (void)other_tx;
                for (const auto& ext : tx.extents) {
                    if (ext.obj_id != obj_id)
                        continue;
                    const uint64_t ext_end =
                        static_cast<uint64_t>(ext.lba_au) + ext.len_aus;
                    if (ext.lba_au < req_end && lba_au < ext_end)
                        co_return false;
                }
            }
        }

        auto& stg = staging_[active_staging_];
        uint32_t reserved_aus = reserved_meta_aus_locked();
        if (free_aus_ < reserved_aus + len_aus) {
            if (!quarantine_.empty()) {
                stats_.quarantine_flushes++;
                action = WriteAction::Flush;
                co_return false;
            }
            action = WriteAction::NoSpace;
            co_return false;
        }
        uint32_t reserved_base = 0;
        const bool use_staging = (len_aus <= staging_slots_);
        if (use_staging) {
            reserved_base =
                stg.slot_cursor.fetch_add(len_aus, std::memory_order_acq_rel);
            if (reserved_base + len_aus > staging_slots_) {
                action = WriteAction::Submit;
                co_return false;
            }
        }

        SmallRuns runs;
        if (!alloc_aus_locked(obj_id, len_aus, runs))
            co_return false;

        uint32_t cur_lba = lba_au;
        uint32_t cur_slot = reserved_base;
        size_t off = 0;
        auto& tx_entry = pending_txs_[tx_id];
        tx_entry.generation = ++next_tx_generation_;
        auto& tx_vec = tx_entry.extents;

        for (size_t ri = 0; ri < runs.size(); ++ri) {
            const auto& r = runs[ri];
            size_t run_bytes = static_cast<size_t>(r.len) * cfg_.au_size;
            uint64_t dhash = (runs.size() == 1)
                                 ? whole_hash
                                 : XXH3_64bits(bytes + off, run_bytes);

            if (!use_staging) {
                AlignedBuffer big(run_bytes, kBlockAlign);
                std::memcpy(big.ptr, bytes + off, run_bytes);
                lk.unlock();
                WriteAttempt attempt(faulted_);
                bool ok =
                    !faulted() && attempt.finish(
                                      co_await pwrite_exact(
                                          q, fd_, pba_to_disk_offset(r.pba),
                                          big.ptr, run_bytes
                                      )
                                  );
                lk.lock();
                if (!ok)
                    co_return false;
            } else {
                std::memcpy(
                    stg.buf.bytes() +
                        static_cast<size_t>(cur_slot) * cfg_.au_size,
                    bytes + off, run_bytes
                );
                for (uint16_t i = 0; i < r.len; ++i) {
                    stg.slot_to_pba[cur_slot + i] = r.pba + i;
                    stg.insert_pba(
                        r.pba + i, cur_slot + i, StagingBuffer::kNoMeta
                    );
                }
                if (cur_slot + r.len > stg.used)
                    stg.used = cur_slot + r.len;
                cur_slot += r.len;
            }

            const auto ordinal = tx_vec.empty() ? 1 : tx_vec.back().ordinal + 1;
            tx_vec.push_back({obj_id, cur_lba, r.pba, r.len, dhash, ordinal});

            MetaRecord rec{};
            rec.op = static_cast<uint8_t>(MetaOp::PREPARE);
            rec.len_aus = r.len;
            rec.obj_id = obj_id;
            rec.lba_au = cur_lba;
            rec.pba_au = r.pba;
            rec.aux0 = tx_id;
            rec.aux1 = ordinal;
            rec.data_hash = dhash;
            stg.meta.push_back(rec);

            cur_lba += r.len;
            off += run_bytes;
        }
        record_staged_seq_locked(stg);
        co_return true;
    }
}

rawstd::Task<bool> Store::Impl::commit(rawio::Queue& q, uint64_t tx_id) {
    // Drain acknowledged slices before replacing the entire AU. A drain
    // serializes with the RMW stripe and invalidates outstanding async reads.
    if (!co_await flush_sub_au_cache(q, /*holds_flush_lane=*/false))
        co_return false;
    for (;;) {
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            co_await wait_writable(q);
            continue;
        }
        std::vector<size_t> rmw_stripes;
        uint64_t expected_gen = 0;
        {
            ReadGuard lk(mu_);
            auto it = pending_txs_.find(tx_id);
            if (it == pending_txs_.end())
                co_return false;
            expected_gen = it->second.generation;
            for (const auto& ext : it->second.extents) {
                size_t count = std::min<size_t>(ext.len_aus, kNumRmwLocks);
                for (size_t i = 0; i < count; ++i) {
                    rmw_stripes.push_back(rmw_stripe(
                        ext.obj_id, ext.lba_au + static_cast<uint32_t>(i)
                    ));
                }
            }
            std::sort(rmw_stripes.begin(), rmw_stripes.end());
            rmw_stripes.erase(
                std::unique(rmw_stripes.begin(), rmw_stripes.end()),
                rmw_stripes.end()
            );
        }
        RmwStripeSetLock rlk(rmw_locks_, std::move(rmw_stripes));
        WriteGuard lk(mu_);
        if (compact_quiesce_.load(std::memory_order_acquire))
            continue;
        if (faulted())
            co_return false;
        auto it = pending_txs_.find(tx_id);
        if (it == pending_txs_.end())
            co_return false;
        if (it->second.generation != expected_gen)
            continue;

        // A concurrent partial write may have arrived after the drain.
        // Leave the transaction pending so a retry can drain it safely.
        if (sub_au_active_.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> cache_lock(sub_au_mu_);
            for (const auto& ext : it->second.extents) {
                uint64_t key =
                    (static_cast<uint64_t>(ext.obj_id) << 32) | ext.lba_au;
                for (uint32_t i = 0; i < ext.len_aus; ++i)
                    if (sub_au_cache_.contains(key + i))
                        co_return false;
            }
        }

        for (const auto& ext : it->second.extents) {
            auto oit = objects_.find(ext.obj_id);
            if (oit != objects_.end()) {
                apply_live_overwrite(
                    oit->second, ext.lba_au, ext.len_aus, ext.pba_au,
                    oit->second.cur_gen, true, active_staging_
                );
                bump_rmw_gen(ext.obj_id, ext.lba_au, ext.len_aus);
            } else {
                quarantine_run(ext.pba_au, ext.len_aus, active_staging_);
            }
        }
        pending_txs_.erase(it);

        MetaRecord rec{};
        rec.op = static_cast<uint8_t>(MetaOp::COMMIT);
        rec.aux0 = tx_id;
        auto& stg = staging_[active_staging_];
        stg.meta.push_back(rec);
        record_staged_seq_locked(stg);
        co_return true;
    }
}

rawstd::Task<bool> Store::Impl::abort(rawio::Queue& q, uint64_t tx_id) {
    for (;;) {
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            co_await wait_writable(q);
            continue;
        }
        WriteGuard lk(mu_);
        if (compact_quiesce_.load(std::memory_order_acquire))
            continue;
        if (faulted())
            co_return false;
        auto it = pending_txs_.find(tx_id);
        if (it == pending_txs_.end())
            co_return false;

        for (const auto& ext : it->second.extents) {
            quarantine_run(ext.pba_au, ext.len_aus, active_staging_);
        }
        pending_txs_.erase(it);

        MetaRecord rec{};
        rec.op = static_cast<uint8_t>(MetaOp::ABORT);
        rec.aux0 = tx_id;
        auto& stg = staging_[active_staging_];
        stg.meta.push_back(rec);
        record_staged_seq_locked(stg);
        co_return true;
    }
}

std::vector<uint64_t> Store::Impl::list_pending_txs() const {
    ReadGuard lk(mu_);
    std::vector<uint64_t> out;
    out.reserve(pending_txs_.size());
    for (const auto& [tx_id, _] : pending_txs_) {
        out.push_back(tx_id);
    }
    std::sort(out.begin(), out.end());
    return out;
}

rawstd::Task<bool> Store::prepare(
    rawio::Queue& q, uint64_t tx_id, uint32_t obj_id, uint32_t lba_au,
    const void* buf, uint16_t len_aus
) {
    return impl_->prepare(q, tx_id, obj_id, lba_au, buf, len_aus);
}

rawstd::Task<bool> Store::swap_write(
    rawio::Queue& q, uint64_t tx_id, uint32_t obj_id, uint32_t lba_au,
    const void* new_buf, uint16_t len_aus, void* out_delta_buf
) {
    return impl_->swap_write(
        q, tx_id, obj_id, lba_au, new_buf, len_aus, out_delta_buf
    );
}

rawstd::Task<bool> Store::xor_apply(
    rawio::Queue& q, uint64_t tx_id, uint32_t obj_id, uint32_t lba_au,
    const void* delta_buf, uint16_t len_aus
) {
    return impl_->xor_apply(q, tx_id, obj_id, lba_au, delta_buf, len_aus);
}

rawstd::Task<bool> Store::commit(rawio::Queue& q, uint64_t tx_id) {
    return impl_->commit(q, tx_id);
}

rawstd::Task<bool> Store::abort(rawio::Queue& q, uint64_t tx_id) {
    return impl_->abort(q, tx_id);
}

std::vector<uint64_t> Store::list_pending_txs() const {
    return impl_->list_pending_txs();
}

} // namespace rawlog
