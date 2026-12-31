#include <rawlogstore/store.hpp>

#include "store_internal.hpp"

#include <rawstd/hash.h>

#include <algorithm>
#include <cstring>

namespace rawlog {

using detail::WriteAttempt;

// --- Versioned CoW Rollback Log for EC (RFC #1000) ---

static inline uint64_t pack_ec_aux1(uint32_t epoch, uint32_t write_set) {
    return (static_cast<uint64_t>(epoch) << 32) | write_set;
}

static inline void xor_copy_bytes(
    uint8_t* __restrict dst, const uint8_t* __restrict a,
    const uint8_t* __restrict b, size_t nbytes
) noexcept {
    auto* __restrict d64 = reinterpret_cast<uint64_t*>(dst);
    const auto* __restrict a64 = reinterpret_cast<const uint64_t*>(a);
    const auto* __restrict b64 = reinterpret_cast<const uint64_t*>(b);
    const size_t words = nbytes / sizeof(uint64_t);
    for (size_t i = 0; i < words; ++i) {
        d64[i] = a64[i] ^ b64[i];
    }
}

static inline void xor_inplace_bytes(
    uint8_t* __restrict dst, const uint8_t* __restrict src, size_t nbytes
) noexcept {
    auto* __restrict d64 = reinterpret_cast<uint64_t*>(dst);
    const auto* __restrict s64 = reinterpret_cast<const uint64_t*>(src);
    const size_t words = nbytes / sizeof(uint64_t);
    for (size_t i = 0; i < words; ++i) {
        d64[i] ^= s64[i];
    }
}

rawstd::Task<bool> Store::Impl::ec_put_impl(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, const void* buf,
    uint16_t len_aus, uint32_t epoch, uint64_t seq, uint32_t write_set,
    bool zero_data, uint64_t* sequence, WriteAction& action,
    uint64_t expected_incarnation, const void* xor_buf,
    const uint64_t* expected_rmw_gen, bool* rmw_conflict
) {
    action = WriteAction::Error;
    if (len_aus == 0 || len_aus > UINT32_MAX - lba_au || seq == 0)
        co_return false;
    if (!zero_data && !buf)
        co_return false;

    const auto* bytes = static_cast<const uint8_t*>(buf);
    const auto* xor_bytes = static_cast<const uint8_t*>(xor_buf);
    uint64_t whole_hash =
        (zero_data || xor_bytes != nullptr)
            ? 0
            : rawstd_hash_scalar(
                  bytes, static_cast<size_t>(len_aus) * cfg_.au_size
              );

    for (;;) {
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            action = WriteAction::Quiesced;
            co_return false;
        }
        std::unique_lock lk(mu_);
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            action = WriteAction::Quiesced;
            co_return false;
        }
        if (faulted())
            co_return false;
        auto it = objects_.find(obj_id);
        if (it == objects_.end())
            co_return false;
        auto& obj = it->second;
        if (expected_incarnation != 0 &&
            obj.incarnation != expected_incarnation)
            co_return false;
        expected_incarnation = obj.incarnation;
        if (!obj.contains(lba_au, len_aus))
            co_return false;

        if (expected_rmw_gen) {
            for (uint16_t i = 0; i < len_aus; ++i) {
                if (rmw_gen_[rmw_stripe(obj_id, lba_au + i)].load(
                        std::memory_order_acquire
                    ) != expected_rmw_gen[i]) {
                    if (rmw_conflict)
                        *rmw_conflict = true;
                    co_return false;
                }
            }
        }

        // Idempotent deduplication on (epoch, seq): already trimmed or in undo.
        // Out-of-order seq arrival across DISJOINT stripes (concurrent QD > 1)
        // is allowed; only reject if a newer seq overlaps [lba_au, lba_au +
        // len_aus).
        if (seq <= obj.ec_trimmed_seq) {
            if (sequence)
                *sequence = 0;
            co_return true;
        }
        auto uit = std::lower_bound(
            obj.ec_undo.begin(), obj.ec_undo.end(), seq,
            [](const EcUndoRecord& u, uint64_t s) { return u.seq < s; }
        );
        if (uit != obj.ec_undo.end() && uit->seq == seq) {
            // C04: verify (epoch, lba_au, len_aus) match before dedup ACK so
            // two clients/opens reusing seq cannot silently collide.
            if (uit->epoch != epoch || uit->lba_au != lba_au ||
                uit->len_aus != len_aus) {
                co_return false;
            }
            if (sequence)
                *sequence = 0;
            co_return true;
        }
        const uint32_t req_end = lba_au + len_aus;
        for (auto it2 = uit; it2 != obj.ec_undo.end(); ++it2) {
            if (it2->lba_au < req_end && lba_au < it2->lba_au + it2->len_aus) {
                co_return false;
            }
        }

        auto& stg = staging_[active_staging_];
        SmallRuns runs;
        uint32_t reserved_base = 0;
        const bool use_staging = (!zero_data && len_aus <= staging_slots_);

        if (!zero_data) {
            if (!has_data_space_locked(len_aus)) {
                if (!quarantine_.empty()) {
                    stats_.quarantine_flushes++;
                    action = WriteAction::Flush;
                    co_return false;
                }
                action = WriteAction::NoSpace;
                co_return false;
            }
            if (use_staging) {
                uint32_t cursor =
                    stg.slot_cursor.load(std::memory_order_acquire);
                bool reserved = false;
                while (cursor <= staging_slots_ &&
                       len_aus <= staging_slots_ - cursor) {
                    if (stg.slot_cursor.compare_exchange_weak(
                            cursor, cursor + len_aus, std::memory_order_acq_rel,
                            std::memory_order_acquire
                        )) {
                        reserved_base = cursor;
                        reserved = true;
                        break;
                    }
                }
                if (!reserved) {
                    action = WriteAction::Submit;
                    co_return false;
                }
            }
            if (!alloc_aus_locked(obj_id, len_aus, runs))
                co_return false;
        }

        EcUndoRecord undo_rec{};
        undo_rec.seq = seq;
        undo_rec.epoch = epoch;
        undo_rec.write_set = write_set;
        undo_rec.lba_au = lba_au;
        undo_rec.write_gen = obj.cur_gen;
        undo_rec.len_aus = len_aus;
        undo_rec.zero = zero_data;

        auto capture_old = [&](uint32_t olba, uint32_t opba, uint16_t olen,
                               uint32_t obirth) {
            // Pin old_pba in undo_rec (do NOT quarantine yet!)
            undo_rec.old_runs.push_back({olba, opba, olen, obirth});
        };

        auto* obj_ptr = &obj;
        auto* stg_ptr = &stg;
        const uint64_t old_compact = obj_ptr->compact_bytes();

        if (zero_data) {
            obj_ptr->live.clear_range(lba_au, len_aus, capture_old);
            MetaRecord rec{};
            rec.op = static_cast<uint8_t>(MetaOp::EC_PUT_UNDO);
            rec.flags = kEcUndoFlagZero;
            rec.len_aus = len_aus;
            rec.obj_id = obj_id;
            rec.lba_au = lba_au;
            rec.pba_au = invalid_pba;
            rec.aux0 = seq;
            rec.aux1 = pack_ec_aux1(epoch, write_set);
            rec.data_hash = 0;
            stg_ptr->push_meta(rec);
        } else {
            uint32_t cur_lba = lba_au;
            uint32_t cur_slot = reserved_base;
            size_t off = 0;

            for (size_t ri = 0; ri < runs.size(); ++ri) {
                const auto& r = runs[ri];
                size_t run_bytes = static_cast<size_t>(r.len) * cfg_.au_size;
                uint64_t dhash = 0;

                if (!use_staging) {
                    AlignedBuffer big(run_bytes, block_align);
                    if (xor_bytes) {
                        xor_copy_bytes(
                            big.bytes(), bytes + off, xor_bytes + off, run_bytes
                        );
                        dhash = rawstd_hash_scalar(big.bytes(), run_bytes);
                    } else {
                        std::memcpy(big.ptr, bytes + off, run_bytes);
                        dhash =
                            (runs.size() == 1)
                                ? whole_hash
                                : rawstd_hash_scalar(bytes + off, run_bytes);
                    }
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
                    ++unsynced_write_gen_;
                    // Re-validate object after re-acquiring mu_ (C16).
                    auto it_re = objects_.find(obj_id);
                    if (it_re == objects_.end() ||
                        it_re->second.incarnation != expected_incarnation)
                        co_return false;
                    obj_ptr = &it_re->second;
                    stg_ptr = &staging_[active_staging_];
                } else {
                    uint8_t* stg_dst =
                        stg_ptr->buf.bytes() +
                        static_cast<size_t>(cur_slot) * cfg_.au_size;
                    if (xor_bytes) {
                        xor_copy_bytes(
                            stg_dst, bytes + off, xor_bytes + off, run_bytes
                        );
                        dhash = rawstd_hash_scalar(stg_dst, run_bytes);
                    } else {
                        std::memcpy(stg_dst, bytes + off, run_bytes);
                        dhash =
                            (runs.size() == 1)
                                ? whole_hash
                                : rawstd_hash_scalar(bytes + off, run_bytes);
                    }
                    for (uint16_t i = 0; i < r.len; ++i) {
                        stg_ptr->slot_to_pba[cur_slot + i] = r.pba + i;
                        stg_ptr->insert_pba(
                            r.pba + i, cur_slot + i, StagingBuffer::no_meta
                        );
                    }
                    if (cur_slot + r.len > stg_ptr->used)
                        stg_ptr->used = cur_slot + r.len;
                    cur_slot += r.len;
                }

                obj_ptr->live.set_range(
                    cur_lba, r.len, r.pba, obj_ptr->cur_gen, capture_old
                );
                undo_rec.new_runs.push_back({cur_lba, r.pba, r.len, dhash});

                MetaRecord rec{};
                rec.op = static_cast<uint8_t>(MetaOp::EC_PUT_UNDO);
                rec.flags = 0;
                rec.len_aus = r.len;
                rec.obj_id = obj_id;
                rec.lba_au = cur_lba;
                rec.pba_au = r.pba;
                rec.aux0 = seq;
                rec.aux1 = pack_ec_aux1(epoch, write_set);
                rec.data_hash = dhash;
                stg_ptr->push_meta(rec, ri > 0);

                cur_lba += r.len;
                off += run_bytes;
            }
        }

        compact_bytes_ += obj_ptr->compact_bytes() - old_compact;
        bump_rmw_gen(obj_id, lba_au, len_aus);
        if (obj_ptr->ec_undo.empty() ||
            obj_ptr->ec_undo.back().seq < undo_rec.seq) {
            obj_ptr->ec_undo.push_back(std::move(undo_rec));
        } else {
            auto ins = std::lower_bound(
                obj_ptr->ec_undo.begin(), obj_ptr->ec_undo.end(), undo_rec.seq,
                [](const EcUndoRecord& u, uint64_t s) { return u.seq < s; }
            );
            obj_ptr->ec_undo.insert(ins, std::move(undo_rec));
        }
        record_staged_seq_locked(*stg_ptr);
        if (sequence)
            *sequence = stg_ptr->max_seq;
        co_return true;
    }
}

rawstd::Task<bool> Store::Impl::ec_put(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, const void* buf,
    uint16_t len_aus, uint32_t epoch, uint64_t seq, uint32_t write_set,
    bool zero_data, uint64_t* sequence
) {
    if (faulted())
        co_return false;
    for (;;) {
        WriteAction action = WriteAction::Error;
        if (co_await ec_put_impl(
                q, obj_id, lba_au, buf, len_aus, epoch, seq, write_set,
                zero_data, sequence, action
            ))
            co_return true;
        if (co_await retry_write_action(q, action) != 0)
            co_return false;
    }
}

rawstd::Task<bool> Store::Impl::ec_put_xor(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, const void* delta_buf,
    uint16_t len_aus, uint32_t epoch, uint64_t seq, uint32_t write_set,
    uint64_t* sequence
) {
    if (faulted())
        co_return false;
    if (len_aus == 0 || len_aus > UINT32_MAX - lba_au || seq == 0 || !delta_buf)
        co_return false;

    size_t nbytes = static_cast<size_t>(len_aus) * cfg_.au_size;
    uint64_t byte_off = static_cast<uint64_t>(lba_au) * cfg_.au_size;
    uint64_t incarnation = 0;
    if (!valid_byte_range(obj_id, byte_off, nbytes, &incarnation))
        co_return false;

    alignas(block_align) uint8_t stack_buf[16384];
    std::unique_ptr<AlignedBuffer> heap_buf;
    void* p_ptr = stack_buf;
    if (nbytes > sizeof(stack_buf)) {
        heap_buf = std::make_unique<AlignedBuffer>(nbytes, block_align);
        p_ptr = heap_buf->ptr;
    }

    uint64_t g0_stack[16];
    std::vector<uint64_t> g0_heap;
    uint64_t* g0 = g0_stack;
    if (len_aus > std::size(g0_stack)) {
        g0_heap.resize(len_aus);
        g0 = g0_heap.data();
    }

    for (;;) {
        WriteAction action = WriteAction::Error;
        bool rmw_conflict = false;
        // Fast idempotent dedup check BEFORE reading disk (prevents
        // double-XOR on TCP retry!). Never hold rmw_locks_ across co_await
        // (same io_uring worker thread would self-deadlock on mutex hash
        // collision); use optimistic rmw_gen_ validation instead.
        bool all_hole = false;
        {
            std::shared_lock lk(mu_);
            auto it = objects_.find(obj_id);
            if (it == objects_.end() || it->second.incarnation != incarnation)
                co_return false;
            if (seq <= it->second.ec_trimmed_seq) {
                if (sequence)
                    *sequence = 0;
                co_return true;
            }
            auto uit = std::lower_bound(
                it->second.ec_undo.begin(), it->second.ec_undo.end(), seq,
                [](const EcUndoRecord& u, uint64_t s) { return u.seq < s; }
            );
            if (uit != it->second.ec_undo.end() && uit->seq == seq) {
                if (uit->epoch != epoch || uit->lba_au != lba_au ||
                    uit->len_aus != len_aus) {
                    co_return false;
                }
                if (sequence)
                    *sequence = 0;
                co_return true;
            }
            for (uint16_t i = 0; i < len_aus; ++i) {
                g0[i] = rmw_gen_[rmw_stripe(obj_id, lba_au + i)].load(
                    std::memory_order_acquire
                );
            }
            if (len_aus == 1 &&
                it->second.live.lookup(lba_au).pba == invalid_pba) {
                all_hole = true;
            }
        }

        if (all_hole) {
            // P_old is all-zero hole: 0 ^ delta == delta, skip disk read
            // and XOR completely.
            if (co_await ec_put_impl(
                    q, obj_id, lba_au, delta_buf, len_aus, epoch, seq,
                    write_set, /*zero_data=*/false, sequence, action,
                    incarnation, /*xor_buf=*/nullptr, g0, &rmw_conflict
                ))
                co_return true;
        } else {
            if (!co_await read_bytes(
                    q, obj_id, byte_off, p_ptr, nbytes, gen_infinity,
                    incarnation
                ))
                co_return false;

            // Fused XOR-into-staging + single-pass XXH3 in ec_put_impl
            // (avoids modifying p_ptr and extra memory stream).
            if (co_await ec_put_impl(
                    q, obj_id, lba_au, p_ptr, len_aus, epoch, seq, write_set,
                    /*zero_data=*/false, sequence, action, incarnation,
                    delta_buf, g0, &rmw_conflict
                ))
                co_return true;
        }
        if (rmw_conflict)
            continue;
        if (co_await retry_write_action(q, action) != 0)
            co_return false;
    }
}

rawstd::Task<bool> Store::Impl::ec_put_swap_delta(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, const void* new_buf,
    void* out_delta_buf, uint16_t len_aus, uint32_t epoch, uint64_t seq,
    uint32_t write_set, bool zero_data, uint64_t* sequence
) {
    if (faulted())
        co_return false;
    if (len_aus == 0 || len_aus > UINT32_MAX - lba_au || seq == 0 ||
        !out_delta_buf)
        co_return false;
    if (!zero_data && !new_buf)
        co_return false;

    const size_t nbytes = static_cast<size_t>(len_aus) * cfg_.au_size;
    const uint64_t byte_off = static_cast<uint64_t>(lba_au) * cfg_.au_size;
    uint64_t incarnation = 0;
    if (!valid_byte_range(obj_id, byte_off, nbytes, &incarnation))
        co_return false;

    auto* delta_bytes = static_cast<uint8_t*>(out_delta_buf);
    const auto* new_bytes = static_cast<const uint8_t*>(new_buf);

    uint64_t g0_stack[16];
    std::vector<uint64_t> g0_heap;
    uint64_t* g0 = g0_stack;
    if (len_aus > std::size(g0_stack)) {
        g0_heap.resize(len_aus);
        g0 = g0_heap.data();
    }

    for (;;) {
        WriteAction action = WriteAction::Error;
        bool rmw_conflict = false;
        bool all_hole = false;
        {
            std::shared_lock lk(mu_);
            auto it = objects_.find(obj_id);
            if (it == objects_.end() || it->second.incarnation != incarnation)
                co_return false;
            // SWAP_DELTA must never silently succeed on a duplicate seq
            // without returning the true delta.
            if (seq <= it->second.ec_trimmed_seq)
                co_return false;
            auto uit = std::lower_bound(
                it->second.ec_undo.begin(), it->second.ec_undo.end(), seq,
                [](const EcUndoRecord& u, uint64_t s) { return u.seq < s; }
            );
            if (uit != it->second.ec_undo.end() && uit->seq == seq)
                co_return false;
            for (uint16_t i = 0; i < len_aus; ++i) {
                g0[i] = rmw_gen_[rmw_stripe(obj_id, lba_au + i)].load(
                    std::memory_order_acquire
                );
            }
            if (len_aus == 1 &&
                it->second.live.lookup(lba_au).pba == invalid_pba) {
                all_hole = true;
            }
        }

        if (all_hole) {
            if (zero_data) {
                std::memset(delta_bytes, 0, nbytes);
            } else {
                std::memcpy(delta_bytes, new_bytes, nbytes);
            }
        } else {
            if (!co_await read_bytes(
                    q, obj_id, byte_off, delta_bytes, nbytes, gen_infinity,
                    incarnation
                ))
                co_return false;
            if (!zero_data) {
                xor_inplace_bytes(delta_bytes, new_bytes, nbytes);
            }
        }

        if (co_await ec_put_impl(
                q, obj_id, lba_au, new_buf, len_aus, epoch, seq, write_set,
                zero_data, sequence, action, incarnation,
                /*xor_buf=*/nullptr, g0, &rmw_conflict
            ))
            co_return true;
        if (rmw_conflict)
            continue;
        if (co_await retry_write_action(q, action) != 0)
            co_return false;
    }
}

rawstd::Task<bool> Store::Impl::ec_rollback(
    rawio::Queue& q, uint32_t obj_id, uint32_t epoch, uint64_t seq
) {
    if (seq == 0)
        co_return false;
    for (;;) {
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            co_await wait_writable(q);
            continue;
        }
        std::unique_lock lk(mu_);
        if (compact_quiesce_.load(std::memory_order_acquire))
            continue;
        if (faulted())
            co_return false;
        auto it = objects_.find(obj_id);
        if (it == objects_.end())
            co_return false;
        auto& obj = it->second;

        // Idempotent if already absent (or already rolled back)
        auto uit = std::lower_bound(
            obj.ec_undo.begin(), obj.ec_undo.end(), seq,
            [](const EcUndoRecord& u, uint64_t s) { return u.seq < s; }
        );
        if (uit == obj.ec_undo.end() || uit->seq != seq)
            co_return true;

        // Must roll back overlapping entries on the same range in strictly
        // descending seq order (Invariant 2).
        const uint32_t rb_start = uit->lba_au;
        const uint32_t rb_end = uit->lba_au + uit->len_aus;
        for (auto it2 = std::next(uit); it2 != obj.ec_undo.end(); ++it2) {
            if (it2->lba_au < rb_end && rb_start < it2->lba_au + it2->len_aus) {
                co_return false;
            }
        }

        auto rec_undo = std::move(*uit);
        obj.ec_undo.erase(uit);

        const uint64_t old_compact = obj.compact_bytes();
        // Clear the rolled-back range and quarantine its new PBAs
        obj.live.clear_range(
            rec_undo.lba_au, rec_undo.len_aus,
            [&](uint32_t, uint32_t npba, uint16_t nlen, uint32_t) {
                quarantine_run(npba, nlen, active_staging_);
            }
        );
        // Restore pinned old_runs back into live
        for (const auto& oldr : rec_undo.old_runs) {
            obj.live.set_range(
                oldr.lba_au, oldr.len_aus, oldr.pba_au, oldr.birth_gen,
                [](uint32_t, uint32_t, uint16_t, uint32_t) {}
            );
        }
        compact_bytes_ += obj.compact_bytes() - old_compact;
        bump_rmw_gen(obj_id, rec_undo.lba_au, rec_undo.len_aus);

        MetaRecord rec{};
        rec.op = static_cast<uint8_t>(MetaOp::EC_ROLLBACK);
        rec.obj_id = obj_id;
        rec.aux0 = seq;
        rec.aux1 = epoch;
        auto& stg = staging_[active_staging_];
        stg.push_meta(rec);
        record_staged_seq_locked(stg);
        co_return true;
    }
}

rawstd::Task<bool> Store::Impl::ec_trim_undo(
    rawio::Queue& q, uint32_t obj_id, uint32_t epoch, uint64_t trimmed_seq
) {
    for (;;) {
        if (compact_quiesce_.load(std::memory_order_acquire)) {
            co_await wait_writable(q);
            continue;
        }
        std::unique_lock lk(mu_);
        if (compact_quiesce_.load(std::memory_order_acquire))
            continue;
        if (faulted())
            co_return false;
        auto it = objects_.find(obj_id);
        if (it == objects_.end())
            co_return false;
        auto& obj = it->second;

        if (trimmed_seq <= obj.ec_trimmed_seq)
            co_return true;
        obj.ec_trimmed_seq = trimmed_seq;

        while (!obj.ec_undo.empty() && obj.ec_undo.front().seq <= trimmed_seq) {
            const auto& u = obj.ec_undo.front();
            const uint32_t death_gen = u.write_gen;
            auto snap_ub = std::lower_bound(
                obj.alive_snaps.begin(), obj.alive_snaps.end(), death_gen
            );
            for (const auto& oldr : u.old_runs) {
                // Preserve in snapshot history under the NEWEST alive snapshot
                // covering [oldr.birth_gen, death_gen); otherwise quarantine.
                if (snap_ub != obj.alive_snaps.begin()) {
                    const uint32_t cover_snap = *(snap_ub - 1);
                    if (cover_snap >= oldr.birth_gen) {
                        for (uint16_t i = 0; i < oldr.len_aus; ++i) {
                            obj.history.insert(
                                oldr.lba_au + i, oldr.pba_au + i,
                                oldr.birth_gen, death_gen
                            );
                            obj.deadlists[cover_snap].push_back(
                                {oldr.lba_au + i, oldr.pba_au + i,
                                 oldr.birth_gen, death_gen}
                            );
                        }
                        continue;
                    }
                }
                quarantine_run(oldr.pba_au, oldr.len_aus, active_staging_);
            }
            obj.ec_undo.pop_front();
        }

        MetaRecord rec{};
        rec.op = static_cast<uint8_t>(MetaOp::EC_TRIM_UNDO);
        rec.obj_id = obj_id;
        rec.aux0 = trimmed_seq;
        rec.aux1 = epoch;
        auto& stg = staging_[active_staging_];
        stg.push_meta(rec);
        record_staged_seq_locked(stg);
        co_return true;
    }
}

bool Store::Impl::ec_list_undo(uint32_t obj_id, EcUndoState& out) const {
    std::shared_lock lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return false;
    // C06: report only durable trimmed_seq so recover() never skips rollback
    // for an in-RAM-only trim that has not been fsynced.
    out.trimmed_seq = it->second.ec_durable_trimmed_seq;
    out.entries.clear();
    out.entries.reserve(it->second.ec_undo.size());
    for (const auto& u : it->second.ec_undo) {
        out.entries.push_back(
            {u.seq, u.epoch, u.write_set, u.lba_au, u.len_aus, u.zero}
        );
    }
    return true;
}

rawstd::Task<bool> Store::ec_put(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, const void* buf,
    uint16_t len_aus, uint32_t epoch, uint64_t seq, uint32_t write_set,
    bool zero_data, uint64_t* sequence
) {
    return impl_->ec_put(
        q, obj_id, lba_au, buf, len_aus, epoch, seq, write_set, zero_data,
        sequence
    );
}

rawstd::Task<bool> Store::ec_put_xor(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, const void* delta_buf,
    uint16_t len_aus, uint32_t epoch, uint64_t seq, uint32_t write_set,
    uint64_t* sequence
) {
    return impl_->ec_put_xor(
        q, obj_id, lba_au, delta_buf, len_aus, epoch, seq, write_set, sequence
    );
}

rawstd::Task<bool> Store::ec_put_swap_delta(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, const void* new_buf,
    void* out_delta_buf, uint16_t len_aus, uint32_t epoch, uint64_t seq,
    uint32_t write_set, bool zero_data, uint64_t* sequence
) {
    return impl_->ec_put_swap_delta(
        q, obj_id, lba_au, new_buf, out_delta_buf, len_aus, epoch, seq,
        write_set, zero_data, sequence
    );
}

rawstd::Task<bool> Store::ec_rollback(
    rawio::Queue& q, uint32_t obj_id, uint32_t epoch, uint64_t seq
) {
    return impl_->ec_rollback(q, obj_id, epoch, seq);
}

rawstd::Task<bool> Store::ec_trim_undo(
    rawio::Queue& q, uint32_t obj_id, uint32_t epoch, uint64_t trimmed_seq
) {
    return impl_->ec_trim_undo(q, obj_id, epoch, trimmed_seq);
}

bool Store::ec_list_undo(uint32_t obj_id, EcUndoState& out) const {
    return impl_->ec_list_undo(obj_id, out);
}

} // namespace rawlog
