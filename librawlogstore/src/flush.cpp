#include <rawlogstore/store.hpp>

#include "store_internal.hpp"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <thread>

namespace rawlog {

using detail::compute_batch_hash;
using detail::max_normal_records_per_batch;
using detail::WriteAttempt;

namespace {

uint32_t align_up(uint32_t val, uint32_t align) {
    return ((val + align - 1) / align) * align;
}

} // namespace

Store::Impl::MetaLogCheckpoint Store::Impl::save_meta_log_checkpoint() const {
    return {meta_chain_.size(), meta_head_off_, next_lsn_,
            durable_lsn_,       journal_epoch_, next_recovery_epoch_};
}

void Store::Impl::rollback_meta_log_checkpoint(const MetaLogCheckpoint& cp) {
    std::unique_lock lk(mu_);
    while (meta_chain_.size() > cp.chain_size) {
        uint32_t seg = meta_chain_.back().seg_id;
        meta_chain_.pop_back();
        free_meta_seg_locked(seg);
    }
    meta_head_off_ = cp.head_off;
    next_lsn_ = cp.next_lsn;
    durable_lsn_ = cp.durable_lsn;
    journal_epoch_ = cp.journal_epoch;
    next_recovery_epoch_ = cp.next_recovery_epoch;
}

bool Store::Impl::has_pending_quarantine() const {
    std::shared_lock lk(mu_);
    return !quarantine_.empty();
}

rawstd::Task<bool> Store::Impl::acquire_flush_lane(
    rawio::Queue& q, bool do_fsync, bool drain_sub_au, uint64_t want_seq,
    bool reclaim_quarantine, bool& out_acquired
) {
    out_acquired = false;
    for (;;) {
        std::shared_ptr<FlushWaiter> waiter;
        bool same_queue = false;
        {
            std::lock_guard<std::mutex> lk(flush_lane_mu_);
            if (faulted())
                co_return false;
            bool sub_au_dirty =
                drain_sub_au &&
                sub_au_active_.load(std::memory_order_acquire) != 0;
            uint64_t cur_want_seq =
                (drain_sub_au && want_seq == 0)
                    ? staged_seq_.load(std::memory_order_acquire)
                    : want_seq;
            if (do_fsync && !reclaim_quarantine && !sub_au_dirty &&
                cur_want_seq > 0 &&
                flushed_seq_.load(std::memory_order_acquire) >= cur_want_seq) {
                co_return true;
            }
            if (!flush_in_progress_) {
                flush_in_progress_ = true;
                flush_owner_queue_ = &q;
                ++active_flush_wave_id_;
                out_acquired = true;
                co_return true;
            }
            waiter = std::make_shared<FlushWaiter>();
            waiter->want_seq = cur_want_seq;
            waiter->min_wave_id = (drain_sub_au && sub_au_dirty)
                                      ? (active_flush_wave_id_ + 1)
                                      : 0;
            waiter->do_fsync = do_fsync;
            waiter->drain_sub_au = drain_sub_au;
            if (flush_owner_queue_ == &q) {
                same_queue = true;
            } else {
                waiter->wake = std::make_shared<rawthread::Wake>();
                flush_waiters_.push_back(waiter);
            }
        }
        if (same_queue) {
            struct SameQueueAwaiter {
                Store::Impl* self;
                rawio::Queue* q;
                std::shared_ptr<FlushWaiter> waiter;
                bool await_ready() const noexcept { return false; }
                bool await_suspend(std::coroutine_handle<> h) noexcept {
                    std::lock_guard<std::mutex> lk(self->flush_lane_mu_);
                    if (!self->flush_in_progress_ ||
                        self->flush_owner_queue_ != q) {
                        return false;
                    }
                    waiter->handle = h;
                    self->flush_waiters_.push_back(std::move(waiter));
                    return true;
                }
                void await_resume() const noexcept {}
            };
            co_await SameQueueAwaiter{this, &q, waiter};
        } else {
            co_await waiter->wake->wait(q);
        }
        if (waiter->satisfied) {
            if (!waiter->ok)
                co_return false;
            if (!reclaim_quarantine || !has_pending_quarantine())
                co_return true;
        }
    }
}

void Store::Impl::release_flush_lane(
    bool last_ok, uint64_t done_seq, bool did_fsync, bool did_drain_sub_au
) {
    last_ok = last_ok && !faulted();
    std::vector<std::shared_ptr<FlushWaiter>> to_wake;
    {
        std::lock_guard<std::mutex> lk(flush_lane_mu_);
        const uint64_t finished_wave_id = active_flush_wave_id_;
        flush_in_progress_ = false;
        flush_owner_queue_ = nullptr;
        for (auto& w : flush_waiters_) {
            bool seq_done =
                !w->do_fsync || (did_fsync && w->want_seq <= done_seq);
            bool drain_done =
                !w->drain_sub_au || w->min_wave_id == 0 ||
                ((did_fsync || !w->do_fsync) && did_drain_sub_au &&
                 finished_wave_id >= w->min_wave_id);
            if (!last_ok || (seq_done && drain_done)) {
                w->satisfied = true;
                w->ok = last_ok;
            }
        }
        to_wake = std::move(flush_waiters_);
        flush_waiters_.clear();
    }
    for (auto& w : to_wake) {
        if (w->handle) {
            w->handle.resume();
        } else if (w->wake) {
            try {
                w->wake->signal();
            } catch (...) {
            }
        }
    }
}

void Store::Impl::collect_staging_data_reqs(
    StagingBuffer& flushing, std::vector<IoRequest>& reqs
) const {
    // Limit individual data writes to 1 MiB for 4 KiB AUs. Keep the
    // staging capacity and the metadata batch unchanged.
    const uint32_t max_run =
        cfg_.au_size == block_align ? (1u << 20) / block_align : staging_slots_;
    uint32_t s = 0;
    while (s < flushing.used) {
        uint32_t pba = flushing.slot_to_pba[s];
        if (pba == invalid_pba) {
            ++s;
            continue;
        }
        uint32_t run = 1;
        while (run < max_run && s + run < flushing.used &&
               flushing.slot_to_pba[s + run] == pba + run) {
            ++run;
        }
        reqs.push_back(
            {IoRequest::Op::WRITE, pba_to_disk_offset(pba), run * cfg_.au_size,
             flushing.buf.bytes() + static_cast<size_t>(s) * cfg_.au_size}
        );
        s += run;
    }
}

rawstd::Task<bool> Store::Impl::submit_flush(
    rawio::Queue& q, bool do_fsync, bool drain_sub_au, uint64_t want_seq,
    bool reclaim_quarantine
) {
    if (faulted())
        co_return false;
    bool acquired = false;
    if (!co_await acquire_flush_lane(
            q, do_fsync, drain_sub_au, want_seq, reclaim_quarantine, acquired
        ))
        co_return false;
    if (!acquired)
        co_return !faulted();

    bool ok = false;
    uint64_t done_seq = flushed_seq_.load(std::memory_order_acquire);
    LaneReleaseGuard lane_guard{this, ok, done_seq, do_fsync, drain_sub_au};
    try {
        ok = true;
        if (drain_sub_au) {
            ok = co_await flush_sub_au_cache(q, /*holds_flush_lane=*/true);
        }
        if (ok) {
            ok = co_await flush_wave(
                q, do_fsync, done_seq, /*allow_auto_compact=*/true
            );
        }
    } catch (...) {
        ok = false;
    }
    co_return ok;
}

rawstd::Task<bool> Store::Impl::flush_wave(
    rawio::Queue& q, bool do_fsync, uint64_t& done_seq, bool allow_auto_compact
) {
    if (faulted())
        co_return false;
    if (!do_fsync && allow_auto_compact &&
        should_auto_compact(/*rolled_over=*/false)) {
        do_fsync = true;
    }

    for (;;) {
        uint8_t flushing_idx = 0;
        bool was_retry = false;
        bool nothing_to_write = false;
        uint64_t prev_lsn_if_empty = 0;
        bool needs_quarantine_barrier = false;
        uint64_t wave_unsynced_gen = 0;
        bool has_prior_unsynced = false;

        {
            std::unique_lock lk(mu_);
            wave_unsynced_gen = unsynced_write_gen_;
            has_prior_unsynced = unsynced_write_gen_ != synced_write_gen_;
            if (retry_flushing_idx_ >= 0) {
                flushing_idx = static_cast<uint8_t>(retry_flushing_idx_);
                was_retry = true;
            } else {
                auto& cur = staging_[active_staging_];
                if (cur.meta.empty() && cur.used == 0 &&
                    cur.obj_metas.empty() &&
                    cur.slot_cursor.load(std::memory_order_acquire) == 0 &&
                    cur.writers_in_flight.load(std::memory_order_acquire) ==
                        0) {
                    nothing_to_write = true;
                    prev_lsn_if_empty = next_lsn_ - 1;
                    needs_quarantine_barrier =
                        !quarantine_.empty() &&
                        quarantine_.front().free_after_lsn > reusable_lsn_;
                } else {
                    flushing_idx = active_staging_;
                    active_staging_ ^= 1;
                    staging_[active_staging_].slot_cursor.store(
                        next_reserved_slots_, std::memory_order_relaxed
                    );
                    next_reserved_slots_ = 0;
                    staging_generation_.fetch_add(1, std::memory_order_release);
                }
            }
        }

        if (nothing_to_write) {
            if (do_fsync) {
                uint64_t barrier_lsn = prev_lsn_if_empty;
                MetaLogCheckpoint cp = save_meta_log_checkpoint();
                std::vector<IoRequest> reqs;
                std::vector<AlignedBuffer> owned_meta_bufs;
                meta_io_buf_in_reqs_ = false;
                try {
                    if (needs_quarantine_barrier) {
                        if (!enqueue_meta_batch(
                                batch_flag_normal, nullptr, 0, 0,
                                owned_meta_bufs, reqs, barrier_lsn
                            )) {
                            rollback_meta_log_checkpoint(cp);
                            co_return false;
                        }
                        if (post_open_rollover_fence_ && reqs.size() > 1) {
                            std::vector<IoRequest> first_reqs(
                                reqs.begin() + 1, reqs.end()
                            );
                            IoRequest link_req = reqs.front();
                            if (faulted())
                                co_return false;
                            {
                                WriteAttempt attempt(faulted_);
                                if (!attempt.finish(
                                        co_await submit_batch(
                                            q, fd_, first_reqs
                                        )
                                    )) {
                                    rollback_meta_log_checkpoint(cp);
                                    co_return false;
                                }
                            }
                            if (faulted())
                                co_return false;
                            {
                                WriteAttempt attempt(faulted_);
                                if (!attempt.finish(
                                        co_await fsync_device(q, fd_)
                                    )) {
                                    rollback_meta_log_checkpoint(cp);
                                    co_return false;
                                }
                            }
                            has_prior_unsynced = false;
                            reqs = {link_req};
                        }
                        const bool use_dsync =
                            reqs.size() == 1 && !has_prior_unsynced;
                        if (faulted())
                            co_return false;
                        {
                            WriteAttempt attempt(faulted_);
                            if (!attempt.finish(
                                    co_await submit_batch(
                                        q, fd_, reqs, use_dsync
                                    )
                                )) {
                                rollback_meta_log_checkpoint(cp);
                                co_return false;
                            }
                        }
                        if (!use_dsync) {
                            if (faulted())
                                co_return false;
                            WriteAttempt attempt(faulted_);
                            if (!attempt.finish(
                                    co_await fsync_device(q, fd_)
                                )) {
                                rollback_meta_log_checkpoint(cp);
                                co_return false;
                            }
                        }
                    } else {
                        if (faulted())
                            co_return false;
                        WriteAttempt attempt(faulted_);
                        if (!attempt.finish(co_await fsync_device(q, fd_))) {
                            rollback_meta_log_checkpoint(cp);
                            co_return false;
                        }
                    }
                } catch (...) {
                    rollback_meta_log_checkpoint(cp);
                    co_return false;
                }
                std::unique_lock lk(mu_);
                stats_.flushes_total++;
                synced_write_gen_ =
                    std::max(synced_write_gen_, wave_unsynced_gen);
                if (needs_quarantine_barrier) {
                    reusable_lsn_ = std::max(reusable_lsn_, durable_lsn_);
                    if (journal_epoch_ > cp.journal_epoch)
                        post_open_rollover_fence_ = false;
                }
                durable_lsn_ = barrier_lsn;
                for (auto& [oid, obj] : objects_) {
                    if (obj.ec_written_trimmed_seq >
                        obj.ec_durable_trimmed_seq) {
                        obj.ec_durable_trimmed_seq = obj.ec_written_trimmed_seq;
                    }
                }
                uint64_t prev_flushed =
                    flushed_seq_.load(std::memory_order_relaxed);
                if (written_seq_ > prev_flushed) {
                    flushed_seq_.store(written_seq_, std::memory_order_release);
                }
                done_seq = flushed_seq_.load(std::memory_order_relaxed);
                drain_quarantine();
            }
            co_return true;
        }

        auto& flushing = staging_[flushing_idx];
        while (flushing.writers_in_flight.load(std::memory_order_acquire) > 0) {
            std::this_thread::yield();
        }

        MetaLogCheckpoint cp = save_meta_log_checkpoint();
        auto fail_and_retain = [&]() -> bool {
            rollback_meta_log_checkpoint(cp);
            retry_flushing_idx_ = static_cast<int8_t>(flushing_idx);
            return false;
        };
        bool more_staged_after_retry = false;
        try {
            std::vector<IoRequest> reqs;
            std::vector<AlignedBuffer> owned_meta_bufs;
            meta_io_buf_in_reqs_ = false;
            collect_staging_data_reqs(flushing, reqs);

            uint64_t batch_lsn = (next_lsn_ > 1) ? (next_lsn_ - 1) : 0;
            bool wrote_meta_batch = false;
            bool need_quarantine_lsn = false;
            std::vector<size_t> link_req_indices;
            auto enqueue_meta = [&](uint32_t flags, const void* payload,
                                    uint32_t payload_bytes,
                                    uint32_t record_count) -> bool {
                size_t before = reqs.size();
                if (!enqueue_meta_batch(
                        flags, payload, payload_bytes, record_count,
                        owned_meta_bufs, reqs, batch_lsn
                    )) {
                    return false;
                }
                if (reqs.size() > before + 1)
                    link_req_indices.push_back(before);
                return true;
            };
            if (!flushing.meta.empty() || !reqs.empty()) {
                const uint32_t max_records =
                    max_normal_records_per_batch(seg_bytes_);
                size_t off = 0;
                do {
                    uint32_t count = static_cast<uint32_t>(std::min<size_t>(
                        max_records, flushing.meta.size() - off
                    ));
                    // Replay validates a whole batch. Never split inside a
                    // multi-run PUT group (marked via meta_cont) as long as the
                    // group fits in a single batch.
                    if (off + count < flushing.meta.size()) {
                        uint32_t trimmed = count;
                        while (trimmed > 0 && flushing.meta_cont[off + trimmed])
                            --trimmed;
                        if (trimmed > 0)
                            count = trimmed;
                    }
                    const MetaRecord* batch_records =
                        count == 0 ? nullptr : flushing.meta.data() + off;
                    if (!enqueue_meta(
                            batch_flag_normal, batch_records,
                            count * static_cast<uint32_t>(sizeof(MetaRecord)),
                            count
                        )) {
                        co_return fail_and_retain();
                    }
                    wrote_meta_batch = true;
                    off += count;
                } while (off < flushing.meta.size());
                need_quarantine_lsn = true;
            }

            for (auto& [obj_id, value] : flushing.obj_metas) {
                const auto& blob = value.blob;
                std::vector<uint8_t> payload(
                    sizeof(ObjMetaHeader) + blob.size()
                );
                ObjMetaHeader oh{obj_id, static_cast<uint32_t>(blob.size())};
                std::memcpy(payload.data(), &oh, sizeof(oh));
                if (!blob.empty()) {
                    const size_t blob_offset = sizeof(oh);
                    std::memcpy(
                        payload.data() + blob_offset, blob.data(), blob.size()
                    );
                }
                if (!enqueue_meta(
                        batch_flag_obj_meta, payload.data(),
                        static_cast<uint32_t>(payload.size()), 1
                    )) {
                    co_return fail_and_retain();
                }
                value.lsn = batch_lsn;
                wrote_meta_batch = true;
            }

            bool need_empty_barrier = false;
            if (do_fsync && flushing.meta.empty() &&
                flushing.obj_metas.empty() && reqs.empty()) {
                std::shared_lock lk(mu_);
                need_empty_barrier =
                    !quarantine_.empty() &&
                    quarantine_.front().free_after_lsn > reusable_lsn_;
            }
            if (need_empty_barrier) {
                if (!enqueue_meta(batch_flag_normal, nullptr, 0, 0)) {
                    co_return fail_and_retain();
                }
                wrote_meta_batch = true;
            }
            if (need_quarantine_lsn) {
                assign_quarantine_lsn(flushing_idx, batch_lsn);
            }

            // Preserve normal submit cadence unless this rollover spent
            // the reserve. Reclaim it before accepting another wave.
            if (!do_fsync && allow_auto_compact && !link_req_indices.empty()) {
                std::shared_lock lk(mu_);
                do_fsync = free_seg_count_ < reserved_meta_free_segs;
            }

            if (post_open_rollover_fence_ && !link_req_indices.empty()) {
                // When Store::open() skipped write_recovery_barrier(), a
                // pre-reboot torn rollover could have left a batch at the same
                // LSN in the target segment. Persist target segment heads
                // before writing any link.
                std::vector<IoRequest> first_reqs;
                std::vector<IoRequest> link_reqs;
                first_reqs.reserve(reqs.size() - link_req_indices.size());
                link_reqs.reserve(link_req_indices.size());
                size_t li = 0;
                for (size_t i = 0; i < reqs.size(); ++i) {
                    if (li < link_req_indices.size() &&
                        i == link_req_indices[li]) {
                        link_reqs.push_back(reqs[i]);
                        ++li;
                    } else {
                        first_reqs.push_back(reqs[i]);
                    }
                }
                if (faulted())
                    co_return false;
                {
                    WriteAttempt attempt(faulted_);
                    if (!attempt.finish(
                            co_await submit_batch(q, fd_, first_reqs)
                        ))
                        co_return fail_and_retain();
                }
                if (faulted())
                    co_return false;
                {
                    WriteAttempt attempt(faulted_);
                    if (!attempt.finish(co_await fsync_device(q, fd_)))
                        co_return fail_and_retain();
                }
                has_prior_unsynced = false;
                reqs = std::move(link_reqs);
            }

            const bool use_dsync =
                do_fsync && reqs.size() == 1 && !has_prior_unsynced;
            {
                if (faulted())
                    co_return false;
                WriteAttempt attempt(faulted_);
                if (!attempt.finish(
                        co_await submit_batch(q, fd_, reqs, use_dsync)
                    ))
                    co_return fail_and_retain();
            }
            if (do_fsync && !use_dsync) {
                if (faulted())
                    co_return false;
                WriteAttempt attempt(faulted_);
                if (!attempt.finish(co_await fsync_device(q, fd_)))
                    co_return fail_and_retain();
            }
            {
                std::unique_lock lk(mu_);
                if (!do_fsync && !reqs.empty()) {
                    ++unsynced_write_gen_;
                }
                written_seq_ = std::max(written_seq_, flushing.max_seq);
                // Publish LSNs only after successful submission. A retry
                // may assign different positions after a rollback.
                for (const auto& [id, value] : flushing.obj_metas) {
                    auto it = objects_.find(id);
                    if (it != objects_.end())
                        it->second.meta.lsn = value.lsn;
                }
                // A newer trim can be staged while this batch is in flight.
                // Only a submitted record can become durable at a barrier.
                for (const auto& rec : flushing.meta) {
                    if (rec.op != static_cast<uint8_t>(MetaOp::EC_TRIM_UNDO))
                        continue;
                    auto it = objects_.find(rec.obj_id);
                    if (it != objects_.end()) {
                        auto& written = it->second.ec_written_trimmed_seq;
                        written = std::max<uint64_t>(written, rec.aux0);
                    }
                }
                flushing.clear();
                retry_flushing_idx_ = -1;
                stats_.meta_batches++;
                if (do_fsync) {
                    stats_.flushes_total++;
                    synced_write_gen_ =
                        std::max(synced_write_gen_, wave_unsynced_gen);
                    if (wrote_meta_batch) {
                        reusable_lsn_ = std::max(reusable_lsn_, durable_lsn_);
                        if (journal_epoch_ > cp.journal_epoch)
                            post_open_rollover_fence_ = false;
                    }
                    durable_lsn_ = batch_lsn;
                    for (auto& [oid, obj] : objects_) {
                        if (obj.ec_written_trimmed_seq >
                            obj.ec_durable_trimmed_seq) {
                            obj.ec_durable_trimmed_seq =
                                obj.ec_written_trimmed_seq;
                        }
                    }
                    uint64_t prev_flushed =
                        flushed_seq_.load(std::memory_order_relaxed);
                    if (written_seq_ > prev_flushed) {
                        flushed_seq_.store(
                            written_seq_, std::memory_order_release
                        );
                    }
                    done_seq = flushed_seq_.load(std::memory_order_relaxed);
                    drain_quarantine();
                }
                if (was_retry && !staging_[active_staging_].is_empty()) {
                    more_staged_after_retry = true;
                }
            }
        } catch (...) {
            co_return fail_and_retain();
        }

        if (more_staged_after_retry)
            continue;

        if (do_fsync && allow_auto_compact &&
            (meta_chain_.size() >= 3 || meta_chain_.size() > cp.chain_size)) {
            // Bound work by the original closed segments. Stop when a
            // rotation no longer reduces the occupied journal space.
            const bool rolled_over = meta_chain_.size() > cp.chain_size;
            for (size_t left = meta_chain_.size() - 1;
                 left && should_auto_compact(rolled_over); --left) {
                const auto before =
                    std::pair{meta_chain_.size(), meta_head_off_};
                if (!co_await compact_oldest_meta_seg(q))
                    co_return false;
                if (std::pair{meta_chain_.size(), meta_head_off_} >= before)
                    break;
            }
        }
        co_return true;
    }
}

rawstd::Task<bool> Store::Impl::flush(rawio::Queue& q) {
    if (faulted())
        co_return false;
    // Sample sub_au_active_ BEFORE staged_seq_. Promotion to staging always
    // advances staged_seq_ (release) before decrementing sub_au_active_
    // (release), so observing sub_au_active_ == 0 guarantees want_seq includes
    // every previously promoted sub-AU write.
    bool sub_au_dirty = sub_au_active_.load(std::memory_order_acquire) != 0;
    uint64_t want_seq = staged_seq_.load(std::memory_order_acquire);
    if (!sub_au_dirty && want_seq > 0 &&
        flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
        co_return true;
    }
    co_return co_await submit_flush(
        q, /*do_fsync=*/true, /*drain_sub_au=*/true, sub_au_dirty ? 0 : want_seq
    );
}

bool Store::Impl::enqueue_meta_batch(
    uint32_t flags, const void* payload, uint32_t payload_bytes,
    uint32_t record_count, std::vector<AlignedBuffer>& owned_bufs,
    std::vector<IoRequest>& reqs, uint64_t& out_batch_lsn,
    bool allow_last_block, std::optional<uint32_t> batch_epoch
) {
    uint32_t batch_bytes = align_up(
        static_cast<uint32_t>(sizeof(MetaBatchHeader)) + payload_bytes,
        block_align
    );
    uint32_t usable = seg_bytes_ - block_align;
    if (batch_bytes > usable)
        return false;

    uint32_t cur_seg = meta_chain_.back().seg_id;
    uint64_t cur_durable = 0;
    const uint32_t link_epoch = journal_epoch_;
    uint32_t effective_epoch = batch_epoch.value_or(journal_epoch_);

    if (meta_head_off_ + batch_bytes > usable) {
        uint32_t new_seg = invalid_seg;
        uint64_t link_lsn = 0;
        {
            std::unique_lock lk(mu_);
            new_seg = alloc_meta_seg_locked();
            if (new_seg == invalid_seg) {
                drain_quarantine();
                new_seg = alloc_meta_seg_locked();
            }
            if (new_seg == invalid_seg)
                return false;
            if (!allow_last_block && batch_bytes == usable &&
                free_seg_count_ == 0) {
                drain_quarantine();
                if (free_seg_count_ == 0) {
                    free_meta_seg_locked(new_seg);
                    return false;
                }
            }
            cur_durable = durable_lsn_;
            link_lsn = next_lsn_;
        }
        struct RolloverSegGuard {
            Impl* store;
            uint32_t seg;
            ~RolloverSegGuard() {
                if (seg != invalid_seg) {
                    std::unique_lock lk(store->mu_);
                    store->free_meta_seg_locked(seg);
                }
            }
        } seg_guard{this, new_seg};

        owned_bufs.emplace_back(block_align, block_align);
        auto& lbuf = owned_bufs.back();
        MetaRecord lrec{};
        lrec.op = static_cast<uint8_t>(MetaOp::LINK_NEXT_SEG);
        lrec.aux0 = new_seg;
        MetaBatchHeader lhdr{};
        lhdr.magic = meta_batch_magic;
        lhdr.lsn = link_lsn;
        lhdr.durable_lsn = cur_durable;
        lhdr.record_count = 1;
        lhdr.total_bytes = block_align;
        lhdr.flags = batch_flag_normal;
        lhdr.epoch = link_epoch;
        lhdr.header_and_body_hash =
            compute_batch_hash(journal_seed_, lhdr, &lrec, sizeof(lrec));
        std::memcpy(lbuf.bytes(), &lhdr, sizeof(lhdr));
        const size_t record_offset = sizeof(lhdr);
        std::memcpy(lbuf.bytes() + record_offset, &lrec, sizeof(lrec));
        reqs.push_back(
            {IoRequest::Op::WRITE, seg_to_disk_offset(cur_seg) + meta_head_off_,
             block_align, lbuf.ptr}
        );
        {
            std::unique_lock lk(mu_);
            next_lsn_ = link_lsn + 1;
            meta_chain_.push_back({new_seg, link_lsn + 1});
            seg_guard.seg = invalid_seg;
        }
        meta_head_off_ = 0;
        cur_seg = new_seg;

        // If open() skipped write_recovery_barrier(), an orphaned rollover
        // target segment could hold stale batches beyond offset 0. Advance the
        // recovery epoch with a head barrier persisted before the link.
        if (post_open_rollover_fence_ && !batch_epoch) {
            const uint32_t fenced_epoch = next_recovery_epoch_ + 1;
            if (fenced_epoch == 0)
                return false;
            if (flags == batch_flag_normal && record_count == 0) {
                next_recovery_epoch_ = fenced_epoch;
                journal_epoch_ = fenced_epoch;
                effective_epoch = fenced_epoch;
            } else if (batch_bytes + block_align <= usable) {
                uint64_t fence_lsn = 0;
                {
                    std::unique_lock lk(mu_);
                    cur_durable = durable_lsn_;
                    fence_lsn = next_lsn_;
                }
                owned_bufs.emplace_back(block_align, block_align);
                auto& fbuf = owned_bufs.back();
                MetaBatchHeader fhdr{};
                fhdr.magic = meta_batch_magic;
                fhdr.lsn = fence_lsn;
                fhdr.durable_lsn = cur_durable;
                fhdr.record_count = 0;
                fhdr.total_bytes = block_align;
                fhdr.flags = batch_flag_normal;
                fhdr.epoch = fenced_epoch;
                fhdr.header_and_body_hash =
                    compute_batch_hash(journal_seed_, fhdr, nullptr, 0);
                std::memcpy(fbuf.bytes(), &fhdr, sizeof(fhdr));
                reqs.push_back(
                    {IoRequest::Op::WRITE, seg_to_disk_offset(cur_seg),
                     block_align, fbuf.ptr}
                );
                {
                    std::unique_lock lk(mu_);
                    next_lsn_ = fence_lsn + 1;
                    durable_lsn_ = fence_lsn;
                }
                meta_head_off_ = block_align;
                next_recovery_epoch_ = fenced_epoch;
                journal_epoch_ = fenced_epoch;
                effective_epoch = fenced_epoch;
            } else {
                // Full-size batch overwrites [0, usable) without room for a
                // leading epoch-bumping barrier. Durably clear the final link
                // block before publishing the rollover link so replay cannot
                // follow a stale link left in a reused orphan segment; keep
                // post_open_rollover_fence_ armed until an epoch bump lands.
                owned_bufs.emplace_back(block_align, block_align);
                reqs.push_back(
                    {IoRequest::Op::WRITE, seg_to_disk_offset(cur_seg) + usable,
                     block_align, owned_bufs.back().ptr}
                );
            }
        }
    } else if (!allow_last_block && meta_head_off_ + batch_bytes == usable) {
        // Leave room for a 1-block recovery barrier on reopen (either a block
        // in this segment or a free segment for rollover).
        std::unique_lock lk(mu_);
        if (free_seg_count_ == 0) {
            drain_quarantine();
            if (free_seg_count_ == 0)
                return false;
        }
    }

    uint64_t blsn = 0;
    {
        std::unique_lock lk(mu_);
        cur_durable = durable_lsn_;
        blsn = next_lsn_;
    }

    AlignedBuffer* mbuf = nullptr;
    if (!meta_io_buf_in_reqs_) {
        if (meta_io_buf_.size < batch_bytes)
            meta_io_buf_ = AlignedBuffer(batch_bytes, block_align);
        std::memset(meta_io_buf_.ptr, 0, batch_bytes);
        mbuf = &meta_io_buf_;
        meta_io_buf_in_reqs_ = true;
    } else {
        owned_bufs.emplace_back(batch_bytes, block_align);
        mbuf = &owned_bufs.back();
    }
    MetaBatchHeader hdr{};
    hdr.magic = meta_batch_magic;
    hdr.lsn = blsn;
    hdr.durable_lsn = cur_durable;
    hdr.record_count = record_count;
    hdr.total_bytes = batch_bytes;
    hdr.flags = flags;
    hdr.epoch = effective_epoch;
    hdr.header_and_body_hash =
        compute_batch_hash(journal_seed_, hdr, payload, payload_bytes);
    std::memcpy(mbuf->bytes(), &hdr, sizeof(hdr));
    if (payload_bytes > 0 && payload) {
        const size_t payload_offset = sizeof(hdr);
        std::memcpy(mbuf->bytes() + payload_offset, payload, payload_bytes);
    }
    reqs.push_back(
        {IoRequest::Op::WRITE, seg_to_disk_offset(cur_seg) + meta_head_off_,
         batch_bytes, mbuf->ptr}
    );
    {
        std::unique_lock lk(mu_);
        next_lsn_ = blsn + 1;
    }
    meta_head_off_ += batch_bytes;
    out_batch_lsn = blsn;
    return true;
}

} // namespace rawlog
