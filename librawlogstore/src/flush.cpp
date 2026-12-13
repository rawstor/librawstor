#include <rawlogstore/store.hpp>

#include "store_internal.hpp"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <thread>

namespace rawlog {

using detail::AsyncOpAwaitable;
using detail::compute_batch_hash;
using detail::max_normal_records_per_batch;
using detail::WriteAttempt;

namespace {

uint32_t align_up(uint32_t val, uint32_t align) {
    return ((val + align - 1) / align) * align;
}

} // namespace

Store::Impl::MetaLogCheckpoint Store::Impl::save_meta_log_checkpoint() const {
    return {meta_chain_.size(), meta_head_off_, next_lsn_};
}

void Store::Impl::rollback_meta_log_checkpoint(const MetaLogCheckpoint& cp) {
    WriteGuard lk(mu_);
    while (meta_chain_.size() > cp.chain_size) {
        uint32_t seg = meta_chain_.back().seg_id;
        meta_chain_.pop_back();
        free_meta_seg_locked(seg);
    }
    meta_head_off_ = cp.head_off;
    next_lsn_ = cp.next_lsn;
}

bool Store::Impl::has_pending_quarantine() const {
    ReadGuard lk(mu_);
    return !quarantine_.empty();
}

bool Store::Impl::acquire_sync_flush_lane(bool piggyback, uint64_t want_seq) {
    std::unique_lock<std::mutex> lk(flush_lane_mu_);
    for (;;) {
        if (piggyback && want_seq > 0 &&
            flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
            return false; // Already flushed by another wave (sync or async)
        }
        if (!flush_in_progress_) {
            flush_in_progress_ = true;
            ++active_flush_wave_id_;
            active_flush_q_ = nullptr;
            active_flush_thread_ = std::this_thread::get_id();
            return true;
        }
        assert(
            (active_flush_q_ == nullptr ||
             active_flush_thread_ != std::this_thread::get_id()) &&
            "synchronous Store flush called from event-loop thread during "
            "active async flush"
        );
        flush_lane_cv_.wait(lk, [&] {
            if (piggyback && want_seq > 0 &&
                flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
                return true;
            }
            return !flush_in_progress_;
        });
    }
}

void Store::Impl::release_flush_lane(
    bool last_ok, uint64_t done_seq, std::function<void(bool)> leader_cb,
    bool did_fsync, bool did_drain_sub_au
) {
    last_ok = last_ok && !faulted();
    std::vector<std::function<void(bool)>> ready;
    std::vector<std::shared_ptr<AsyncCompletion>> cancel_wakeups;
    if (leader_cb)
        ready.push_back(std::move(leader_cb));
    std::shared_ptr<AsyncCompletion> start_next_wakeup;
    std::function<void(bool)> next_leader_cb;

    {
        std::lock_guard<std::mutex> lk(flush_lane_mu_);
        const uint64_t finished_wave_id = active_flush_wave_id_;
        std::vector<AsyncFlushWaiter> still_waiting;
        for (auto& w : async_flush_waiters_) {
            bool seq_done =
                !w.do_fsync || (did_fsync && w.want_seq <= done_seq);
            bool drain_done = !w.drain_sub_au || w.min_wave_id == 0 ||
                              ((did_fsync || !w.do_fsync) && did_drain_sub_au &&
                               finished_wave_id >= w.min_wave_id);
            if (!last_ok || (seq_done && drain_done)) {
                ready.push_back(std::move(w.cb));
                if (w.start_next)
                    cancel_wakeups.push_back(std::move(w.start_next));
            } else {
                still_waiting.push_back(std::move(w));
            }
        }
        async_flush_waiters_.clear();
        if (!still_waiting.empty()) {
            auto next_leader = std::move(still_waiting.front());
            for (size_t i = 1; i < still_waiting.size(); ++i) {
                async_flush_waiters_.push_back(std::move(still_waiting[i]));
            }
            ++active_flush_wave_id_;
            active_flush_q_ = next_leader.q;
            active_flush_thread_ = next_leader.thread_id;
            if (next_leader.promoted)
                next_leader.promoted->store(true, std::memory_order_release);
            start_next_wakeup = std::move(next_leader.start_next);
            next_leader_cb = std::move(next_leader.cb);
            flush_lane_cv_.notify_all();
        } else {
            flush_in_progress_ = false;
            active_flush_q_ = nullptr;
            active_flush_thread_ = std::thread::id{};
            flush_lane_cv_.notify_all();
        }
    }

    for (auto& wu : cancel_wakeups) {
        try {
            wu->complete(-ECANCELED);
        } catch (...) {
        }
    }
    if (start_next_wakeup) {
        try {
            start_next_wakeup->complete(0);
        } catch (...) {
            faulted_.store(true, std::memory_order_release);
            release_flush_lane(
                false, done_seq, std::move(next_leader_cb), false
            );
        }
    }
    for (auto& fn : ready) {
        if (fn) {
            try {
                fn(last_ok);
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
        cfg_.au_size == kBlockAlign ? (1u << 20) / kBlockAlign : staging_slots_;
    uint32_t s = 0;
    while (s < flushing.used) {
        uint32_t pba = flushing.slot_to_pba[s];
        if (pba == kInvalidPba) {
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

bool Store::Impl::submit_pending_io(
    bool do_fsync, uint64_t want_seq, bool reclaim_quarantine
) {
    if (faulted())
        return false;
    if (do_fsync && want_seq > 0 &&
        flushed_seq_.load(std::memory_order_acquire) >= want_seq &&
        (!reclaim_quarantine || !has_pending_quarantine())) {
        return true;
    }

    if (!acquire_sync_flush_lane(do_fsync && !reclaim_quarantine, want_seq)) {
        return !faulted();
    }

    bool ok = false;
    uint64_t done_seq = flushed_seq_.load(std::memory_order_acquire);
    LaneReleaseGuard lane_guard{this, ok, done_seq, do_fsync};
    SyncAsyncQueueAdapter q(dev_);
    auto task = flush_wave(&q, do_fsync, done_seq, /*allow_auto_compact=*/true);
    if (!task.done())
        std::terminate();
    try {
        ok = task.get();
    } catch (...) {
        ok = false;
    }
    return ok;
}

rawstd::Task<bool> Store::Impl::flush_wave(
    AsyncIoQueue* q, bool do_fsync, uint64_t& done_seq, bool allow_auto_compact
) {
    if (faulted())
        co_return false;
    if (!do_fsync && allow_auto_compact && meta_chain_.size() >= 3) {
        do_fsync = true;
    }

    for (;;) {
        uint8_t flushing_idx = 0;
        bool was_retry = false;
        bool nothing_to_write = false;
        uint64_t prev_lsn_if_empty = 0;
        bool needs_quarantine_barrier = false;

        {
            WriteGuard lk(mu_);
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
                                kBatchFlagNormal, nullptr, 0, 0,
                                owned_meta_bufs, reqs, barrier_lsn
                            )) {
                            rollback_meta_log_checkpoint(cp);
                            co_return false;
                        }
                        if (faulted())
                            co_return false;
                        WriteAttempt attempt(faulted_);
                        AsyncOpAwaitable op;
                        q->submit_batch(reqs, [&op](int err) {
                            op.complete(err);
                        });
                        if (!attempt.finish(co_await op == 0)) {
                            rollback_meta_log_checkpoint(cp);
                            co_return false;
                        }
                    }
                    if (faulted())
                        co_return false;
                    WriteAttempt attempt(faulted_);
                    AsyncOpAwaitable op;
                    q->fsync([&op](int err) { op.complete(err); });
                    if (!attempt.finish(co_await op == 0)) {
                        rollback_meta_log_checkpoint(cp);
                        co_return false;
                    }
                } catch (...) {
                    rollback_meta_log_checkpoint(cp);
                    co_return false;
                }
                WriteGuard lk(mu_);
                stats_.flushes_total++;
                if (needs_quarantine_barrier)
                    reusable_lsn_ = std::max(reusable_lsn_, durable_lsn_);
                durable_lsn_ = barrier_lsn;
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
                if (reqs.size() == before + 2)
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
                    // Replay validates a whole batch. Keep consecutive staged
                    // PUTs together so a fragmented write cannot be torn.
                    // At most staging_slots_ such records fit in a wave.
                    if (off + count < flushing.meta.size()) {
                        auto staged_put = [&](size_t i) {
                            const auto& rec = flushing.meta[i];
                            return static_cast<MetaOp>(rec.op) == MetaOp::PUT &&
                                   flushing.find_pba(rec.pba_au);
                        };
                        while (count > 1 && staged_put(off + count) &&
                               staged_put(off + count - 1))
                            --count;
                    }
                    const MetaRecord* batch_records =
                        count == 0 ? nullptr : flushing.meta.data() + off;
                    if (!enqueue_meta(
                            kBatchFlagNormal, batch_records,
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
                        kBatchFlagObjMeta, payload.data(),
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
                ReadGuard lk(mu_);
                need_empty_barrier =
                    !quarantine_.empty() &&
                    quarantine_.front().free_after_lsn > reusable_lsn_;
            }
            if (need_empty_barrier) {
                if (!enqueue_meta(kBatchFlagNormal, nullptr, 0, 0)) {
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
                ReadGuard lk(mu_);
                do_fsync = free_seg_count_ < kReservedMetaFreeSegs;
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
                    AsyncOpAwaitable op;
                    q->submit_batch(first_reqs, [&op](int err) {
                        op.complete(err);
                    });
                    if (!attempt.finish(co_await op == 0))
                        co_return fail_and_retain();
                }
                if (faulted())
                    co_return false;
                {
                    WriteAttempt attempt(faulted_);
                    AsyncOpAwaitable op;
                    q->fsync([&op](int err) { op.complete(err); });
                    if (!attempt.finish(co_await op == 0))
                        co_return fail_and_retain();
                }
                reqs = std::move(link_reqs);
            }

            {
                if (faulted())
                    co_return false;
                WriteAttempt attempt(faulted_);
                AsyncOpAwaitable op;
                q->submit_batch(reqs, [&op](int err) { op.complete(err); });
                if (!attempt.finish(co_await op == 0))
                    co_return fail_and_retain();
            }
            if (do_fsync) {
                if (faulted())
                    co_return false;
                WriteAttempt attempt(faulted_);
                AsyncOpAwaitable op;
                q->fsync([&op](int err) { op.complete(err); });
                if (!attempt.finish(co_await op == 0))
                    co_return fail_and_retain();
            }
            {
                WriteGuard lk(mu_);
                written_seq_ = std::max(written_seq_, flushing.max_seq);
                // Publish LSNs only after successful submission. A retry
                // may assign different positions after a rollback.
                for (const auto& [id, value] : flushing.obj_metas) {
                    auto it = objects_.find(id);
                    if (it != objects_.end())
                        it->second.meta.lsn = value.lsn;
                }
                flushing.clear();
                retry_flushing_idx_ = -1;
                stats_.meta_batches++;
                if (do_fsync) {
                    stats_.flushes_total++;
                    if (wrote_meta_batch) {
                        reusable_lsn_ = std::max(reusable_lsn_, durable_lsn_);
                        post_open_rollover_fence_ = false;
                    }
                    durable_lsn_ = batch_lsn;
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

bool Store::Impl::flush() {
    if (!flush_sub_au_cache())
        return false;
    uint64_t want_seq = staged_seq_.load(std::memory_order_acquire);
    return submit_pending_io(/*do_fsync=*/true, want_seq);
}

void Store::Impl::flush_async(
    AsyncIoQueue* q, std::function<void(bool ok)> cb
) {
    if (!q || faulted()) {
        cb(false);
        return;
    }
    // Sample sub_au_active_ BEFORE staged_seq_. Promotion to staging always
    // advances staged_seq_ (release) before decrementing sub_au_active_
    // (release), so observing sub_au_active_ == 0 guarantees want_seq includes
    // every previously promoted sub-AU write.
    bool sub_au_dirty = sub_au_active_.load(std::memory_order_acquire) != 0;
    uint64_t want_seq = staged_seq_.load(std::memory_order_acquire);
    if (!sub_au_dirty && want_seq > 0 &&
        flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
        cb(true);
        return;
    }
    submit_async(
        q, /*do_fsync=*/true, /*drain_sub_au=*/true, want_seq, std::move(cb)
    );
}

void Store::Impl::submit_async(
    AsyncIoQueue* q, bool do_fsync, bool drain_sub_au, uint64_t want_seq,
    std::function<void(bool)> cb
) {
    struct NextWave {
        AsyncIoQueue* q;
        bool do_fsync;
        bool drain_sub_au;
        std::function<void(bool)> cb;
        std::shared_ptr<std::atomic<bool>> promoted;
    };

    bool already_flushed = false;
    std::shared_ptr<NextWave> next_wave;
    std::shared_ptr<AsyncCompletion> start_next;
    for (;;) {
        std::unique_lock<std::mutex> lk(flush_lane_mu_);
        bool sub_au_dirty =
            drain_sub_au && sub_au_active_.load(std::memory_order_acquire) != 0;
        uint64_t cur_want_seq =
            drain_sub_au ? staged_seq_.load(std::memory_order_acquire)
                         : want_seq;
        if (do_fsync && drain_sub_au && !sub_au_dirty && cur_want_seq > 0 &&
            flushed_seq_.load(std::memory_order_acquire) >= cur_want_seq) {
            already_flushed = true;
            break;
        }
        if (flush_in_progress_) {
            if (!start_next) {
                lk.unlock();
                auto promoted = std::make_shared<std::atomic<bool>>(false);
                next_wave = std::make_shared<NextWave>(
                    NextWave{q, do_fsync, drain_sub_au, nullptr, promoted}
                );
                start_next = q->make_completion([this, next_wave](int err) {
                    if (err == 0) {
                        start_async_flush_wave(
                            next_wave->q, next_wave->do_fsync,
                            next_wave->drain_sub_au, std::move(next_wave->cb)
                        );
                    } else if (next_wave->promoted->load(
                                   std::memory_order_acquire
                               )) {
                        faulted_.store(true, std::memory_order_release);
                        release_flush_lane(
                            false, flushed_seq_.load(std::memory_order_acquire),
                            std::move(next_wave->cb), false, false
                        );
                    }
                });
                continue;
            }
            next_wave->cb = std::move(cb);
            uint64_t min_wave_id = (drain_sub_au && sub_au_dirty)
                                       ? (active_flush_wave_id_ + 1)
                                       : 0;
            // If piggybacked, release_flush_lane invokes AsyncFlushWaiter::cb
            // and cancels start_next; if promoted to leader, start_next runs
            // on q's own loop and consumes next_wave->cb.
            async_flush_waiters_.push_back(
                {cur_want_seq, min_wave_id, q, std::this_thread::get_id(),
                 do_fsync, drain_sub_au,
                 [next_wave](bool ok) {
                     auto fn = std::move(next_wave->cb);
                     if (fn)
                         fn(ok);
                 },
                 std::move(start_next), next_wave->promoted}
            );
            return;
        }
        flush_in_progress_ = true;
        ++active_flush_wave_id_;
        active_flush_q_ = q;
        active_flush_thread_ = std::this_thread::get_id();
        break;
    }
    if (start_next) {
        try {
            start_next->complete(-ECANCELED);
        } catch (...) {
        }
    }
    if (already_flushed) {
        cb(!faulted());
        return;
    }
    start_async_flush_wave(q, do_fsync, drain_sub_au, std::move(cb));
}

bool Store::Impl::enqueue_meta_batch(
    uint32_t flags, const void* payload, uint32_t payload_bytes,
    uint32_t record_count, std::vector<AlignedBuffer>& owned_bufs,
    std::vector<IoRequest>& reqs, uint64_t& out_batch_lsn
) {
    uint32_t batch_bytes = align_up(
        static_cast<uint32_t>(sizeof(MetaBatchHeader)) + payload_bytes,
        kBlockAlign
    );
    uint32_t usable = seg_bytes_ - kBlockAlign;
    if (batch_bytes > usable)
        return false;

    uint32_t cur_seg = meta_chain_.back().seg_id;
    uint64_t cur_durable = 0;

    if (meta_head_off_ + batch_bytes > usable) {
        uint32_t new_seg = kInvalidSeg;
        uint64_t link_lsn = 0;
        {
            WriteGuard lk(mu_);
            new_seg = alloc_meta_seg_locked();
            if (new_seg == kInvalidSeg) {
                drain_quarantine(/*wait_for_readers=*/true);
                new_seg = alloc_meta_seg_locked();
            }
            if (new_seg == kInvalidSeg)
                return false;
            cur_durable = durable_lsn_;
            link_lsn = next_lsn_++;
        }
        owned_bufs.emplace_back(kBlockAlign, kBlockAlign);
        auto& lbuf = owned_bufs.back();
        MetaRecord lrec{};
        lrec.op = static_cast<uint8_t>(MetaOp::LINK_NEXT_SEG);
        lrec.aux0 = new_seg;
        MetaBatchHeader lhdr{};
        lhdr.magic = kMetaBatchMagic;
        lhdr.lsn = link_lsn;
        lhdr.durable_lsn = cur_durable;
        lhdr.record_count = 1;
        lhdr.total_bytes = kBlockAlign;
        lhdr.flags = kBatchFlagNormal;
        lhdr.header_and_body_hash =
            compute_batch_hash(journal_seed_, lhdr, &lrec, sizeof(lrec));
        std::memcpy(lbuf.bytes(), &lhdr, sizeof(lhdr));
        const size_t record_offset = sizeof(lhdr);
        std::memcpy(lbuf.bytes() + record_offset, &lrec, sizeof(lrec));
        reqs.push_back(
            {IoRequest::Op::WRITE, seg_to_disk_offset(cur_seg) + meta_head_off_,
             kBlockAlign, lbuf.ptr}
        );
        {
            WriteGuard lk(mu_);
            meta_chain_.push_back({new_seg, link_lsn + 1});
        }
        meta_head_off_ = 0;
        cur_seg = new_seg;
    }

    uint64_t blsn = 0;
    {
        WriteGuard lk(mu_);
        cur_durable = durable_lsn_;
        blsn = next_lsn_++;
    }

    AlignedBuffer* mbuf = nullptr;
    if (!meta_io_buf_in_reqs_) {
        if (meta_io_buf_.size < batch_bytes)
            meta_io_buf_ = AlignedBuffer(batch_bytes, kBlockAlign);
        std::memset(meta_io_buf_.ptr, 0, batch_bytes);
        mbuf = &meta_io_buf_;
        meta_io_buf_in_reqs_ = true;
    } else {
        owned_bufs.emplace_back(batch_bytes, kBlockAlign);
        mbuf = &owned_bufs.back();
    }
    MetaBatchHeader hdr{};
    hdr.magic = kMetaBatchMagic;
    hdr.lsn = blsn;
    hdr.durable_lsn = cur_durable;
    hdr.record_count = record_count;
    hdr.total_bytes = batch_bytes;
    hdr.flags = flags;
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
    meta_head_off_ += batch_bytes;
    out_batch_lsn = blsn;
    return true;
}

rawstd::DetachedTask Store::Impl::run_async_flush_wave(
    AsyncIoQueue* q, bool do_fsync, bool drain_sub_au,
    std::function<void(bool)> cb
) {
    uint64_t done_seq = flushed_seq_.load(std::memory_order_acquire);
    bool ok = false;
    try {
        ok = true;
        if (drain_sub_au) {
            ok = co_await flush_sub_au_cache_async(q);
        }
        if (ok) {
            ok = co_await flush_wave(
                q, do_fsync, done_seq, /*allow_auto_compact=*/true
            );
        }
    } catch (...) {
        ok = false;
    }
    release_flush_lane(ok, done_seq, std::move(cb), do_fsync, drain_sub_au);
}

void Store::Impl::start_async_flush_wave(
    AsyncIoQueue* q, bool do_fsync, bool drain_sub_au,
    std::function<void(bool)> cb
) {
    (void)run_async_flush_wave(q, do_fsync, drain_sub_au, std::move(cb));
    rawstd::DetachedTask::rethrow_if_pending();
}

} // namespace rawlog
