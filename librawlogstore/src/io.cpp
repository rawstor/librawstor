#include <rawlogstore/store.hpp>

#include "io_batch.hpp"
#include "store_internal.hpp"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <xxhash.h>

namespace rawlog {

bool Store::Impl::discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus) {
    if (len_aus == 0)
        return false;
    wait_if_compact_quiesced();
    WriteGuard lk(mu_);
    if (faulted())
        return false;
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return false;
    auto& obj = it->second;
    if (!obj.contains(lba_au, len_aus))
        return false;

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
    return true;
}

bool Store::Impl::write(
    uint32_t obj_id, uint32_t lba_au, const void* buf, uint16_t len_aus
) {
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
        wait_if_compact_quiesced();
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

        uint32_t base_slot =
            stg.slot_cursor.fetch_add(len_aus, std::memory_order_acq_rel);
        if (base_slot + len_aus > staging_slots_) {
            writer_pin.release();
            if (!submit_pending_io(/*do_fsync=*/false, 0))
                return false;
            continue;
        }

        // Hash only after slot reservation succeeds, still outside mu_.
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
                        stats_.writes_total++;
                        stats_.write_aus_total += len_aus;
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
                                stats_.writes_total++;
                                stats_.write_aus_total += len_aus;
                                ok = true;
                            }
                        }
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
        [&](IoResult r) { ok = static_cast<bool>(r); }, snap_gen,
        /*track_async_reader=*/false
    );
    return ok;
}

void Store::Impl::read_async(
    AsyncIoQueue* q, uint32_t obj_id, uint32_t lba_au, void* buf,
    uint16_t len_aus, std::function<void(IoResult)> cb, uint64_t snap_gen
) {
    read_async_impl(q, obj_id, lba_au, buf, len_aus, std::move(cb), snap_gen);
}

void Store::Impl::read_async_impl(
    AsyncIoQueue* q, uint32_t obj_id, uint32_t lba_au, void* buf,
    uint16_t len_aus, std::function<void(IoResult)> cb, uint64_t snap_gen,
    bool track_async_reader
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
        if (it == objects_.end() || !it->second.has_generation(snap_gen)) {
            error = ENOENT;
        } else if (!it->second.contains(lba_au, len_aus)) {
            error = EIO;
        } else {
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
