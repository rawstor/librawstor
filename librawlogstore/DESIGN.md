# RawLogStore v0 — Архитектура, On-Disk структуры, математика памяти и аудит проблем

Standalone C++20 прототип локального стора для `rawstor-ost` в парадигме **«вся горячая мета в ОЗУ + компактный журнал изменений + Threaded Logging без обязательного GC»**.

Исходный код прототипа:
- Формат и типы: `include/types.hpp`
- Блочный слой (`io_uring`, `MemBlockDevice`, `FaultInjectDevice`): `include/block_device.hpp`, `src/block_device.cpp`
- Адаптивная RAM-мапа: `include/adaptive_map.hpp`, `src/adaptive_map.cpp`
- Движок стора: `include/store.hpp`, `src/store.cpp`

---

## 1. On-Disk Layout (Unified Segment Pool — без фиксированного кольца мета-лога)

Диск (raw block device или файл) состоит всего из **2 областей**: пара Superblock и единый пул фиксированных сегментов (`seg_aus × au_size`), из которого динамически выделяются как `DATA`-сегменты, так и `META`-сегменты!

```text
Offset 0          4 KiB             8 KiB (data_offset)                                         total_bytes
+-----------------+-----------------+-----------------------------------------------------------+
| Superblock #0   | Superblock #1   | Unified Segment Pool [0 .. N-1] (seg_aus * au_size each)  |
| (4 KiB, even)   | (4 KiB, odd)    | [META] -> [DATA] -> [DATA] -> [META] -> [FREE] -> ...     |
+-----------------+-----------------+-----------------------------------------------------------+
  ping-pong по sb_seqno & 1           META-сегменты связаны цепочкой LINK_NEXT_SEG;
  обновляется при сдвиге tail_seg     растут и сжимаются динамически из общего пула (резерв 2 FREE)
```

### 1.1. Superblock (88 байт, выровнен до 4 KiB)
Две копии по смещениям `0` и `4096` (ping-pong по `sb_seqno & 1`). На обычный `flush()` **не пишется** — обновляется только при форматировании и при сдвиге `meta_tail_seg` после инкрементальной компакции старейшего `META`-сегмента.

```cpp
struct alignas(8) Superblock {
    uint64_t magic;            // 0x5241574C4F475330 ("RAWLOGS0")
    uint32_t version;          // 1
    uint32_t au_size;          // 4096 (NVMe) или 16384..65536 (cold HDD)
    uint32_t seg_aus;          // AU в сегменте (напр. 1024 -> 4 MiB при 4K AU)
    uint32_t total_segments;   // всего сегментов в едином пуле
    uint64_t total_bytes;
    uint64_t data_offset;      // начало сегмента 0 (8192, выровнено по au_size)
    uint64_t sb_seqno;         // монотонный номер (определяет свежую копию)
    uint32_t meta_tail_seg;    // ID первого (старейшего) активного META-сегмента
    uint32_t reserved0;
    uint64_t meta_tail_lsn;    // первый LSN по смещению 0 в meta_tail_seg
    uint64_t checksum;         // XXH3_64bits по всей структуре (с checksum = 0)
}; // 88 bytes (padded to 4096 bytes)
```

### 1.2. Meta-Log Batch (48-байтный заголовок, батч кратен 4 KiB)
Поток последовательных батчей внутри текущего `META`-сегмента. Последние 4 KiB каждого `META`-сегмента зарезервированы под `LINK_NEXT_SEG(next_meta_seg_id)` — когда место в сегменте заканчивается, из `bucket_head_[0]` за O(1) берётся любой `FREE`-сегмент, в хвост старого пишется `LINK_NEXT_SEG`, и запись продолжается с offset `0` нового сегмента в том же `io_uring` батче.

```cpp
struct alignas(8) MetaBatchHeader {
    uint64_t magic;                // 0x524C4D4241544348 ("RLMBATCH")
    uint64_t lsn;                  // строго монотонный: 1, 2, 3, ...
    uint64_t durable_lsn;          // max LSN, гарантированно прошедший FSYNC ранее
    uint32_t record_count;         // число записей (MetaRecord или CompactDenseRegion)
    uint32_t total_bytes;          // полный размер батча, кратен 4 KiB
    uint32_t flags;                // 0 = Normal (MetaRecord), 1 = DenseRegion (CompactDenseRegion)
    uint32_t reserved;
    uint64_t header_and_body_hash; // XXH3_64bits(header[hash=0] + payload)
}; // 48 bytes
```

### 1.3. MetaRecord (40 байт) и CompactDenseRegion (2064 байта на 256 AU)

```cpp
enum class MetaOp : uint8_t {
    PUT           = 1, // Обычная запись (obj, lba, pba, len, aux0=birth_gen, data_hash)
    PREPARE       = 2, // Staged-запись для EC (aux0=tx_id, obj, lba, pba, len, data_hash)
    COMMIT        = 3, // Атомарный коммит транзакции (aux0=tx_id)
    ABORT         = 4, // Откат транзакции (aux0=tx_id)
    SNAP_CREATE   = 5, // O(1) создание RO-снапшота (obj, aux0=snap_gen)
    SNAP_DELETE   = 6, // Удаление RO-снапшота (obj, aux0=snap_gen)
    OBJ_CREATE    = 7, // Создание чанка (obj, aux0=cur_gen, aux1=size_aus)
    OBJ_DELETE    = 8, // Удаление чанка (obj)
    COMPACT_LIVE  = 9, // Живой экстент при инкрементальной компакции (aux0=birth_gen)
    COMPACT_HIST  = 10,// Версия из истории снапшота (aux0=birth, aux1=death)
    LINK_NEXT_SEG = 11,// Конец META-сегмента: aux0 = next_meta_seg_id
};

struct alignas(8) CompactDenseRegion {
    uint32_t obj_id;
    uint32_t reg_idx;               // lba_base = reg_idx * 256
    uint32_t has_birth_gen;         // 0 = все birth_gen == 0; 1 = birth_gen[] актуален
    uint32_t reserved;
    uint32_t pba[256];              // 1024 B (вместо 256 * 40 B = 10 KiB!)
    uint32_t birth_gen[256];        // 1024 B
}; // 2064 bytes -> 10x компактнее поэкстентного дампа при 100% random 4K
```

---

## 2. Что, как и когда пишется на диск

```mermaid
flowchart LR
    W["write() / prepare()"] -->|XXH3 вне лока| S["active StagingBuffer (4 MiB)"]
    S -->|если буфер полон| SUB0["submit_batch(data + MetaBatch)\nбез FSYNC"]
    F["flush()"] -->|piggyback: flushed_seq >= want_seq?| RET["мгновенный return (0 I/O)"]
    F -->|иначе swap staging_[0/1]| SUB1["1 io_uring submit:\ndata runs + 1 MetaBatch"]
    SUB1 --> FSYNC["1x IORING_FSYNC_DATASYNC"]
    FSYNC --> Q["drain quarantine_\n(сброс битов в used_bitmap_)"]
    Q -->|ring > 60%| COMP["Meta-Log Compaction\n+ Superblock ping-pong"]
```

| Операция | Запись данных (Data Area) | Запись в Meta-Log | `FSYNC` барьеры | Примечание |
|---|---|---|---|---|
| **`write()` (без flush)** | **0** (в RAM `staging_`, до 4 MiB) | **0** (в RAM `stg.meta`) | **0** | Повторная 4K-запись в тот же `lba` в том же поколении схлопывается **in-place в RAM** (0 аллокаций, 0 записи на диск). При переполнении 4 MiB буфера — сброс data+meta без `FSYNC`. |
| **`flush()`** | Все грязные слоты из `flushing` (склеенные смежные runs) | 1 `MetaBatch` (~40 B на запись, параллельно с данными в **том же** `io_uring_submit`) | **1** (или **0** при group-commit piggybacking) | После `FSYNC` обновляется `durable_lsn` и освобождаются карантинные блоки. |
| **`prepare(tx_id)`** | В новый RoW `pba` (через `staging_`) | 1 `PREPARE` (40 B) | **0** (до `flush`) | Старый `lba` **не затирается** и остаётся видимым на чтение до `commit`. |
| **`commit(tx_id)` / `abort(tx_id)`** | **0** | 1 `COMMIT` / `ABORT` (40 B) | **0** (до `flush`) | При `abort` staged `pba` уходят в карантин. |
| **`create_snapshot()`** | **0** | 1 `SNAP_CREATE` (40 B) | **0** (до `flush`) | O(1), инкремент `obj.cur_gen`. |
| **`delete_snapshot()`** | **0** | 1 `SNAP_DELETE` (40 B) | **0** (до `flush`) | Проход только по `deadlists[snap_gen]`: блоки с `birth > g_prev` идут в карантин, остальные перекидываются в `deadlists[g_prev]`. |
| **Meta-Log Compaction** | **0** (данные не двигаются!) | Компактный дамп живой меты + `FSYNC`, затем ping-pong `Superblock` + `FSYNC` | **2** (редко, при >60% кольца) | Запускается автоматически внутри `flush()`. |

### Write Amplification (WA)
- **Data WA = 1.00×** (нет двойной записи данных в журнал, нет GC-копирования).
- **Meta WA:** на random 4K `40 B / 4096 B ≈ 1.0%` (+ ~1–2% амортизированно от компакции мета-лога). На 64K — `< 0.1%`.
- **Итоговый WA ≈ 1.02–1.03×** (против 2–4× у классического LFS с GC и 2× у WAL-сторов с data journaling).

### Как работает 1-barrier Crash Recovery (`Store::open`)
1. Читаем `Superblock #0` и `#1`, берём валидный с максимальным `sb_seqno`.
2. Последовательно читаем активную часть Meta-Log Ring от `meta_tail_offset` с `expected_lsn = meta_tail_lsn`, проверяя `magic`, `lsn` и `header_and_body_hash`.
3. Находим `proven_durable = max(batch.durable_lsn)` среди всех валидных батчей.
4. Для всех батчей с `lsn <= proven_durable` данные гарантированно пережили прошлый `FSYNC` — применяем их без чтения данных с диска.
5. Для хвоста (`lsn > proven_durable`, обычно 0–2 последних батча) читаем физические блоки из Data Area и сверяем `XXH3_64bits(data) == rec.data_hash`. Если любой блок в батче не доехал до диска (power loss / reorder / torn write) — **весь этот батч и всё после него чисто отбрасывается**. Старые данные при этом 100% целы благодаря RoW + карантину до `durable_lsn`.
6. По восстановленной RAM-мете за один проход перестраиваем `used_bitmap_` и O(1) бакеты `segments_`.

---

## 3. Потребление памяти (RAM Budget) — точный расчёт

Формулы для одного OST-диска (при `seg_aus = 1024`, т.е. сегменты 4 MiB для 4K AU и 64 MiB для 64K AU):

| Структура в RAM | Формула | 1 TiB NVMe (4K AU) | 4 TiB NVMe (4K AU) | 16 TiB NVMe (4K AU) | 16 TiB HDD (64K AU) |
|---|---|---|---|---|---|
| **`used_bitmap_`** | `1 bit / AU` | 32 MiB | 128 MiB | 512 MiB | 32 MiB |
| **`segments_` (O(1) бакеты)** | `16 B / segment` | 4 MiB | 16 MiB | 64 MiB | 4 MiB |
| **`staging_[2]` + hash tables** | фикс. `2 × (4 MiB + 48 KiB)` | 8.1 MiB | 8.1 MiB | 8.1 MiB | 128 MiB *(при 1024 слотах)* |
| **`AdaptiveMap` (seq / крупные экстенты)** | ~70–200 KiB / GiB | **~70–200 MiB** | **~0.3–0.8 GiB** | **~1.1–3.2 GiB** | **~70–200 MiB** |
| **`AdaptiveMap` (worst-case 100% rand 4K, без снапов)** | `1 KiB / 1 MiB` (`uint32_t[256]`) | **1.00 GiB** | **4.00 GiB** | **16.0 GiB** | **1.00 GiB** |
| **`AdaptiveMap` (worst-case + снапшоты, `uint32_t birth_gen`)** | `2 KiB / 1 MiB` | **2.00 GiB** | **8.00 GiB** | **32.0 GiB** | **2.00 GiB** |
| **Итого RAM (типичный / worst-case без снапов)** | — | **0.2–1.05 GiB** | **0.6–4.15 GiB** | **2.0–16.6 GiB** | **0.3–1.17 GiB** |

**Снапшотная дельта (`history` + `deadlists`):** растёт **только** пропорционально объёму перезаписанных блоков, удерживаемых живыми снапшотами:
- В текущем прототипе (`unordered_map` + `vector`): ~80–100 байт на перезаписанный AU → **~20–25 MiB RAM на 1 GiB перезаписанной дельты**.
- После замены на плоский slab/pool (см. проблему №3 ниже): ~16–20 байт/AU → **~4–5 MiB RAM на 1 GiB дельты**.

---

## 4. Сводка RAM-бенчмарков прототипа v0 *(software-path, `miner-xmr` остановлен)*

Стенд: 512 MiB RAM-стор, 256 MiB объект, `au_size = 4 KiB`, `seg = 4 MiB`, динамические `META`-сегменты (после прогона >600k записей осталось **2 `META`-сегмента = 8 MiB** на диске, 11 инкрементальных компакций).

| Сценарий | `MemBlockDevice` (pure RAM) | `IoUringDevice` (`/dev/shm`, `O_DIRECT`) |
|---|---|---|
| Rand 4K write (1T, NO flush) | 907.0k IOPS | 320.0k IOPS |
| Rand 4K write (1T, flush/64, Threaded+compact) | **931.3k IOPS** (p50 27.5 µs / p99 33.9 µs) | **338.6k IOPS** (p50 118 µs / p99 145 µs) |
| Rand 4K write + active snap (1T) | 701.4k IOPS (`snap_delete`: 3.5 ms) | 304.0k IOPS (`snap_delete`: 2.9 ms) |
| Rand 4K `prepare+commit` (1T, flush/64) | 795.2k IOPS | 274.2k IOPS |
| Rand 4K `read_batch` (1T / 4T / 8T, QD=64) | 1.78M / 6.03M / **11.58M IOPS** | 707k / 1.82M / **3.98M IOPS** |
| Rand 4K write (4T / 8T, flush/64) | 383.7k / 321.1k IOPS | 275.7k / 278.7k IOPS |
| Mixed `6R(QD16) + 2W(flush/64)` | R=1.22M, W=323.0k IOPS | R=1.35M, W=217.2k IOPS |
| Cold mount / streaming meta-log replay | **20.6 ms** | **9.9 ms** |

---

## 5. Статус архитектурных проблем (кроме отложенного шардинга записи)

- ✅ **Проблема №1 (Решена):** Фиксированное кольцо мета-лога заменено на **динамические `META`-сегменты из единого пула** (`LINK_NEXT_SEG`, резерв 2 `FREE` сегмента) + **инкрементальная компакция** по 1 старейшему сегменту + **`CompactDenseRegion`** (1552 B на 256 AU) + **потоковый реплей** по 1 сегменту при mount (Cold mount `9.9–12.1 ms`).
- ⬜ **Проблема №2:** `uint32_t pba` ограничивает один диск до 16 TiB при 4 KiB AU (для 30–60 TiB QLC понадобится 40-битный PBA или `au_size >= 8–16 KiB`).
- ✅ **Проблема №3 (Решена):** `history` переведена на плоский slab `HistoryPool` (1.75 MiB на 34.8k перезаписанных блоков, ноль per-entry `malloc`, `snap_delete` ускорился в ~3× до **1.0 ms**), а `birth_gen` сжат до `uint16_t` (RAM мапы со снапшотами упал с 522 KiB до **394 KiB** на 256 MiB → **1.5 GiB/TiB**).
- ⬜ **Проблема №4:** Фрагментация крупных записей в Threaded mode («швейцарский сыр») — при необходимости позже добавляется опциональный idle-дефрагментатор.
- ✅ **Проблема №5 (Решена):** Добавлен `Store::discard()` (`MetaOp::DISCARD`) с сохранением данных в активных снапшотах и автодемоутом опустевших dense-регионов обратно в extent-режим.
- ⬜ **Проблема №6:** Проверка чексумм на обычном `read()` (bitrot / EC Stage 4) — сейчас `xxh3` проверяется на crash recovery, не в RAM на чтении.
