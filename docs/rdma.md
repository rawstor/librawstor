# RawStor RDMA transport design (DRAFT)

Low-latency RDMA transport for the client-to-OST data path (`librawstor` /
`rawstor-vhost` / `rawstor-vduse` ↔ `rawstor-ost`), targeting single-digit
microsecond 4 KiB I/O latency while keeping the implementation minimal and
preserving multi-tenant isolation.

> [!IMPORTANT]
> **Fabric trust assumption (current design):** Plaintext RDMA after mTLS
> bootstrap is explicitly allowed **only on a trusted/isolated RDMA storage
> fabric** (e.g. a dedicated RoCEv2/IB VLAN or VRF inaccessible from guest
> VMs, or a fabric protected at L2/L3 by hardware RoCEv2 IPsec/PSP offload).
> RoCEv2 headers (`QPN`, `PSN`, `rkey`, `vaddr`, `imm_data`) and payloads are
> unencrypted on the wire unless hardware IPsec/PSP or optional per-message
> AEAD is enabled. Plaintext RDMA must be explicitly enabled by operator
> configuration (never silently downgraded on an untrusted public network).

## Decision

- **Scope**: RDMA accelerates **only `READ` and `WRITE` data operations** on
  an upgraded OST connection. All control/metadata commands (`HANDSHAKE`,
  `SET_OBJECT`, `LIST*`, `META`, `SYNC_*`, `FREEZE`, `THAW`, `FLUSH`,
  `LEAVE`, etc.) and all MDS traffic stay on the existing TCP + mTLS stream.
  This avoids duplicating the ~15-command state machine and avoids 32 MiB
  pinned `RECV` buffers for `LIST`/`LIST_VERSIONS`.
- **Single connection mechanism**: direct RC QP parameter exchange inside the
  authenticated TCP + mTLS connection (`RAWSTOR_CMD_RDMA_CONNECT`). No
  separate `librdmacm` listener, ephemeral port, or token exchange.
- **Library stack**: direct `libibverbs` (`rdma-core`), optional at
  `configure` time (`--with-rdma` / `--without-rdma`, Linux-only via
  `RAWSTD_ON_LINUX && HAVE_RDMA`, preserving macOS builds). No `UCX` or
  `libfabric`.
- **1-RTT, 1-SGE data protocol**:
  - Small/medium `WRITE` (≤ `max_inline_write`, default 16 KiB): in-capsule
    `IBV_WR_SEND` into a **2-SGE pre-posted server `RECV`** (`[64 B header MR]`
    + `[4 KiB-aligned payload MR]`); response via `IBV_WR_SEND` with
    `IBV_SEND_INLINE`. **1 RTT.**
  - Large `WRITE` (> `max_inline_write`): server-driven `IBV_WR_RDMA_READ`
    from a single client `(raddr, rkey)` bounce buffer (only *after*
    authorization, `FreezeGate`, and write-backlog throttle pass), followed
    by an inline `IBV_WR_SEND` response. **2 RTT.**
  - `READ` (any size): client sends `RawstorFrameRdmaIO` with a single
    `(raddr, rkey)` via `IBV_WR_SEND` (`IBV_SEND_INLINE`). On full-length
    success, the OST issues a single **`IBV_WR_RDMA_WRITE_WITH_IMM`** directly
    into the client bounce MR with `(generation, slot_idx)` in `imm_data`.
    Errors and short reads return a `RawstorFrameResponse` via `SEND`.
    **1 RTT, 1 WQE, zero response parsing.**
- **Userspace adaptive busy-poll in `librawio`**:
  - `uring::Queue` switches to `IORING_SETUP_SINGLE_ISSUER |
    IORING_SETUP_DEFER_TASKRUN` (avoiding `COOP_TASKRUN` hiding disk
    completions from `io_uring_peek_batch_cqe()` during userspace spin).
  - `rawio::Queue` gains a `Poller` hook integrated into **both** `wait()`
    and `wait_timeout()`.
  - **OST**: adaptive idle-window polling (`poll_us` grows `0 → 10 → … →
    poll_max_us` on hits, halves on miss, then arms `ibv_req_notify_cq` +
    post-arm `ibv_poll_cq` + sleeps in `io_uring_submit_and_wait` at 0% idle
    CPU), with a per-worker poll budget to prevent noisy-neighbor starvation.
  - **Client**: busy-polls while `in_flight > 0` (capped by `poll_max_us`),
    sleeps immediately when `in_flight == 0`.
- **Memory registration (client & OST `MrPool`, no `DevRegion` exposure)**:
  - Pre-registered 4 KiB-aligned MR slab pools (`MADV_DONTDUMP`) on both
    sides. No dynamic `ibv_reg_mr()` on the hot path and **no ODP**.
  - **Do not register guest VM `DevRegion` RAM with RDMA**: per
    [Security](security.md#threat-model), the OST host is untrusted with
    account data, so exposing guest `DevRegion` via `rkey` would allow a
    compromised OST to read/write arbitrary VM RAM (and conflicts with
    `PROT_NONE` postcopy mappings, `MAP_NORESERVE`, `RLIMIT_MEMLOCK`, and
    client-side encryption). Using a client-side `MrPool` bounce buffer costs
    ~0.1–0.2 µs for a 4 KiB `memcpy`, guarantees a single `(raddr, rkey)` per
    I/O, and keeps `vhost`/`vduse` untouched.
- **Multi-tenant security**:
  - **Server-driven RDMA only**: OST MRs are registered with
    `IBV_ACCESS_LOCAL_WRITE` only; the OST never exposes an `rkey`.
  - **mTLS bootstrap → RDMA QP**: SPIFFE identity, CA-signed roles, object
    restrictions, and `peer_expiry()` / `_local_expiration` are enforced on
    every RDMA I/O.
  - **Wire protection**: trusted/isolated storage fabric (or hardware
    RoCEv2 IPsec/PSP offload) for plaintext RDMA; optional full per-message
    AEAD (`AES-256-GCM` on the bounce buffer, no broken header-only GCM) for
    untrusted networks without hardware offload.

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet.

| Feature | Stage | Status | Where |
|---|---|---|---|
| Stage 0 benchmark: TCP vs event-driven RDMA vs 1-RTT busy-poll & adaptive poll + crypto budget | 0 | ✅ | [Measurements](#measurements) |
| `librawio`: `DEFER_TASKRUN`, `Poller` API, adaptive busy-poll in `wait()` and `wait_timeout()` | 1 | ❌ | `librawio/` |
| Protocol extensions: `RAWSTOR_FEATURE_RDMA`, `RAWSTOR_CMD_RDMA_CONNECT`, `RawstorFrameRdmaIO` | 2 | ❌ | `include/rawstor/protocol.h`, `docs/protocol.md` |
| `librawrdma`: device/GID auto-selection, `MrPool` (`MADV_DONTDUMP`), `RdmaQp`, credit queue | 2 | ❌ | `librawrdma/` |
| Client & OST RDMA data path (mTLS bootstrap → QP upgrade, 1-RTT READ/WRITE, per-tenant quotas) | 3 | ❌ | `src/`, `ost/` |
| Soft-RoCE (`rdma_rxe`) integration tests | 3 | ❌ | `tests/` |
| Optional per-message AEAD (`AES-256-GCM`) for untrusted fabrics without IPsec/PSP | 4 | ❌ | `librawrdma/` |

## Architecture

### Connection lifecycle: mTLS bootstrap to RDMA QP

```mermaid
sequenceDiagram
    participant C as Client (librawstor)
    participant S as rawstor-ost

    C->>S: TCP connect + mTLS 1.3 handshake (SPIFFE ID, policy)
    C->>S: RAWSTOR_CMD_HANDSHAKE (features |= RAWSTOR_FEATURE_RDMA)
    S-->>C: HANDSHAKE reply (accepted feature subset)
    C->>S: RAWSTOR_CMD_RDMA_CONNECT (gid, lid, qpn, psn, mtu, max_inline_write, credits, max_rd_atomic)
    Note right of S: Check RDMA QP quota, create RC QP, INIT→RTR→RTS, post 2-SGE RECVs
    S-->>C: RDMA_CONNECT reply (server gid, lid, qpn, psn, mtu, credits, max_rd_atomic)
    Note left of C: Transition QP INIT→RTR→RTS, post RECVs
    Note over C,S: READ/WRITE use RDMA QP; control/meta/LIST* stay on TCP+mTLS
```

### Channel split, ordering, and liveness

- **What runs on RDMA**: `RAWSTOR_CMD_READ` and `RAWSTOR_CMD_WRITE` only.
- **What stays on TCP + mTLS**: `HANDSHAKE`, `RDMA_CONNECT`, `SET_OBJECT`,
  `SET_VERSION`, `LIST*`, `META`, `ALLOCATE`, `RELEASE`, `SYNC_*`, `FREEZE`,
  `THAW`, `FLUSH`, `DISCARD`, `WRITE_ZEROES`, `LEAVE`.
- **Ordering barrier**: before sending `FLUSH`, `FREEZE`, `THAW`, or `LEAVE`
  over TCP, the client waits until all in-flight RDMA writes on that backend
  have completed (`inflight_rdma == 0`), preventing TCP control commands from
  overtaking RDMA writes.
- **Coupled teardown & liveness**: TCP and RDMA share one session lifecycle.
  Any fatal error on either channel (including QP `IBV_WC_WR_FLUSH_ERR` /
  `IBV_WC_RETRY_EXC_ERR` or TCP EOF) tears down both channels together,
  transitions the QP to `IBV_QPS_ERR`, and drains all WQE before releasing
  `Client` and `MrPool` buffers.
- **Certificate expiry**: both the client RDMA send path (`_local_expiration`)
  and the OST RDMA handler (`Client::_authorize()`, including `peer_expiry()`
  and `ownership_generation`) check credentials on every RDMA operation,
  matching the TCP+mTLS path.
- **No TCP `xxhash` regression**: `xxhash` is never disabled on the TCP
  stream. If `RDMA_CONNECT` fails and the connection falls back to TCP, full
  TCP `xxhash` validation remains active. On RDMA, `xxhash` is simply not
  computed for RDMA data frames (hardware ICRC protects frames on the wire).

## Wire protocol extensions

Planned additions to `include/rawstor/protocol.h` (to be synced with
`docs/protocol.md` when implemented):

### Feature bits (`RAWSTOR_CMD_HANDSHAKE`)

```c
#define RAWSTOR_FEATURE_RDMA      (UINT64_C(1) << 0)
#define RAWSTOR_FEATURE_RDMA_AEAD (UINT64_C(1) << 1)
```

- `RAWSTOR_FEATURE_RDMA`: peers support upgrading `READ`/`WRITE` to an RDMA
  RC QP (requires operator opt-in for trusted/isolated fabric or `--insecure`,
  unless `RAWSTOR_FEATURE_RDMA_AEAD` is negotiated).
- `RAWSTOR_FEATURE_RDMA_AEAD` (Stage 4): full per-message `AES-256-GCM`
  authentication and encryption of RDMA headers and payloads using directional
  keys exported from the mTLS session (`SSL_export_keying_material`).

### RDMA setup (`RAWSTOR_CMD_RDMA_CONNECT`)

Exchanged once over the authenticated TCP+mTLS stream immediately after
`HANDSHAKE`:

```c
struct RawstorFrameRdmaConnectPayload {
    uint8_t  gid[16];          /* RoCEv2 / IB GID */
    uint32_t qpn;              /* 24-bit QP number */
    uint32_t psn;              /* random 24-bit initial PSN */
    uint32_t max_inline_write; /* max in-capsule WRITE payload bytes */
    uint16_t lid;              /* IB LID (0 on RoCE) */
    uint16_t mtu;              /* active MTU (e.g. 4096) */
    uint16_t credits;          /* SEND/RECV credit window (<= 256) */
    uint8_t  max_rd_atomic;    /* max concurrent RDMA_READs on this QP */
    uint8_t  reserved[5];
} RAWSTOR_PACKED;
```

### Data path framing (1-SGE)

```c
struct RawstorFrameRdmaIO {
    struct RawstorFrameIO io;  /* 37 bytes (head + IOPayload) */
    uint8_t  rdma_flags;       /* bit 0: 0 = in-capsule payload, 1 = raddr/rkey valid */
    uint8_t  reserved[2];
    uint64_t raddr;            /* client bounce MR address (0 for in-capsule WRITE) */
    uint32_t rkey;             /* client bounce MR rkey (0 for in-capsule WRITE) */
    uint32_t pad;
} RAWSTOR_PACKED;              /* 64 bytes total: always fits in IBV_SEND_INLINE */
```

- **Slot & `cid` encoding**: the client allocates a `slot_idx` from a fixed
  freelist of size `credits` (e.g. 128, 7 bits) and pairs it with a monotonic
  generation counter: `cid = (gen << 7) | slot_idx`. This eliminates
  `uint16_t` wraparound collisions and rejects stale completions.
- **Small/medium `WRITE` (`len <= max_inline_write`)**:
  - Client copies into a 1-SGE bounce MR (or uses 2-SGE `[hdr, data MR]`) and
    posts `IBV_WR_SEND`.
  - OST pre-posts **2-SGE `RECV`** buffers: `sge[0]` = 64 B header slot,
    `sge[1]` = 4 KiB-aligned payload buffer (keeps payload 4 KiB-aligned for
    future `O_DIRECT` / `FIXED_BUFFERS`).
  - OST runs `_authorize()`, detaches or copies the payload out of the `RECV`
    slot if it must wait on `FreezeGate` / write throttle (see
    [Multi-tenant DoS mitigations](#multi-tenant-security-and-isolation)),
    re-posts `ibv_post_recv()` **before** sending the reply, and replies with
    `RawstorFrameResponse` (20 bytes, `IBV_SEND_INLINE`).
- **Large `WRITE` (`len > max_inline_write`)**:
  - Client posts `RawstorFrameRdmaIO` (`rdma_flags = 1`, `IBV_SEND_INLINE`).
  - OST re-posts `ibv_post_recv()`, passes `_authorize()`, `FreezeGate`, and
    write throttle **before** allocating from its MR slab pool and issuing
    `IBV_WR_RDMA_READ` (bounded by negotiated `max_rd_atomic`).
  - After storage `pwrite`, OST replies with `RawstorFrameResponse`
    (`IBV_SEND_INLINE`).
- **`READ` (any size)**:
  - Client posts `RawstorFrameRdmaIO` (`rdma_flags = 1`, `IBV_SEND_INLINE`).
  - OST re-posts `ibv_post_recv()`, reads from storage into its MR slab, and:
    - **Fast path (success, `result == io.payload.len`)**: issues a single
      `IBV_WR_RDMA_WRITE_WITH_IMM` with `imm_data = htonl((gen << 16) | cid)`
      (bit 31 = 0). Client receives `IBV_WC_RECV_RDMA_WITH_IMM`, validates
      `(gen, slot_idx)`, copies to caller buffer, and completes immediately.
    - **Slow path (error or short read)**: if `result > 0`, issues unsignaled
      `IBV_WR_RDMA_WRITE` of strictly `result` bytes followed by signaled
      `IBV_WR_SEND` with `RawstorFrameResponse` carrying `res = result` (or
      `-errno`).

### Credit-based flow control

- Each side pre-posts `credits` `RECV` buffers (default 128).
- Every `SEND` consumes 1 credit; every received response (including
  `IBV_WC_RECV_RDMA_WITH_IMM`) returns 1 credit.
- **RNR prevention**: the OST strictly calls `ibv_post_recv()` to replenish
  the `RECV` slot **before** posting the response (`RDMA_WRITE_WITH_IMM` or
  `SEND`).
- **Client backpressure**: when `credits == 0`, additional client `READ`/`WRITE`
  coroutines suspend on an internal async waiter queue inside the RDMA
  backend instead of returning `EAGAIN` (which would otherwise trigger
  `Slot::_with_retry()` to tear down and reconnect the session).

## `librawio` poller API & adaptive busy-poll

`uring::Queue` (`librawio/src/uring_queue.cpp`) currently initializes with
`IORING_SETUP_SUBMIT_ALL | IORING_SETUP_COOP_TASKRUN`. Under `COOP_TASKRUN`,
local disk completions sit in kernel `task_work` and are invisible to
userspace `io_uring_peek_batch_cqe()` until the next `io_uring_enter()` —
which would add up to `poll_max_ns` (100 µs) to every disk I/O during a spin
window.

Stage 1 fixes this cleanly:
1. Switch `uring::Queue` to `IORING_SETUP_SINGLE_ISSUER |
   IORING_SETUP_DEFER_TASKRUN` (or check `IORING_SQ_TASKRUN` and call
   `io_uring_get_events()` before spinning).
2. Add a `rawio::Poller` interface registered on `rawio::Queue` and driven by
   **both** `Queue::wait()` and `Queue::wait_timeout()` (clamping the spin
   window to the remaining timeout):

```cpp
namespace rawio {

class Poller {
public:
    virtual ~Poller() = default;
    // Non-blocking userspace poll (e.g. ibv_poll_cq) with a work budget.
    // Returns number of completions dispatched.
    virtual int poll(int budget) = 0;
    // Arm kernel wake-up (ibv_req_notify_cq on O_NONBLOCK comp_channel->fd)
    // and perform a mandatory post-arm poll check. Returns true if work
    // arrived (cancelling the sleep to prevent lost wakeups).
    virtual bool arm() = 0;
    // True on a client with in-flight RDMA ops waiting for a reply.
    virtual bool has_inflight() const noexcept { return false; }
};

} // namespace rawio
```

3. **Adaptive spin loop** in `uring::Queue`:
   - Flush pending SQEs (`io_uring_submit()` if any) and run `poller->poll(budget)`
     + `io_uring_peek_batch_cqe()`.
   - If idle, spin up to `limit_ns` (`poll_max_ns` when `has_inflight()`, or
     adaptive `poll_window_ns` growing `0 → 10 → … → poll_max_us` on hits and
     halving on miss).
   - When the window expires, call `poller->arm()` on all pollers; if still
     idle, sleep in `io_uring_submit_and_wait()` / `wait_timeout()` where
     `comp_channel->fd` (`O_NONBLOCK`) is watched via `poll_multishot` and
     drained with `ibv_get_cq_event` + batched `ibv_ack_cq_events`.

## Memory management (`MrPool`)

- **`librawrdma::MrPool`**: allocates 4 KiB-aligned slabs (`posix_memalign` +
  `madvise(MADV_DONTDUMP)`), registers each slab once with `ibv_reg_mr()`,
  and hands out blocks from a thread-local freelist (zero locks per worker).
- **OST (`ost/`)**: replaces per-I/O `std::vector<unsigned char>` with
  `MrPool` buffers (within per-connection quotas) and 2-SGE `RECV` slots so
  payloads stay 4 KiB-aligned.
- **Client (`librawstor`)**: uses a client-side `MrPool` bounce buffer per
  in-flight I/O (1 `(raddr, rkey)` per op, compatible with `pread`/`pwrite`
  and `preadv`/`pwritev` without changing `vhost`/`vduse`).

## Multi-tenant security and isolation

1. **RDMA memory isolation**:
   - **Server-driven RDMA only**: OST MRs use `IBV_ACCESS_LOCAL_WRITE` only;
     the OST never exposes an `rkey`.
   - **Per-client `ibv_pd`**: each client process (`rawstor-vhost` per volume)
     has its own `ibv_pd` and `ibv_qp`.
   - **No guest RAM (`DevRegion`) exposure**: client `rkey`s cover only the
     bounded `MrPool` bounce pool, never arbitrary VM memory.
   - **No residual leaks**: short reads transfer strictly `result` bytes;
     slabs are marked `MADV_DONTDUMP`.
2. **Authentication & authorization**:
   - Inherited from the mTLS 1.3 bootstrap connection. Every RDMA `READ`/`WRITE`
     runs `Client::_authorize()` (SPIFFE ID, role/object policy, `peer_expiry()`,
     `ownership_generation`), and the client checks `_local_expiration` before
     posting RDMA sends.
3. **Multi-tenant DoS mitigations on OST workers**:
   - **`FreezeGate` / throttle vs `MrPool`**: small-write `RECV` slots are
     never held across `FreezeAdmission::wait()` (up to 10-minute lease) or
     write-backlog throttling; large-write `RDMA_READ` is only issued *after*
     `FreezeGate` and throttle admission succeed.
   - **Bounded CQ & per-connection quotas**: hard limit on active RDMA QPs
     per worker/account; `ibv_cq` depth is sized strictly above
     `max_qps * (credits * 2)` so `IBV_EVENT_CQ_ERR` cannot be triggered to
     take down sibling tenants on the same worker.
   - **Fair polling**: `poller->poll(budget)` caps completions processed per
     tick so a flooding tenant cannot starve `io_uring` or other connections.
4. **Wire confidentiality**:
   - **Default RDMA mode (trusted fabric)**: mTLS bootstrap + plaintext RDMA
     over an isolated storage VLAN/VRF (or hardware RoCEv2 IPsec/PSP offload
     on ConnectX-6 Dx / ConnectX-7 / E810+). Explicitly enabled by operator
     configuration, never silently active on an untrusted public network.
   - **Untrusted fabric without hardware offload (Stage 4)**: optional full
     per-message `AES-256-GCM` (`RAWSTOR_FEATURE_RDMA_AEAD`) on the bounce
     buffer, with `READ` replies sent via `IBV_WR_SEND` (or MAC-verified in
     the bounce buffer before copying to the caller).

## Multi-threading in `rawstor-ost`

Because RDMA upgrade runs inside an already-accepted TCP connection on one of
the `rawstor-ost` worker threads (`ost/src/main.cpp`):
- Each worker owns its own `ibv_cq`, `ibv_comp_channel`, `MrPool`, and
  `rawio::Poller`.
- `ibv_context` and `ibv_pd` per RDMA device are initialized once at startup.
- Zero cross-thread locking on the data path.

## Measurements

### Testbed

- **Client (`192.168.3.3`)**: AMD EPYC 7742 (Ubuntu 26.04), Mellanox
  ConnectX-3 Pro (`mlx4_0`, 40 GbE, MTU 4096, RoCEv2 `GID[3]`).
- **Server (`192.168.3.4`)**: VM (AMD Ryzen 9 5950X, 16 vCPU, Ubuntu 24.04),
  ConnectX-3 Pro PCI passthrough (`mlx4_0`, 40 GbE, MTU 4096, RoCEv2
  `GID[3]`).

### Hardware baseline (`perftest`, RoCEv2, 2000 iterations)

| Test | Size | Mode | `t_typical` | `p99` | `p99.9` | Notes |
|---|---:|---|---:|---:|---:|---|
| `ib_write_lat` | 64 B | busy-poll | 1.15 µs | 1.53 µs | 7.70 µs | half-RTT (~2.3 µs RTT) |
| `ib_send_lat` | 64 B | busy-poll | 1.25 µs | 2.55 µs | 7.52 µs | half-RTT (~2.5 µs RTT) |
| `ib_write_lat` | 4096 B | busy-poll | 3.76 µs | 6.47 µs | 9.87 µs | half-RTT (~7.5 µs RTT) |
| `ib_send_lat` | 4096 B | busy-poll | 3.88 µs | 6.93 µs | 66.15 µs | half-RTT (~7.8 µs RTT) |
| `ib_read_lat` | 4096 B | busy-poll | 3.56 µs | 4.38 µs | 9.44 µs | full RTT |
| `ib_send_lat -e` | 4096 B | `comp_channel` IRQ | **127.74 µs** | **384.03 µs** | **423.99 µs** | ~33× worse than busy-poll |

### Stage 0 RPC prototype (4 KiB READ / WRITE, 64 MiB RAM backend, 1 thread / 1 QP)

Four modes measured on the same 40 GbE link:
- `tcp`: `TCP_NODELAY` 4 KiB RPC.
- `rdma-event`: two-sided `SEND/RECV` + `ibv_comp_channel` (`epoll_wait`).
- `rdma-poll`: 1-RTT protocol (in-capsule `SEND` WRITE + `RDMA_WRITE_WITH_IMM`
  READ), pure userspace `ibv_poll_cq`.
- `rdma-adapt`: same 1-RTT protocol + adaptive idle-window busy-poll
  (`poll_max_us = 100 µs`).

| Mode | Op | QD | `min` | `p50` | `avg` | `p99` | `p99.9` | IOPS (1 thread) | Server wakeups |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `tcp` | 4K READ | 1 | 80.53 µs | 346.20 µs | 458.05 µs | 993.88 µs | 1023.94 µs | 2 182 | — |
| `tcp` | 4K WRITE | 1 | 76.00 µs | 289.35 µs | 507.37 µs | 2015.66 µs | 2054.73 µs | 1 970 | — |
| `rdma-event` | 4K READ | 1 | 29.30 µs | 382.74 µs | 355.70 µs | 637.55 µs | 670.96 µs | 2 809 | 1 997 / 2 000 |
| `rdma-event` | 4K WRITE | 1 | 14.68 µs | 39.64 µs | 210.07 µs | 627.97 µs | 658.71 µs | 4 755 | 2 090 / 2 000 |
| **`rdma-poll`** | **4K READ** | **1** | **5.30 µs** | **5.70 µs** | **6.15 µs** | **12.05 µs** | **18.71 µs** | **159 784** | **0** |
| **`rdma-poll`** | **4K WRITE** | **1** | **6.46 µs** | **7.12 µs** | **7.50 µs** | **14.43 µs** | **20.93 µs** | **131 398** | **0** |
| **`rdma-poll`** | **4K READ** | **16** | **5.90 µs** | **13.80 µs** | **13.98 µs** | **21.99 µs** | **24.65 µs** | **1 133 969** | **0** |
| **`rdma-poll`** | **4K WRITE** | **16** | **8.73 µs** | **23.92 µs** | **25.32 µs** | **39.38 µs** | **71.61 µs** | **628 751** | **0** |
| **`rdma-adapt`** (dense) | **4K READ** | **1** | **5.37 µs** | **5.87 µs** | **6.12 µs** | **12.24 µs** | **18.58 µs** | **160 493** | **116 / 21 000** |
| **`rdma-adapt`** (dense) | **4K WRITE** | **1** | **6.47 µs** | **7.33 µs** | **7.74 µs** | **14.75 µs** | **21.53 µs** | **127 440** | **408 / 21 000** |
| `rdma-adapt` (sparse 2 ms) | 4K READ | 1 | 165.95 µs | 1334.95 µs | 1371.55 µs | 2395.01 µs | 2630.32 µs | 291 | 354 / 350 |

### CPU crypto & hash budget (`192.168.3.3`, AMD EPYC 7742, OpenSSL 3)

| Operation | Latency per op |
|---|---:|
| `AES-256-XTS (4 KiB)` | **0.366 µs** |
| `AES-256-GCM (64 B header)` | **0.412 µs** |
| `XXH3_64bits (4 KiB)` | **0.594 µs** |
| `XXH64 (4 KiB)` | **0.644 µs** |
| `AES-256-GCM (4 KiB full)` | **2.815 µs** |

### Key takeaways and caveats from Stage 0

1. **Userspace polling is mandatory**: event-driven RDMA (`rdma-event`) gave
   383 µs p50 on READ — virtually no better than TCP — whereas 1-RTT
   userspace polling reached **5.70 µs p50 / 12.05 µs p99** (~60× faster) and
   **1.13M IOPS** from a single thread at QD=16.
2. **Adaptive busy-poll works well under dense load, with a VM IRQ caveat on
   sparse traffic**: under dense load, `rdma-adapt` matches pure busy-poll
   (**5.87 µs vs 5.70 µs** on READ, **7.33 µs vs 7.12 µs** on WRITE). At
   2 ms spacing (well above `poll_max_us = 100 µs`), the server sleeps at 0%
   CPU and every request hits a cold VM passthrough IRQ (~1.33 ms p50 on this
   VM testbed; bare-metal OST IRQ wakeups are typically ~10–20 µs). Stage 1
   benchmarking should validate bare-metal OST with real `io_uring` NVMe +
   `DEFER_TASKRUN`.
3. **Full per-message AEAD remains sub-10–12 µs**: `AES-256-GCM (4 KiB)`
   adds ~2.8 µs per side when untrusted-fabric software encryption is needed
   (Stage 4), while `AES-256-XTS (4 KiB)` for client-side volume encryption
   adds only **0.37 µs**.

## Implementation stages

1. **Stage 1 (`librawio`)**: switch `uring::Queue` to
   `SINGLE_ISSUER | DEFER_TASKRUN`, add `rawio::Poller` registration and
   adaptive busy-poll in both `wait()` and `wait_timeout()`, with unit tests
   in `librawio/tests/`.
2. **Stage 2 (`protocol.h` + `librawrdma`)**: add `RAWSTOR_FEATURE_RDMA` /
   `RAWSTOR_CMD_RDMA_CONNECT` / `RawstorFrameRdmaIO`, autotools `--with-rdma`
   detection (`libibverbs`), and `librawrdma` (`RdmaDevice` with RoCEv2 IPv4
   priority, `MrPool` with `MADV_DONTDUMP`, `RdmaQp`, `(gen, slot_idx)`
   freelist, async credit waiter, `Poller` implementation).
3. **Stage 3 (`src/` + `ost/` + tests)**: integrate mTLS-bootstrapped RDMA
   data path (`READ`/`WRITE` only; 2-SGE `RECV` on OST; `FreezeGate`/throttle
   before `RDMA_READ`; per-worker CQ/QP/MR quotas; `peer_expiry` checks),
   plus Soft-RoCE (`rdma_rxe`) integration tests.
4. **Stage 4 (optional untrusted-fabric AEAD)**: `RAWSTOR_FEATURE_RDMA_AEAD`
   with full per-message `AES-256-GCM` keyed via `SSL_export_keying_material`.
