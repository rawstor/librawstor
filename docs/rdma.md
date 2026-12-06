# RawStor RDMA transport design (DRAFT)

Low-latency RDMA transport for the client-to-OST data path (`librawstor` /
`rawstor-vhost` / `rawstor-vduse` ↔ `rawstor-ost`), targeting single-digit
microsecond 4 KiB I/O latency while preserving RawStor's multi-tenant
security guarantees ([Security](security.md)).

## Decision

- **Scope**: RDMA accelerates the **Client ↔ OST data path** (`READ`, `WRITE`,
  and session-bound commands on an upgraded OST connection). Control-plane
  traffic (`Client ↔ MDS`, `OST ↔ MDS`) stays on TCP + mTLS.
- **Library stack**: direct `libibverbs` + `librdmacm` (`rdma-core`), optional
  at `configure` time (`--with-rdma` / `--without-rdma`, Linux-only via
  `RAWSTD_ON_LINUX && HAVE_RDMA`, keeping macOS builds intact). No `UCX` or
  `libfabric` dependency.
- **1-RTT data protocol**:
  - Small/medium `WRITE` (≤ `rdma_inline_write_max`, default 16 KiB):
    in-capsule `IBV_WR_SEND` (header + payload in one work request) into
    pre-posted 4 KiB-aligned server `RECV` buffers; response via inline
    `IBV_WR_SEND` (`IBV_SEND_INLINE`). **1 RTT.**
  - Large `WRITE` (> `rdma_inline_write_max`): server-driven
    `IBV_WR_RDMA_READ` from the client's registered buffer, followed by an
    inline `IBV_WR_SEND` (or `IBV_WR_SEND_WITH_INV`) response. **2 RTT**,
    bounding pre-posted `RECV` memory on the OST.
  - `READ` (any size): client sends `RawstorFrameIO` + SGL `(addr, len, rkey)`
    via inline `IBV_WR_SEND`; on full-length success the OST issues a single
    **`IBV_WR_RDMA_WRITE_WITH_IMM`** directly into the client buffer with
    `cid` in `imm_data` (no separate response frame on the fast path).
    Errors and short reads return a normal `RawstorFrameResponse` via `SEND`.
    **1 RTT, 1 WQE, zero response parsing.**
- **Userspace adaptive busy-poll in `librawio`**: interrupt-driven RDMA
  (`ibv_comp_channel`) defeats the latency benefit of RDMA (measured at
  ~380 µs p50 vs ~5.7 µs busy-poll on our testbed). `rawio::Queue` gains a
  lightweight **poller** hook:
  - **OST**: adaptive idle-window polling (`poll_us` grows `0 → 10 → … →
    poll_max_us` on consecutive hits, halves on miss, then arms
    `ibv_req_notify_cq` + double-poll + sleeps in `io_uring_submit_and_wait`
    at 0% idle CPU).
  - **Client**: busy-polls while `in_flight > 0` (capped by `poll_max_us`),
    sleeps immediately when `in_flight == 0`.
- **Memory registration**: pre-registered 4 KiB-aligned MR slab pools only.
  No dynamic `ibv_reg_mr()` on the hot path and **no ODP** (On-Demand Paging
  is absent on older NICs such as ConnectX-3 Pro and severely degrades IOPS on
  newer Mellanox NICs due to RNR retransmissions on page faults).
- **Multi-tenant security**:
  - **Strictly server-driven RDMA**: the OST registers its buffers with
    `IBV_ACCESS_LOCAL_WRITE` only and **never** exposes any `rkey` to clients.
  - **Per-connection / per-process `ibv_pd` isolation** on the client side.
  - **mTLS bootstrap → RDMA QP upgrade**: every connection starts on the
    existing OST TCP+mTLS port, completes mutual SPIFFE authentication and
    policy binding (`Client::_authorize()`), and upgrades to an RDMA RC QP
    inside the authenticated session (`ost://` URIs and MDS topology stay
    unchanged; transparent fallback to TCP+mTLS when RDMA is unavailable).
  - **Wire confidentiality**: isolated storage VLAN/VRF (+0 µs), combined with
    client-side per-volume `AES-256-XTS` ([Security Stage 6](security.md),
    ~0.37 µs per 4 KiB) and optional header-only `AES-256-GCM` (~0.41 µs per
    64 B header), or hardware IPsec/PSP offload on modern NICs (ConnectX-6 Dx /
    ConnectX-7 / E810+).

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet.

| Feature | Stage | Status | Where |
|---|---|---|---|
| Stage 0 benchmark: TCP vs event-driven RDMA vs 1-RTT busy-poll & adaptive poll + crypto budget | 0 | ✅ | [Measurements](#measurements) |
| `librawio` poller interface + adaptive busy-poll in `uring_queue` | 1 | ❌ | `librawio/` |
| Protocol extensions: feature bits, `RDMA_CONNECT`, SGL descriptors, `NO_HASH` | 2 | ❌ | `include/rawstor/protocol.h`, `docs/protocol.md` |
| `librawrdma`: device/GID auto-selection, `MrPool`, `RdmaQp`, credit flow control | 2 | ❌ | `librawrdma/` |
| Client & OST RDMA data path (mTLS bootstrap → QP upgrade, 1-RTT READ/WRITE) | 3 | ❌ | `src/`, `ost/` |
| Zero-copy guest memory registration (`rawstor_register_memory` + `vhost` `DevRegion`) | 4 | ❌ | `include/rawstor/`, `vhost/` |
| Header-only `AES-256-GCM` + client-side `AES-256-XTS` integration | 5 | ❌ | `librawrdma/`, `src/` |
| Soft-RoCE (`rdma_rxe`) / Soft-iWARP (`siw`) integration test suite | 3 | ❌ | `tests/` |

## Architecture

### Connection lifecycle: mTLS bootstrap to RDMA QP

Rather than introducing a separate unauthenticated RDMA listener port or
duplicating MDS topology entries, RDMA piggybacks on the existing `ost://`
TCP+mTLS connection:

```mermaid
sequenceDiagram
    participant C as Client (librawstor)
    participant S as rawstor-ost

    C->>S: TCP connect + mTLS 1.3 handshake (SPIFFE ID, policy)
    C->>S: RAWSTOR_CMD_HANDSHAKE (features |= RDMA | NO_HASH)
    S-->>C: HANDSHAKE reply (accepted feature subset)
    C->>S: RAWSTOR_CMD_RDMA_CONNECT (gid, lid, qpn, psn, mtu, max_inline_write, credits)
    Note right of S: Allocate RC QP in worker CQ, transition INIT→RTR→RTS, post RECVs
    S-->>C: RDMA_CONNECT reply (server gid, lid, qpn, psn, mtu, credits)
    Note left of C: Transition QP INIT→RTR→RTS, post RECVs
    Note over C,S: Data & session commands switch to RDMA QP (TCP kept for teardown/fallback)
```

Advantages of mTLS-bootstrapped QP exchange:
1. **Unified authentication and authorization**: `Client::_authorize()`,
   SPIFFE identity, object restrictions, and `peer_expiry()` work identically
   for TCP and RDMA.
2. **Zero MDS changes**: OSTs keep advertising `ost://host:port`. Clients
   without RDMA transparently stay on TCP+mTLS.
3. **Random initial PSN over encrypted channel**: exchanging the 24-bit
   initial `psn` and `qpn` inside TLS prevents blind off-path injection.
4. **Optional pure RDMA-CM mode**: for fabrics requiring `librdmacm` (such as
   iWARP or IB fabrics with SA path resolution), `RDMA_CONNECT` can carry an
   ephemeral RDMA-CM port + one-time authentication token instead of raw
   `gid`/`qpn`/`psn`.

### Why not hide RDMA behind `rawtls::Transport`

`rawtls::Transport` (`librawtls/include/rawtls/transport.hpp`) is a
byte-stream abstraction (`sendmsg` + `recv_multishot` + copying out of ring
buffers). Wrapping RDMA behind a byte stream forces:
- two-sided `SEND/RECV` only (losing `RDMA_WRITE_WITH_IMM`),
- stream reassembly and extra copies on both sides,
- per-I/O heap allocations (`std::vector<unsigned char>`, `shared_ptr<BackendOp>`).

Instead, RDMA is implemented as a dedicated message/RDMA transport library
(`librawrdma`) consumed directly by the client (`src/`) and OST (`ost/`),
sharing protocol structs, session state, and authorization with the TCP path
while keeping the hot path allocation-free (fixed `OpSlot[queue_depth]`
indexed by `cid`).

## Wire protocol extensions

Planned additions to `include/rawstor/protocol.h` (to be synced with
`docs/protocol.md` when implemented):

### Feature bits (`RAWSTOR_CMD_HANDSHAKE`)

```c
#define RAWSTOR_FEATURE_RDMA            (UINT64_C(1) << 0)
#define RAWSTOR_FEATURE_NO_HASH         (UINT64_C(1) << 1)
#define RAWSTOR_FEATURE_RDMA_HEADER_GCM (UINT64_C(1) << 2)
```

- `RAWSTOR_FEATURE_RDMA`: both peers support upgrading the connection to an
  RDMA RC QP.
- `RAWSTOR_FEATURE_NO_HASH`: disables CPU `xxhash` over READ/WRITE payloads
  (RDMA frames are already protected by hardware ICRC on the wire; disabling
  CPU hashing enables true zero-copy).
- `RAWSTOR_FEATURE_RDMA_HEADER_GCM`: authenticates/encrypts RDMA request and
  response headers using session keys derived from the mTLS handshake (optional
  defense in depth alongside client-side `AES-256-XTS`).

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
    uint16_t credits;          /* initial SEND/RECV credit window */
    uint8_t  transport_mode;   /* 0 = direct verbs QP, 1 = rdma_cm token */
    uint8_t  reserved[5];
} RAWSTOR_PACKED;
```

### Data path framing

```c
struct RawstorRdmaSge {
    uint64_t addr;
    uint32_t len;
    uint32_t rkey;
} RAWSTOR_PACKED;

struct RawstorFrameRdmaIO {
    struct RawstorFrameIO io;     /* 37 bytes (head + IOPayload) */
    uint8_t  sge_count;           /* 0 = in-capsule payload follows; >=1 = SGL */
    uint8_t  reserved[2];
    /* Followed by sge_count * RawstorRdmaSge (for READ and large WRITE),
       or raw payload bytes (for in-capsule WRITE). */
} RAWSTOR_PACKED;
```

- **Small/medium `WRITE` (`len <= max_inline_write`)**: `sge_count = 0`;
  client posts a 2-SGE `IBV_WR_SEND` (`sge[0] = RawstorFrameRdmaIO`,
  `sge[1] = data MR`). OST writes directly from its 4 KiB-aligned `RECV` MR
  via `io_uring`, then replies with `RawstorFrameResponse` (20 bytes,
  `IBV_SEND_INLINE`).
- **Large `WRITE` (`len > max_inline_write`)**: `sge_count >= 1`; client
  posts `RawstorFrameRdmaIO + SGL` (`IBV_SEND_INLINE` when ≤ `max_inline`).
  OST allocates from its MR slab pool, issues `IBV_WR_RDMA_READ`, writes to
  storage, and replies with `RawstorFrameResponse` (`IBV_WR_SEND` or
  `IBV_WR_SEND_WITH_INV`).
- **`READ` (any size)**: `sge_count >= 1`; client posts `RawstorFrameRdmaIO +
  SGL` (`IBV_SEND_INLINE`).
  - **Fast path (success, `result == io.payload.len`)**: OST reads from
    storage into its MR and issues a single `IBV_WR_RDMA_WRITE_WITH_IMM` with
    `imm_data = htonl(cid)` (bit 31 = 0 for fast-path success). Client
    receives `IBV_WC_RECV_RDMA_WITH_IMM`, resolves `OpSlot[cid]`, and
    completes immediately.
  - **Slow path (error or short read)**: if `result > 0`, OST issues
    unsignaled `IBV_WR_RDMA_WRITE` of `result` bytes followed by signaled
    `IBV_WR_SEND` with `RawstorFrameResponse` carrying `res = result` (or
    `-errno`).

### Credit-based flow control

Each side pre-posts `credits` `RECV` buffers (default 128). Every `SEND`
consumes 1 credit; every received response (including
`IBV_WC_RECV_RDMA_WITH_IMM`) implicitly returns 1 credit. This guarantees no
RNR (Receiver Not Ready) NAKs under load without extra credit-update messages.

## `librawio` poller API & adaptive busy-poll

`rawio::Queue::wait()` (`librawio/src/uring_queue.cpp`) currently calls
`io_uring_submit_and_wait(&_ring, 1)` unconditionally. To support userspace
RDMA polling without breaking `poll()` or existing callers, `rawio::Queue`
adds a lightweight poller registration API:

```cpp
namespace rawio {

class Poller {
public:
    virtual ~Poller() = default;
    // Non-blocking userspace poll (e.g. ibv_poll_cq). Returns number of
    // completions dispatched.
    virtual int poll() = 0;
    // Arm kernel wake-up (e.g. ibv_req_notify_cq) before Queue sleeps.
    // Must perform a post-arm poll check and return true if work arrived
    // (cancelling the sleep to prevent lost wakeups).
    virtual bool arm() = 0;
    // True on a client that currently has in-flight ops waiting for a reply.
    virtual bool has_inflight() const noexcept { return false; }
};

} // namespace rawio
```

In `uring::Queue::wait()`:
1. Flush pending SQEs without waiting (`io_uring_submit()` if any) and drain
   both `poller->poll()` and `io_uring_peek_batch_cqe()`.
2. If work was done, return immediately (the reactor loop drives progress).
3. If no work was done, spin in userspace (`poller->poll()` +
   `io_uring_peek_batch_cqe()` + `cpu_relax()`) for up to `limit_ns`:
   - `poll_max_ns` when any poller reports `has_inflight() == true` (client
     waiting on a reply),
   - adaptive `poll_window_ns` on the server: starts at `0`, grows
     `max(poll_window_ns * 2, 10 us)` up to `poll_max_ns` (default 100 µs)
     when an event arrives during the spin window, and shrinks
     `poll_window_ns /= 2` when the window expires empty.
4. When the spin window expires, call `poller->arm()` on every poller (which
   arms `ibv_req_notify_cq` and re-polls `ibv_poll_cq` once). If still idle,
   block in `io_uring_submit_and_wait(&_ring, 1)` where `comp_channel->fd` is
   registered via `poll_multishot`.

While busy-polling is active, `ibv_req_notify_cq()` is never called, so the
NIC generates **zero interrupts** and `ksoftirqd` stays idle.

## Memory management (`MrPool` and zero-copy)

- **`librawrdma::MrPool`**: allocates large 4 KiB-aligned slabs (e.g. 4–16 MiB
  via `posix_memalign` / hugepages), registers each slab once with
  `ibv_reg_mr()`, and hands out fixed-size or power-of-two blocks via a
  thread-local freelist (no locks, since each `rawio::Queue` / OST worker is
  single-threaded).
- **OST (`ost/`)**: replaces per-I/O `std::vector<unsigned char>` allocations
  in `ost/src/client.cpp` with `MrPool` buffers. The same 4 KiB-aligned buffer
  is handed directly to `slot->pread()` / `slot->pwrite()` (compatible with
  `O_DIRECT` and `io_uring` `FIXED_BUFFERS`).
- **Client (`librawstor`)**:
  - Default C API (`rawstor_object_pread` / `pwrite` with arbitrary pointers):
    uses a client-side `MrPool` staging buffer (`memcpy` of 4 KiB takes
    ~0.1–0.2 µs, two orders of magnitude faster than dynamic `ibv_reg_mr`).
  - Optional zero-copy API for `rawstor-vhost` (Stage 4):
    `rawstor_register_memory(queue, addr, len)` /
    `rawstor_unregister_memory(queue, addr)` registers long-lived `mmap`'d
    guest `DevRegion`s once on `VHOST_USER_SET_MEM_TABLE`, allowing NIC DMA
    straight into/out of guest RAM with zero userspace copies.

## Multi-tenant security

RDMA introduces memory-level threats that do not exist in TCP. RawStor closes
all three layers:

1. **RDMA memory isolation**:
   - **Server-driven RDMA only**: OST MRs are registered with
     `IBV_ACCESS_LOCAL_WRITE` exclusively. The OST never exposes an `rkey` to
     any client, so a malicious client cannot read or overwrite another
     tenant's in-flight buffers on the OST.
   - **Per-attachment `ibv_pd`**: each client process (`rawstor-vhost` per
     volume) owns its own `ibv_pd` and `ibv_qp`; the HCA enforces `rkey` ↔
     `ibv_pd` ownership in hardware.
   - **No residual buffer leaks**: on short reads, `sge.length` is strictly
     `result`, never `payload.len`.
   - *(Optional)* Type 2B Memory Windows (`IBV_WR_BIND_MW` +
     `IBV_WR_SEND_WITH_INV`) to revoke server access to a client buffer
     immediately upon completion.
2. **Authentication & authorization**:
   - Inherited unchanged from the mTLS 1.3 bootstrap connection (SPIFFE ID,
     trust domain, CA-signed roles and object restrictions checked per command
     in `Client::_authorize()`).
3. **Wire confidentiality & integrity**:
   - **Trusted/isolated storage fabric** (VLAN/VRF inaccessible from guest
     VMs, matching [Security](security.md#threat-model)): mTLS bootstrap +
     plaintext RDMA adds **0 µs** on the data path. Guarded by an explicit
     opt-in flag (e.g. `--rdma-trusted-fabric` or `--insecure`) so plaintext
     RDMA is never silently enabled on an untrusted network.
   - **Untrusted OST / defense in depth**: combine with client-side
     per-volume `AES-256-XTS` ([Security Stage 6](security.md), **~0.37 µs**
     per 4 KiB) + optional header-only `AES-256-GCM` (**~0.41 µs** per 64 B
     header), keeping the OST zero-copy and total 4 KiB latency around
     **~7–8 µs**.
   - **Untrusted L2/L3 network with full zero-copy**: deploy with hardware
     NIC offload (**RoCEv2 over IPsec / PSP** on ConnectX-6 Dx / ConnectX-7 /
     E810+), encrypting all RDMA frames in NIC silicon (~0.5–1 µs, 0% CPU).

## Multi-threading in `rawstor-ost`

In `ost/src/main.cpp`, each worker thread owns its own `rawio::Queue` and
`ostserver::Server`. Because RDMA upgrade happens on an already-accepted TCP
connection inside a specific worker thread:
- Each worker creates its own `ibv_cq`, `ibv_comp_channel`, `MrPool`, and
  poller registered on its `rawio::Queue`.
- The `ibv_context` and `ibv_pd` per RDMA device are initialized once at
  startup and shared read-only across workers (or one `ibv_pd` per worker).
- There is no central RDMA dispatcher thread and no cross-thread locking on
  the data path.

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

### Key takeaways from Stage 0

1. **Userspace polling is mandatory**: event-driven RDMA (`rdma-event`) gave
   383 µs p50 on READ — virtually no better than TCP — whereas 1-RTT
   userspace polling reached **5.70 µs p50 / 12.05 µs p99** (~60× faster) and
   **1.13M IOPS** from a single thread at QD=16.
2. **Adaptive busy-poll gives the best of both worlds**: under dense load,
   `rdma-adapt` matches pure busy-poll (**5.87 µs vs 5.70 µs** on READ,
   **7.33 µs vs 7.12 µs** on WRITE), while sleeping at 0% CPU during idle
   periods (`spacing=2 ms`).
3. **Encryption overhead is sub-microsecond with XTS + header-GCM**:
   `AES-256-XTS (4 KiB)` costs only **0.37 µs** (7.7× faster than full 4 KiB
   `AES-256-GCM`), making multi-tenant encrypted RDMA feasible at ~7–8 µs RTT.

## Implementation stages

1. **Stage 1 (`librawio`)**: add `rawio::Poller` registration and adaptive
   busy-poll support to `uring::Queue` (and no-op/basic support to
   `poll::Queue`), with unit tests in `librawio/tests/`.
2. **Stage 2 (`protocol.h` + `librawrdma`)**: add `RAWSTOR_FEATURE_RDMA` /
   `RAWSTOR_FEATURE_NO_HASH` / `RAWSTOR_CMD_RDMA_CONNECT`, autotools
   `--with-rdma` detection (`libibverbs`, `librdmacm`), and the `librawrdma`
   internal library (`RdmaDevice` auto-selection with RoCEv2 IPv4 priority,
   `MrPool`, `RdmaQp`, credit accounting, `Poller` implementation).
3. **Stage 3 (`src/` + `ost/` + tests)**: integrate mTLS-bootstrapped RDMA
   upgrade into `wire::Backend`/`ost::Backend` and `ostserver::Client`
   (1-RTT in-capsule WRITE, `RDMA_WRITE_WITH_IMM` READ, large-WRITE
   `RDMA_READ`), plus Soft-RoCE (`rdma_rxe`) integration tests.
4. **Stage 4 (`vhost/` zero-copy)**: add `rawstor_register_memory()` /
   `rawstor_unregister_memory()` and register `DevRegion` guest memory in
   `rawstor-vhost`.
5. **Stage 5 (wire crypto)**: optional header-only `AES-256-GCM` keyed from
   the mTLS bootstrap handshake, paired with client-side `AES-256-XTS`
   ([Security Stage 6](security.md)).
