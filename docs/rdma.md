# RDMA transport

Rawstor can send small reads and writes between a client and its OST over an
RC queue pair. mTLS authenticates the connection and carries metadata,
control commands and I/O larger than the negotiated RDMA payload limit.

## Enable RDMA

The transport is a module, `librawrdma-verbs.so`, and the only part of Rawstor
that needs libibverbs. Linux builds include it by default. To skip it, run
`./configure --without-rdma`. For packaged installations, install
`librawstor-rdma` on both ends. Without it a client logs a warning and stays on TCP, and
`rawstor-ost --rdma` refuses to start.

Start the OST
with `--rdma` and set `RAWSTOR_OPTS_RDMA=1` on clients. On either side,
`RAWSTOR_OPTS_RDMA_DEVICE` selects the local RDMA device. The default chooses
the first active port with a usable GID, preferring RoCEv2 IPv4 on Ethernet.

RDMA carries plaintext data over the storage fabric. Enable it on a trusted,
isolated network. The authenticated channel supplies the QP parameters and
the OST applies the same object authorization and write barriers to both
transports.

Allow about 1 MiB of registered memory per connection on each endpoint at
the default 32 credits. Each OST worker allows up to 64 sessions, including
those still completing admitted I/O after disconnect. The process also needs
access to its verbs device and enough memlock for the CQ and QP.

## Negotiation and lifetime

1. On mTLS, clients and OSTs advertise `RAWSTOR_FEATURE_RDMA` in
   `HANDSHAKE` when RDMA is enabled.
2. After `SET_OBJECT` binds a live object or version, `RDMA_CONNECT`
   exchanges the QPN, PSN, GID, LID, MTU, payload limit and credits.
   The peers use the smaller MTU, payload limit and credit count.
3. Each side posts its receives before the queue pair begins transmitting.
   The OST ends the QP on disconnect or when the connection unbinds the
   object. A client cancelling an accepted upgrade sends
   `RDMA_CONNECT` with zero credits and receives an empty response.

The default payload limit is 16 KiB. An unavailable device or rejected upgrade
leaves I/O on TCP. An active RDMA failure completes pending requests with an
error so the slot can reconnect over TCP using its usual retry policy.
RC and receive-not-ready retries are bounded. The OST cancels writes
waiting for freeze admission when their QP closes.

`FLUSH` uses the ordinary object durability barrier for writes issued before
the call. Later I/O can continue while the flush is pending.

## Wire frames

On the QP, a `SEND` carries a `RawstorFrameIO` and, for WRITE, exactly
`payload.len` bytes. A response carries a `RawstorFrameResponse` and,
for a successful READ, exactly `body.res` bytes. A short read carries only
the returned bytes. The RDMA link supplies its integrity check and these
frames use zero in the hash fields.

Each request uses one negotiated credit. A client releases it when both its
local SEND and its response have completed. The OST reposts the receive before
sending the reply and recycles its transmit buffer after the SEND completion.
The fixed registered rings allow local access only.

See [the wire protocol](protocol.md#handshake--8-bytes) for the TCP frame
layouts.
