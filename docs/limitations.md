# Known limitations

What RawStor does not do yet, and the risks it accepts for now. Each item
links to the document that explains it. A feature marked ❌ in a document's
status table is not implemented; this page collects the ones that matter when
deciding how to deploy.

## Data safety and mirroring

- **Writer exclusivity requires an explicit single-chunk OST open.**
  `RAWSTOR_EXCLUSIVE_WRITER` excludes competing writers on a fixed OST
  placement ([Exclusive writer](multiattach.md#exclusive-writer-for-an-append-allocator)).
  Use `rawstor_object_open_writer_queue()` to share one exclusive writer.
  An automatic reconnect needs a live matching grant or the two-second
  disconnect grace. After grant loss, reopen and recover the cursor.
  Ordinary multi-attach remains the default, so a guest that must not be
  attached twice needs coordination by the caller. There is no forced
  takeover of live writer sessions. Inside one process ordinary opens, for
  example by every virtqueue of a multiqueue device, act as one writer.
  See [Mirroring](mirroring.md#model-and-assumptions).
- **The degrade-barrier window.** Without a durable data write per request,
  there is a short window between an acknowledged write and the durable
  exclusion of a failed member. If an OST crash that loses acknowledged writes
  is followed by a client crash inside that window, the next heal can take the
  member that lost data as the reference and overwrite the only copy that still
  held them. Closing it needs synchronous durable writes or an OST start
  identity. See [Mirroring](mirroring.md#known-limitation-the-degrade-barrier-window).
- **No persistent write-intent bitmap.** A resync interrupted by a crash
  restarts from scratch, and an unclean client shutdown costs a full heal of
  the object.
- **No stored checksums or scrub.** The transport hash does not catch silent
  on-disk corruption (bit rot): the server hashes data that is already
  corrupted. See [Mirroring](mirroring.md#failure-cases).
- **Overlapping writes in flight at once** leave those blocks unspecified, and
  the copies may differ there. It is the contract a single disk gives racing
  `O_DIRECT` writes; a guest's page cache never issues such writes.
- **A witness only with an even number of data copies.** Odd mirror counts
  need none and do not get one. See [Witness members](witness.md).

## Metadata server

- **A single instance, no replication.** The chunk layout lives in one SQLite
  database owned by one `rawstor-mds` per cluster. It is not in the data path,
  and the layout can be rebuilt from the OSTs with `rawstor-mds --reconstruct`.
  See [MDS design](mds.md#mds-server-v1-single-instance).
- **A finished migration is not checked against the layout.** A run reports
  what its own pass over the chunks did, and the MDS does not verify that the
  object left the location: a resize that finishes while another run of the
  same migration still works can put a new chunk there. Give the location
  weight 0 before migrating off it, and check it holds nothing of the object
  before taking it away. See [Migration](migration.md#weight-0-and-draining).
- **An object UUID is not reserved for its owner.** An account that knows the
  UUID of another one's object can allocate a copy under it on an OST that holds
  none, and the owner is then refused there: creating the object, or a migration
  or a change of mirrors that places a copy on that OST, fails. See
  [Accounts](accounts.md#planned-allocation-namespace-isolation).
- **Membership by heartbeat only.** The topology is the OSTs that register
  with the MDS; one that has not registered for three heartbeat intervals is
  unavailable, whether it is down or only cut off from the MDS. Any holder of
  an OST certificate of the trust domain may join. Existing chunks are never
  moved when an OST is added, or when an OST changes its failure domain.
- **Grow-only resize.** `rawstor object resize` can grow an object by whole chunks;
  shrinking is refused.
- **An interrupted operation holds the object.** Until the same resize,
  migration or change of mirrors is run again and finishes it, another resize,
  an ownership transfer and another change of members are refused with
  `-EBUSY`.
- **A transfer does not reach the copies still to be released.** A copy a
  migration or a change of mirrors could not release, on a location that was out
  of reach, keeps the owner it had until a later run releases it. The former
  owner can still read it there: it holds nothing written after the copy left
  the chunk. See [Migration](migration.md#when-a-run-gets-stuck).
- **`--insecure` has no authentication.** A service run with `--insecure`
  speaks plaintext and serves anyone who can reach its port; without it every
  port requires mTLS ([Security](security.md)). Run insecure services on a
  trusted network only.
- **No protocol version.** `HANDSHAKE` negotiates feature bits only, and none
  is defined yet; see [Protocol](protocol.md).
- **Free space is reported by sampling.** `rawstor location info mds://` shows
  the last sample every OST sent. An OST samples its store again
  `RAWSTOR_MDS_OPTS_INFO_REFRESH_DELAY` after a member was created or removed
  on it, and the MDS sees it with the next heartbeat. See
  [Configuration](configuration.md).
- **Host name lookups are blocking.** The client resolves both IPv4 and IPv6
  addresses when connecting and tries up to 16 addresses in resolver order.
  Each server opens one listening socket. When `--bind` names a host, the server
  tries its IPv4 addresses before its IPv6 addresses.
- **Client-local locations are single-host.** A client-local location such as
  `file://` only makes sense on a single host.
- **A copy a given up resize could not reach can block a new owner.** If the
  object is then transferred, the new owner's resize may place a chunk where
  that copy lies and be answered `-ENOENT` for it, every time. An
  administrator's resize takes the copy over.
- **A half made `file://` copy blocks a resize.** A crash between the creation
  of a copy's data file and of its metadata leaves a copy that every resize
  placing a chunk there finds and cannot use, until it is removed by hand.

## Versions

- **The barrier is held by the servers.** A version of an object is one
  consistent point in time only if every write goes through a `rawstor-ost`.
  A zvol written directly bypasses the barrier; serve it through `rawstor-ost`
  or stop the writers first. See [MDS design](mds.md).
- **Very large objects can outlast the lease.** The barrier lease is capped
  at 10 minutes and is not renewed in flight; an object whose copy-on-write
  takes longer fails with `-ESTALE` and registers no version.
- **No thin LVM backend.** `lvm://` versions are classic snapshots.
- **A reconstruct of the chunk layout skips version records.**

## Front ends

- **`rawstor-vhost` serves one front-end connection per process.** It exits
  when QEMU disconnects or on a setup error, so pair it with `reconnect=1` and
  a supervisor (the shipped `rawstor-vhost@` unit is one). See
  [rawstor-vhost](vhost.md#notes).
- **`rawstor-vduse` has no dirty page logging,** so a VM driven through it
  cannot be live-migrated; `rawstor-vhost` can.
- **`rawstor-vduse` and write-cache control.** VDUSE has no writable config
  space and the kernel rejects `VIRTIO_BLK_F_CONFIG_WCE`, so the guest cannot
  switch the cache mode at run time. See [rawstor-vduse](vduse.md#supported-virtio-blk-features).
- **A restarted `rawstor-vduse` must be back within the kernel's VDUSE message
  timeout** (30 s by default, `/sys/class/vduse/UUID/msg_timeout`), and must
  keep its `--num-queues`.

## Platform

- **`io_uring` needs Linux** and a kernel that allows it
  (`kernel.io_uring_disabled`). It is a module (the `librawstor-uring`
  package); the `libc` engine (`poll()` and a thread pool for blocking calls)
  is used if the module is not installed or io_uring cannot be set up
  ([`RAWSTOR_OPTS_RAWIO`](configuration.md)), and is the only one in a build
  `--without-liburing`. Some Ubuntu kernels fail to register provided buffer
  rings; see [Troubleshooting](troubleshooting.md).
- **VDUSE is Linux-only** and needs the `vduse` kernel module and
  `CAP_NET_ADMIN` to attach the device to the vDPA bus.
