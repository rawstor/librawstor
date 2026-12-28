# rawstor-csi – Container Storage Interface driver

`rawstor-csi` provisions Rawstor objects as persistent volumes for Kubernetes
(and any other orchestrator that speaks [CSI](https://github.com/container-storage-interface/spec)).
It is a Python gRPC service over [pyrawstor](../pyrawstor/), in `csi/`.

A volume is one `mds://` object. The node side attaches it to the host with
[`rawstor-vduse`](vduse.md) and `vdpa dev add`, so the kernel's `virtio-vdpa`
driver gives it as a `/dev/vdX` block device, then formats and mounts it, or
binds the device in for a raw block volume.

## Usage

`rawstor-csi [--endpoint ENDPOINT] [--mode controller|node|all] [--node-id ID] [--location LOCATION] [--insecure] [-v]`

| Option | Description |
|--------|-------------|
| `--endpoint` | gRPC endpoint, a Unix socket `unix:///path` (mode 0600): the calls act on the host as root and nothing authenticates a caller, so TCP is refused. Default `unix:///csi/csi.sock`. |
| `--mode` | Services to serve. The controller needs only the MDS; the node needs `rawstor-vduse`, `vdpa` (iproute2) and root. Default `all`. |
| `--node-id` | Node name reported to the orchestrator. Default: the host name. |
| `--location` | Location of new volumes (`mds://host:port`), unless the storage class gives one. Default: `RAWSTOR_LOCATION`. |
| `--insecure` | No TLS, as for the other rawstor programs. Otherwise the [TLS settings](configuration.md#tls) are needed. |

The driver name is `csi.rawstor.io`. A ready deployment with the sidecars is in
`csi/deploy/rawstor-csi.yaml`.

## TLS

Both the controller and `rawstor-vduse`, which the node starts, need the
[TLS settings](configuration.md#tls) (`RAWSTOR_TLS_*`) in their environment:
the manifest mounts them from the `rawstor-tls` secret. Without TLS, pass
`--insecure` to the driver, which passes it on.

## Storage class parameters

| Parameter | Meaning |
|-----------|---------|
| `location` | Location of the volume, overriding `--location`. |
| `width` | Copies of every chunk. Default `1`. |
| `chunk_size` | Chunk size in bytes; `0` is one chunk. |
| `stripe_width` | Stripe width of the placement. |
| `failure_domain` | `dc`, `row`, `rack`, `server` or `ost`. |

## Behavior

- The volume id is the object's target, `LOCATION/UUID`. The UUID is derived
  from the volume name, so a repeated `CreateVolume` finds its object and a
  different size for the same name is `ALREADY_EXISTS`.
- Only single node access modes are supported: an object is open for writing
  on one host at a time (see [multiattach](multiattach.md)).
- Volumes are multiples of their chunk size, sized by the request (1 MiB up to a thousandth of it, at most 64 MiB) unless the storage class sets `chunk_size`, which is what lets them grow; a claim gets at most a chunk more than it asked for. Only `ext2`, `ext3`, `ext4` and `xfs` volumes are accepted, the ones the node can grow. A request with a snapshot or clone source is refused.
- Expansion is online: the controller resizes the object, the node sends `SIGHUP` to `rawstor-vduse`, waits for the device to show the new size and grows an `ext*` or `xfs` filesystem.
- `rawstor-vduse` outlives the driver process, and its in-flight log in `/dev/shm` is the host's, so a replaced node pod finds both; the node keeps its PID and start time in `/run/rawstor-csi` and starts a new one for a device whose backend died.
- Two volumes whose objects have the same UUID at different locations cannot be attached to one node: the second stage and unstage fail until the first is unstaged, even if its backend died. Attach and detach of an object are serialized by a lock in `/run/rawstor-csi`.
- A raw block volume is staged as the file `device` in the staging directory.

## Known limits

- `rawstor-vduse` has no readiness signal: the node takes a backend as serving once it holds the VDUSE device and has its in-flight log mapped. A backend that reattached after losing its log starts with an empty one, and the node cannot tell.

## Not implemented

Snapshots, cloning, node topology and multi node access.

## Tests

```
cd csi && python3 -m unittest discover -s tests -t .
```
