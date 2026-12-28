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
| `--endpoint` | gRPC endpoint: `unix:///path` or `host:port`. Default `unix:///csi/csi.sock`. |
| `--mode` | Services to serve. The controller needs only the MDS; the node needs `rawstor-vduse`, `vdpa` (iproute2) and root. Default `all`. |
| `--node-id` | Node name reported to the orchestrator. Default: the host name. |
| `--location` | Location of new volumes (`mds://host:port`), unless the storage class gives one. Default: `RAWSTOR_LOCATION`. |
| `--insecure` | No TLS, as for the other rawstor programs. Otherwise the [TLS settings](configuration.md#tls) are needed. |

The driver name is `csi.rawstor.io`. A ready deployment with the sidecars is in
`csi/deploy/rawstor-csi.yaml`.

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
- Sizes are rounded up to 1 MiB.
- Only single node access modes are supported: an object is open for writing
  on one host at a time (see [multiattach](multiattach.md)).
- Expansion is online: the controller resizes the object, `rawstor-vduse`
  needs `SIGHUP` to show the new size to the device, and the node grows an
  `ext*` or `xfs` filesystem.
- `rawstor-vduse` outlives the driver process, and the state of the ones the
  node started is kept in `/run/rawstor-csi`.

## Not implemented

Snapshots, cloning, node topology and multi node access.

## Tests

```
cd csi && python3 -m unittest discover -s tests -t .
```
