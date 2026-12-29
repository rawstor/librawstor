# rawstor-csi – Container Storage Interface driver

`rawstor-csi` provisions Rawstor objects as persistent volumes for Kubernetes
(and any other orchestrator that speaks [CSI](https://github.com/container-storage-interface/spec)).
It is a Python gRPC service over [pyrawstor](../pyrawstor/), in `csi/`.

A volume is one `mds://` object. The node side attaches it to the host with
[`rawstor-vduse`](vduse.md) and `vdpa dev add`, so the kernel's `virtio-vdpa`
driver gives it as a `/dev/vdX` block device, then formats and mounts it, or
binds the device in for a raw block volume.

## Architecture

```mermaid
flowchart TB
    kcm["Kubernetes (external-provisioner, csi-resizer)"] -->|"unix socket"| ctl["rawstor-csi-controller"]
    kubelet["kubelet"] -->|"unix socket"| node["rawstor-csi-node"]
    ctl --> py1["pyrawstor"] --> mds["rawstor-mds"]
    mds -. "places chunks" .-> ost["rawstor-ost / file://"]
    node -->|"systemd-run, vdpa dev add"| sd["systemd on the host"]
    sd --> vduse["rawstor-vduse-UUID.service"]
    vduse --> py2["pyrawstor"] --> mds
    vduse -->|"/dev/vdX"| node
```

```mermaid
sequenceDiagram
    participant K as kubelet
    participant N as rawstor-csi-node
    participant S as systemd (host)
    participant V as rawstor-vduse
    participant M as rawstor-mds

    K->>N: NodeStageVolume(LOCATION/UUID)
    N->>S: systemd-run rawstor-vduse-UUID.service
    S->>V: start
    V->>V: /dev/vduse/UUID, in-flight log
    N->>S: vdpa dev add name UUID mgmtdev vduse
    S-->>N: /dev/vdX
    N->>N: blkid, mkfs if blank, mount /stage
    K->>N: NodePublishVolume
    N->>N: bind mount /stage to /target (ro if read-only)
```

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet. *Stage* is a
group of features shipped together.

| Feature | Stage | Status | Where |
|---|---|---|---|
| Create and delete volumes | 1 | ✅ | `Controller.CreateVolume` / `DeleteVolume`, `rawstor_csi/controller.py` |
| Test that the driver is up and its plugins | 1 | ✅ | `Identity`, `rawstor_csi/identity.py` |
| Online expansion: resize the object, grow `ext2`/`ext3`/`ext4`/`xfs` | 1 | ✅ | `Controller.ControllerExpandVolume`, `Node.NodeExpandVolume` |
| File system volumes | 1 | ✅ | `Node.NodeStageVolume`, `Node.NodePublishVolume` |
| Raw block volumes | 1 | ✅ | staged as the file `device` in the staging directory |
| Access modes: single node, several readers, several block writers | 1 | ✅ | [Multi-attach](multiattach.md); `check_capabilities()` |
| TLS to the MDS and the OSTs | 1 | ✅ | `RAWSTOR_TLS_*` or `--insecure`, see [TLS](#tls) |
| The backend of a volume is a systemd unit of the host, restarted by systemd | 1 | ✅ | `rawstor-vduse-UUID.service`, `systemd-run`, `rawstor_csi/device.py` |
| Kubernetes manifest with RBAC and the sidecars | 1 | ✅ | `csi/deploy/rawstor-csi.yaml` |
| Packaging: `python3-rawstor-csi`, `rawstor-csi-controller`, `rawstor-csi-node`; `make` and `make test` | 1 | ✅ | `csi/Makefile.am`, `deb/rawstor-csi/`, `rpm/rawstor-csi.spec.in` |
| Snapshots | 2 | ❌ | — |
| Cloning and restoring from a snapshot | 2 | ❌ | — |
| Node topology, accessible topology per volume | 2 | ❌ | — |
| Volume health and metrics | 2 | ❌ | — |
| Volume statistics in the MDS | 2 | ❌ | — |
| Native backend readiness notification | 1 | ✅ | `rawstor-vduse` sends `READY=1`; systemd `Type=notify` exposes readiness as `ActiveState=active` |
| Strict recovery of an existing VDUSE device | 1 | ✅ | `rawstor-vduse` refuses to start with a missing or invalid in-flight log; see [VDUSE recovery](vduse.md#notes) |

## Usage

The driver is two programs, as their hosts need different things: the
controller runs on the control plane and only reaches the MDS, the node runs
on every host with `rawstor-vduse`, `vdpa` (iproute2) and root.

`rawstor-csi-controller [--endpoint ENDPOINT] [--location LOCATION] [--insecure] [-v]`

`rawstor-csi-node [--endpoint ENDPOINT] [--node-id ID] [--insecure] [-v]`

| Option | Description |
|--------|-------------|
| `--endpoint` | gRPC endpoint, a Unix socket `unix:///path` (mode 0600): the calls act on the host as root and nothing authenticates a caller, so TCP is refused. Default `unix:///csi/csi.sock`. |
| `--node-id` | Node name reported to the orchestrator. Default: the host name. |
| `--location` | Location of new volumes (`mds://host:port`), unless the storage class gives one. Default: `RAWSTOR_LOCATION`. |
| `--insecure` | No TLS, as for the other rawstor programs. Otherwise the [TLS settings](configuration.md#tls) are needed. |
| `-v, --version` | Print the version of the installed package and exit. |

The driver name is `csi.rawstor.io`. A ready deployment with the sidecars is in
`csi/deploy/rawstor-csi.yaml`.

## The backend of a volume

`rawstor-vduse` is not a child of the node plugin. The plugin starts it with
`systemd-run` as the unit `rawstor-vduse-UUID.service` of the host, with
`Restart=always`, `RestartPreventExitStatus=66 77 78` (the codes of
[rawstor-vduse](vduse.md) for which retrying cannot help), the user `rawstor`
and the limits of `rawstor-vduse@.service`. Everything `RAWSTOR_*` in the
plugin's environment, the TLS settings included, goes to the unit. So the
backend outlives the plugin and its pod, systemd restarts it and its output is
in the host's journal.

The backend's readiness interface is systemd notification: `rawstor-vduse`
sends `READY=1` after initialization and recovery. With `Type=notify` and
`NotifyAccess=main`, systemd keeps the unit activating until that notification;
`ActiveState=active` is the readiness signal. The node waits separately for
the kernel's block device to appear. Backend readiness does not require
inspecting its process descriptors, memory mappings or recovery files.

In a container the host's `systemctl`, `systemd-run` and `vdpa` are reached
with `nsenter` into PID 1 when `RAWSTOR_CSI_NSENTER=1`; the pod then has to be
privileged with `hostPID`. The TLS files the unit reads are the host's own
(`/etc/rawstor/tls`, readable by the user `rawstor`), not a mount of the pod.
The host needs the packages `rawstor-vduse` and `iproute2`, and `systemd`.

## TLS

Both the controller and `rawstor-vduse`, which the node starts, need the
[TLS settings](configuration.md#tls) (`RAWSTOR_TLS_*`) in their environment.
The manifest mounts the `rawstor-tls` secret into the controller pod only.
The node forwards backend TLS settings to the host unit; their paths refer to
files provisioned on each host in `/etc/rawstor/tls`, readable by `rawstor`,
not to files in the node pod. Provision and rotate those host files separately
from the controller's secret. Without TLS, pass `--insecure` to both driver
programs; the node passes it on to the backend.

## Storage class parameters

| Parameter | Meaning |
|-----------|---------|
| `location` | Location of the volume, overriding `--location`. |
| `width` | Copies of every chunk. Default `1`. |
| `chunk_size` | Positive chunk size in bytes; `0` is rejected because CSI volumes must support expansion. |
| `stripe_width` | Stripe width of the placement. |
| `failure_domain` | `dc`, `row`, `rack`, `server` or `ost`. |

## Behavior

- The volume id is the object's target, `LOCATION/UUID`. The UUID is derived
  from the volume name, so a repeated `CreateVolume` finds its object and a
  different size for the same name is `ALREADY_EXISTS`.
- Access modes: single node (all four), several readers
  (`MULTI_NODE_READER_ONLY`) and several block writers
  (`MULTI_NODE_MULTI_WRITER`). Several nodes open the same object and writers
  on them are coordinated by the mirror register
  ([multi-attach](multiattach.md)). A file system is not made for several
  writers, so shared writers require a block volume. Mixed single-writer and
  reader publication (`MULTI_NODE_SINGLE_WRITER`) is rejected: it needs
  independent per-publish device access modes, not one shared attachment.
  A read-only capability starts the backend with `--readonly`
  and requires the kernel block device to report read-only. File systems are
  mounted with `ro` and without journal replay (`noload` for ext3/ext4,
  `norecovery` for xfs). Reader volumes must already contain a file system;
  prepare it through a writable attachment first. Read-only raw block publish
  requires an already read-only device, even when requested with a writer
  capability; an existing writable attachment is rejected, not switched to
  read-only underneath other writers. A device is formatted only when `blkid`
  finds no file system and every byte of the device reads as zero, so a
  failed or incomplete probe or
  unknown data on it is refused. Only `ext2`, `ext3`, `ext4` and `xfs` are
  accepted, by the controller and by the node.
- Volumes are multiples of their chunk size, sized by the request (1 MiB up to
  a thousandth of it, at most 64 MiB) unless the storage class sets
  `chunk_size`, which is what lets them grow; a claim gets at most a chunk more
  than it asked for. Only `ext2`, `ext3`, `ext4` and `xfs` volumes are
  accepted, the ones the node can grow. A request with a snapshot or clone
  source is refused.
- Expansion is online: the controller resizes the object, the node sends
  `SIGHUP` to `rawstor-vduse`, waits for the device to show the new size and
  grows an `ext*` or `xfs` filesystem.
- The backend outlives the plugin and its pod. Its in-flight log is
  `/run/rawstor-vduse/UUID.inflight`, in a private host directory provisioned
  by the backend package's tmpfiles configuration as `rawstor:rawstor` mode
  `0700`. The host service owns recovery; the node pod does not mount this
  directory. Reattaching an existing device requires its valid log: a missing
  or invalid log aborts startup without reporting readiness, rather than
  replacing recovery state. Never delete or replace a live device's log.
  The node keeps which target each device was made for in `/run/rawstor-csi`.
- Two volumes whose objects have the same UUID at different locations cannot
  be attached to one node: the second stage and unstage fail until the first
  is unstaged, even if its backend died. Attach and detach of an object are
  serialized by a lock in `/run/rawstor-csi`.
- A raw block volume is staged as the file `device` in the staging directory.

## Known limits

- Positive capacity requests below one MiB are rejected rather than silently
  inflated. A new volume also requires at least one configured chunk when a
  positive capacity is requested. Larger requests are rounded up to a whole
  chunk, subject to the requested limit; that alignment overhead is not
  counted by PVC quota.
- XFS volumes require at least 300 MiB of selected capacity; smaller volumes
  are rejected before provisioning rather than silently enlarged.

## Not implemented

Snapshots, cloning, node topology and volume health.

## Packaging

Three deb and rpm packages come from `csi/`: `python3-rawstor-csi` with the
modules (it needs the `python3-rawstor` bindings (`python3.X-rawstor`), `grpcio` and `protobuf` from the
distribution), `rawstor-csi-controller` and `rawstor-csi-node`, which each hold
one program and need the modules. The node package also needs `rawstor-vduse`,
`systemd`, `iproute2` and the tools that make and mount the file systems.

## Tests

```
cd csi && python3 -m unittest discover -s tests -t .
```
