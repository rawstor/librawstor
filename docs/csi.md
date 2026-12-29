# Kubernetes persistent volumes

The Rawstor CSI driver makes Rawstor storage available to Kubernetes pods as
persistent volumes. Each volume is an object in an existing Rawstor cluster,
addressed through its MDS. Use a filesystem volume for application files, or a
raw block volume when the application manages the disk itself.

For a first PVC and pod, see [Quick start: Kubernetes](quickstart.md#kubernetes).
This page covers installation, configuration and operation of the driver.

## Availability

CSI support is part of the **unreleased 0.4.0** version. Do not use the older
package version shown in the VM quick start for a CSI deployment.

There are two deb/rpm packages, `rawstor-csi-controller` and
`rawstor-csi-node`. They install separate programs and their private Python
runtime modules; either can be installed independently. The controller package
requires the matching Python Rawstor bindings. The node package requires
`rawstor-vduse`, systemd, the vDPA tools and filesystem utilities.

A Kubernetes installation additionally needs a container image and a deployment
manifest. There is currently no published CSI image or release installation
bundle documented here, and the CSI packages do not install a Kubernetes
manifest. Before proceeding, obtain a tested image and a matching, ready-to-apply
`rawstor-csi.yaml` from whoever supplies your prerelease deployment. An image
name in an example is not evidence that the image has been published. Installing
the deb/rpm packages alone does not deploy the Kubernetes driver.

The instructions below assume that you have this manifest locally and that its
image references point to images your cluster can pull. No source build is
required on the Kubernetes nodes.

## What runs where

| Component | Runs on | Purpose |
|---|---|---|
| Controller | One Kubernetes Deployment | Creates, deletes and expands objects through the MDS. Runs with the CSI external-provisioner and external-resizer sidecars. |
| Node plugin | A DaemonSet on every storage-consuming node | Attaches a volume, prepares its filesystem and mounts it for kubelet. Runs with the CSI node-driver-registrar sidecar. |
| Volume backend | The node's host, outside Kubernetes | One `rawstor-vduse-UUID.service` systemd unit per attached object; handles storage I/O. |

The driver name is `csi.rawstor.io`. Kubernetes does not need an external
attacher: the node plugin handles attachment itself. The controller needs
network access to the MDS; every storage-consuming host needs access to the MDS
and to the OST addresses it advertises. See [Concepts](concepts.md) for locations
and placement.

The host backend creates a VDUSE device. The node plugin attaches it to the
vDPA bus, where the kernel's `virtio-vdpa` driver exposes it as a `/dev/vdX`
block device. The plugin then mounts a filesystem or publishes the raw device.
The backend is not a child of the node pod: restarting the plugin does not stop
an attached volume's backend.

## Requirements

- An operational MDS and enough registered OSTs for the requested replica count
  and failure domains. The driver does not install the storage cluster; follow
  the [storage and metadata setup](quickstart.md#storage-hosts) first.
- Linux Kubernetes nodes with systemd as the host's PID 1, a kernel supporting
  VDUSE, vDPA and `virtio-vdpa`, and the `rawstor-vduse` package installed.
- Permission to deploy cluster-scoped CSI and RBAC resources, and privileged
  node pods using the host PID and network namespaces and host-path mounts.
  Admission policies must allow this deployment.
- TLS credentials accepted by the Rawstor cluster, for both the controller and
  the host backends.
- A node image containing `nsenter`, mount and block-device utilities, and the
  formatting/growth tools for the filesystems you intend to use (`e2fsprogs`
  for ext filesystems, `xfsprogs` for XFS). These tools are also needed for a
  native node-plugin installation.

### Prepare every storage-consuming host

Install matching `librawstor` and `rawstor-vduse` packages for your distribution
and architecture. Run these commands in a directory containing only the selected
versions of those packages, not a mixture of releases:

```sh
# Debian/Ubuntu
sudo apt install ./librawstor_*.deb ./rawstor-vduse_*.deb iproute2

# RHEL/AlmaLinux
sudo dnf install ./librawstor-*.rpm ./rawstor-vduse-*.rpm iproute
```

Then load the kernel modules and verify that VDUSE is available:

```sh
sudo modprobe vduse
sudo modprobe virtio_vdpa
ls -l /dev/vduse/control
sudo vdpa mgmtdev show
```

The management-device list must include `vduse`. Arrange for these modules to
load after reboot, for example with your distribution's modules-load
configuration. A container image cannot supply missing host kernel support.

The backend package provisions the `rawstor` service user, device permissions
and the private `/run/rawstor-vduse` recovery directory. Do not run the backend
as root or loosen device permissions to work around a host installation error.
See [VDUSE packaging and access](vduse.md#packaging-and-access).

## TLS credentials

Use the [certificate setup](quickstart.md#certificates) and
[TLS configuration reference](configuration.md#tls) to issue client credentials
with permission to create and access the cluster's volumes. Do not distribute
the CA private key to Kubernetes or to the nodes.

The controller reads its certificate from a Kubernetes Secret. With the
controller's certificate, private key and CA certificate available locally:

```sh
kubectl -n kube-system create secret generic rawstor-tls \
  --from-file=tls.crt=controller.crt \
  --from-file=tls.key=controller.key \
  --from-file=ca.crt=ca.crt
```

Each node host needs its own client certificate and key installed separately.
With that node's files copied to the host:

```sh
sudo install -d -m 0755 /etc/rawstor/tls
sudo install -o rawstor -g rawstor -m 0644 ca.crt /etc/rawstor/tls/ca.crt
sudo install -o rawstor -g rawstor -m 0644 node.crt /etc/rawstor/tls/tls.crt
sudo install -o rawstor -g rawstor -m 0600 node.key /etc/rawstor/tls/tls.key
```

Configure these environment variables in both driver workloads, substituting
your actual trust domain:

```yaml
env:
  - {name: RAWSTOR_TLS_TRUST_DOMAIN, value: "cluster.example"}
  - {name: RAWSTOR_TLS_CERT, value: /etc/rawstor/tls/tls.crt}
  - {name: RAWSTOR_TLS_KEY, value: /etc/rawstor/tls/tls.key}
  - {name: RAWSTOR_TLS_CA, value: /etc/rawstor/tls/ca.crt}
```

In the controller pod these paths refer to the mounted `rawstor-tls` Secret.
In the node plugin they are forwarded to the host's backend service, so they
refer to **host files**, not a Secret mounted in the pod. Rotate the controller
Secret and the host credentials separately, before they expire.

`--insecure` disables TLS and peer authentication. It is only appropriate for an
isolated lab, not production. For such a lab, both driver programs must receive
`--insecure`; the node passes it to its backends. Remove the TLS environment
variables and the controller's Secret mount and volume from that lab manifest.

## Install the Kubernetes driver

Review your supplied `rawstor-csi.yaml` before applying it:

1. Set the controller's `RAWSTOR_LOCATION` to your MDS address, for example
   `mds://192.168.0.13:7776`. A StorageClass can override this location.
2. Set the TLS trust domain and paths as above; mount `rawstor-tls` in the
   controller only. Keep the host credentials on every node.
3. Check the Rawstor driver image references and registry credentials. Use the
   same tested driver version for controller and node.
4. Check that the node DaemonSet uses `hostPID: true`, `hostNetwork: true`, a
   privileged driver container and `RAWSTOR_CSI_NSENTER=1`. This lets the node
   plugin use the host's `systemd-run`, `systemctl` and `vdpa` through `nsenter`.
5. Check the kubelet paths. The standard root is `/var/lib/kubelet`; a cluster
   configured with another root must use it consistently for the plugin socket,
   registration directory, kubelet host mount and registrar's
   `--kubelet-registration-path`. The kubelet mount needs bidirectional mount
   propagation. The node also needs the host's `/dev`, `/sys` and
   `/run/rawstor-csi` mounts. Do not mount or manage `/run/rawstor-vduse` from
   the pod.
6. Schedule the DaemonSet only on prepared hosts, with any required selectors
   and tolerations. Place application pods on those hosts too: the driver does
   not provide topology-aware scheduling.
7. Review the included StorageClass. Set its replica count to match your storage
   cluster; the two-OST quick start uses `width: "2"`, not three copies.
8. Check the sidecar RBAC. In particular, the resizer needs `get`, `list` and
   `watch` on pods as well as nodes; missing pod permissions can block expansion.

For a manifest using the workload names and namespace below:

```sh
kubectl apply -f rawstor-csi.yaml
kubectl -n kube-system rollout status deployment/rawstor-csi-controller
kubectl -n kube-system rollout status daemonset/rawstor-csi-node
kubectl get csidriver csi.rawstor.io
kubectl get csinodes
```

Check that the driver is registered on every node that will run workloads using
Rawstor. A successful rollout alone does not verify host TLS or storage access;
create and mount the [example PVC](quickstart.md#kubernetes) to check those too.

## StorageClass and volume sizes

This example uses the two-OST mirrored cluster from the quick start. Save it as
`rawstor-storageclass.yaml` and apply it with
`kubectl apply -f rawstor-storageclass.yaml`. The distinct class name avoids
changing any class already supplied with the driver:

```yaml
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: rawstor-mirrored
provisioner: csi.rawstor.io
allowVolumeExpansion: true
reclaimPolicy: Delete
volumeBindingMode: Immediate
parameters:
  location: "mds://192.168.0.13:7776"
  width: "2"
  failure_domain: server
  csi.storage.k8s.io/fstype: ext4
```

`reclaimPolicy: Delete` means deleting a PVC also deletes its backing Rawstor
object after Kubernetes releases it. Use `Retain` instead when volumes must be
recovered manually, and keep backups independently of either policy.

| Parameter | Meaning |
|---|---|
| `location` | MDS location; overrides the controller's default. |
| `width` | Number of data copies per chunk; default `1`. |
| `stripe_width` | Placement stripe width. |
| `failure_domain` | Placement separation: `dc`, `row`, `rack`, `server` or `ost`. |
| `chunk_size` | Fixed at `1073741824` bytes (1 GiB). Omit it; other values are rejected. |
| `csi.storage.k8s.io/fstype` | Filesystem for filesystem volumes: `ext2`, `ext3`, `ext4` or `xfs`; default `ext4`. |

The minimum volume size is **1 GiB**. Creation and expansion requests must use
whole GiB: `1Gi`, `10Gi` and `20Gi` are valid; `1G` and `1500Mi` are not. The
driver rejects unaligned sizes rather than rounding them up. Every volume uses
fixed 1 GiB chunks, independent of its capacity, without extra chunk-alignment
capacity overhead.

## Using volumes

The [Kubernetes quick start](quickstart.md#kubernetes) shows a writable ext4 PVC
and pod. For a raw block volume, set `volumeMode: Block` on the PVC and use a
pod's `volumeDevices` with a `devicePath` instead of `volumeMounts`. Do not
format a raw device unless that is what your application requires.

The driver supports single-node access, multiple read-only readers, and multiple
writers **only for raw block volumes**. Multiple block writers require an
application that coordinates concurrent access; ordinary ext4 and XFS are not
shared-write filesystems. See [Multi-attach](multiattach.md). Mixed single-writer
and multi-node reader publication is not supported.

Read-only filesystem attachments must already contain a supported filesystem.
Prepare the volume through a writable attachment first; provisioning a new,
blank filesystem volume with a read-only capability is rejected. Read-only
attachments use a read-only block device and mount without journal replay.
A writable attachment is not silently switched to read-only to satisfy another
publish request; read-only raw block publication also requires an already
read-only device.

Only a device confirmed to contain no filesystem and to be entirely zero-filled
is formatted automatically. Unknown data or a failed probe causes staging to
fail rather than risking an overwrite.

### Expand a volume

With `allowVolumeExpansion: true` on the StorageClass, increase the PVC request:

```sh
kubectl patch pvc rawstor-demo --type=merge \
  -p '{"spec":{"resources":{"requests":{"storage":"20Gi"}}}}'
kubectl get pvc rawstor-demo
kubectl describe pvc rawstor-demo
```

Expansion is online: the controller grows the object, the node updates the
backend and block device, then grows the mounted ext or XFS filesystem. Wait for
Kubernetes to report the new capacity and any filesystem resize to complete.
For a raw block volume, the application must make use of the newly available
space itself. Shrinking is not supported.

## Operations and troubleshooting

```sh
kubectl -n kube-system logs deployment/rawstor-csi-controller -c driver
kubectl -n kube-system logs deployment/rawstor-csi-controller -c provisioner
kubectl -n kube-system logs deployment/rawstor-csi-controller -c resizer
kubectl -n kube-system get pods -l app=rawstor-csi-node -o wide
kubectl describe pvc rawstor-demo
kubectl describe pod rawstor-demo
```

For node errors, use `kubectl -n kube-system logs POD_NAME -c driver` on the
node-plugin pod for the affected host. On that host, inspect an attached
volume's backend using its object UUID:

```sh
sudo systemctl status rawstor-vduse-UUID.service
sudo journalctl -u rawstor-vduse-UUID.service
sudo vdpa dev show
lsblk
```

- **PVC stays Pending:** check the provisioner and controller logs, MDS address,
  controller TLS credentials, placement capacity and whole-GiB size request.
- **Pod cannot mount:** check node-plugin registration, node host preparation,
  host TLS files and permissions, OST reachability, kubelet paths and mount
  propagation. A controller Secret does not provide credentials to host services.
- **Expansion stalls:** check both resizer and node-plugin logs, including
  Kubernetes RBAC errors, and confirm the requested size is whole GiB.
- **Backend fails to recover:** preserve its recovery state. The private
  `/run/rawstor-vduse/UUID.inflight` log must survive backend and pod restarts;
  never delete, truncate or replace a live device's log. Missing or invalid
  recovery state prevents startup. See [VDUSE recovery](vduse.md#notes).

Systemd supervises the backend and restarts recoverable failures. The plugin
waits for backend readiness and for the kernel block device before mounting.
Its attachment ownership and locks live on the host in `/run/rawstor-csi`.
Do not remove these files while devices are attached. Objects with the same
UUID at different locations cannot be attached to the same node simultaneously.

## Current limits

- Snapshots, cloning and restoration from snapshots are not implemented.
- Topology-aware placement/scheduling, CSI volume health and volume statistics
  are not implemented.
- Filesystem volumes support only ext2, ext3, ext4 and XFS.
- VDUSE requires prepared Linux hosts; this is not a rootless or host-independent
  container storage driver.

## Driver command reference

Normally Kubernetes starts both programs. For an installation managed by another
CSI orchestrator, the installed commands are:

```text
rawstor-csi-controller [--endpoint ENDPOINT] [--location LOCATION] [--insecure] [-v]
rawstor-csi-node [--endpoint ENDPOINT] [--node-id ID] [--insecure] [-v]
```

| Option | Meaning |
|---|---|
| `--endpoint` | Unix socket, default `unix:///csi/csi.sock`, mode `0600`. TCP is refused: CSI calls are privileged and callers are not authenticated by the driver. Protect access to the socket. |
| `--location` | Controller's default MDS location, otherwise `RAWSTOR_LOCATION`. |
| `--node-id` | Node identity reported to the orchestrator; defaults to the hostname. In Kubernetes use the Kubernetes node name. |
| `--insecure` | Disable storage TLS; isolated labs only. |
| `-v`, `--version` | Print the installed driver version and exit; not a verbosity option. |
