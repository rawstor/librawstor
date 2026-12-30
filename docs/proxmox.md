# Proxmox VE virtual machine disks

The Rawstor storage plugin manages raw VM disks in an existing Rawstor cluster.
It creates a kernel block device through VDUSE on each Proxmox host that activates
an image. Proxmox passes that device to QEMU using its normal disk configuration;
no custom QEMU arguments or vhost-user socket configuration is required.

This integration is part of unreleased 0.4.0. It targets storage plugin API 17
(`libpve-storage-perl` 9.1.26 or newer). Installation and VM lifecycle on a real
Proxmox system still require validation; unit tests do not establish that support.

## Architecture

The control path manages objects and host devices. Guest I/O goes directly
through the host backend, not through the storage plugin or helper.

```mermaid
flowchart TD
    PVE["Proxmox API / pvesm / qm"] --> Plugin["Rawstor storage plugin"]
    Plugin --> Helper["rawstor-pve helper"]
    Helper --> Inventory["pmxcfs inventory<br/>volume UUIDs and host reservations"]
    Helper --> CLI["rawstor CLI<br/>create / show / resize / remove"]
    Helper --> Systemd["systemd<br/>one service per volume UUID"]
    Systemd --> Backend["rawstor-vduse"]
    Helper --> Bus["vDPA device management"]
    Guest["VM guest"] --> QEMU["QEMU host block device"]
    QEMU --> Block["Kernel block device<br/>virtio-vdpa / VDUSE"]
    Bus -. "attach / detach" .-> Block
    Block --> Backend
    CLI --> Storage["Rawstor storage"]
    Backend --> Storage
```

For an `mds://` location, Rawstor resolves the object's chunk layout through
MDS and performs data I/O against its OSTs. The diagram groups those services
as Rawstor storage; MDS is not a proxy for guest data I/O.

## Install and prepare hosts

Install the matching `libpve-storage-rawstor-perl`, `librawstor` and
`rawstor-vduse` Debian packages on every participating Proxmox host. The plugin
also needs Python 3.9 or newer, systemd, iproute2 and util-linux. It does not
require the CSI packages or Python Rawstor bindings.

Load the host kernel modules and check the management device:

```sh
sudo modprobe vduse
sudo modprobe virtio_vdpa
sudo vdpa mgmtdev show
```

The list must include `vduse`. The backend package supplies the `rawstor` user,
udev permissions and private recovery directory. All hosts need network access
to the MDS and the OST addresses it advertises.

## Configure TLS

For storage ID `rawstor-vm`, create `/etc/rawstor/proxmox/rawstor-vm.env` on each
host. This file is local to that host, not replicated by Proxmox:

```text
RAWSTOR_TLS_TRUST_DOMAIN=cluster.example
RAWSTOR_TLS_CERT=/etc/rawstor/tls/client.crt
RAWSTOR_TLS_KEY=/etc/rawstor/tls/client.key
RAWSTOR_TLS_CA=/etc/rawstor/tls/ca.crt
```

The environment file must be a root-owned regular file, without group or other
write permissions. Use literal `KEY=value` lines without shell quoting,
substitution, whitespace or escapes. The backend runs as `rawstor`, so its
certificate and key must be readable by that account. Do not copy CA private
keys onto hosts. See [TLS configuration](configuration.md#tls).

## Add storage

Use a unique storage ID for each independently managed inventory:

```sh
pvesm add rawstor rawstor-vm \
  --rawstor-location mds://mds.example:7776 \
  --rawstor-width 2 \
  --rawstor-failure-domain server \
  --content vm-vol
```

Set the replica count and failure domain to what the registered OST topology
can satisfy. The location is fixed after storage creation. For an isolated
plaintext lab only, `--rawstor-insecure 1` disables storage TLS and peer
authentication; it is not a production setting.

The standard `nodes` option can restrict which hosts use the storage. Set
`shared 1` only when all enabled hosts reach the same backend data. This flag
neither replicates local data nor proves migration support. Rawstor supports
multiattach, but Proxmox migration and HA handover have not been validated by
this integration. Do not rely on them without testing the full lifecycle.

## Create and use a disk

Create a VM normally, then add a raw disk from the Rawstor storage in its hardware
settings. For an existing VM 100, a CLI example is:

```sh
qm set 100 --scsi1 rawstor-vm:10
pvesm list rawstor-vm --vmid 100
```

The size is 10 GiB. Choose an unused disk slot. New disks and growth targets must
be positive whole GiB; chunks are fixed at 1 GiB. QCOW2, container root disks,
VM state images, templates, snapshots, clones and renaming are not supported.
The plugin declines unsupported storage features rather than advertising them
through inherited defaults.

Grow a disk using Proxmox's disk resize operation. Growth requires a single
`mds://` storage location; disks on plain `ost://` or `file://` locations have a
fixed size. Shrinking is not supported. Before resizing, detach the volume from
all other hosts and run the operation on its remaining attached host, or with
no attachments. The plugin rejects resize while another host has a reservation,
because it can only signal the local VDUSE service. It grows the backend object,
signals that service and waits for the kernel device size before returning.
The guest must still grow its partition and filesystem as appropriate.

Removing a disk from a VM is distinct from deleting its storage volume. Follow
Proxmox's normal unused-disk workflow and verify the volume ID before deletion;
freeing a managed volume removes the underlying Rawstor object.

## Attachment lifecycle

Activation and deactivation take the cluster storage lock before the host-local
UUID lock. The shared reservation outlives both locks and the helper process.

```mermaid
sequenceDiagram
    participant P as Proxmox
    participant H as rawstor-pve
    participant I as pmxcfs inventory
    participant D as Local device / systemd
    P->>H: Activate volume (cluster storage lock held)
    H->>H: Lock UUID, reload and validate inventory
    H->>I: Save local host reservation
    H->>D: Start backend and attach vDPA device
    D-->>H: Backend active and block device ready
    H-->>P: Activation complete; release locks
    Note over I,D: Reservation remains while the disk is attached
    P->>H: Deactivate volume (cluster storage lock held)
    H->>H: Lock UUID, reload and validate inventory
    H->>D: Remove vDPA device, then stop backend
    D-->>H: Detached and stopped
    H->>I: Remove local host reservation
    H-->>P: Deactivation complete; release locks
```

A failed activation or uncertain detach retains the reservation. Repeated
activation on the same host does not add another reference. Multiple hosts may
hold reservations, but resize and deletion reject reservations belonging to
other hosts.

## Inventory and recovery

The plugin maps names such as `vm-100-disk-0` to Rawstor UUIDs in
`/etc/pve/priv/rawstor-rawstor-vm.json`. Proxmox replicates this inventory through
pmxcfs. Mutations take a cluster storage lock, including when `shared` is false.
Back up this metadata together with the Proxmox VM configuration and backend
storage. The plugin deliberately does not adopt arbitrary objects found on a
backend.

A pending create is recorded before contacting Rawstor. If its outcome is
ambiguous, the name remains reserved and operations fail for operator
reconciliation. Do not delete an object simply because its UUID appears in an
incomplete record. Check the object and preserve both inventory and backend
state before recovering a failed operation.

Each volume also records its attached hosts in the shared inventory. Activation
reserves the local host before starting its device; deactivation releases that
reservation only after confirming that the device is detached. Deletion refuses
a volume reserved by another host. Reservations do not expire automatically:
a crashed or unreachable host can still have a running VM or backend. Keep host
names unique and stable while volumes are attached. Before recovering a stale
reservation, fence the affected host and verify that its VM and device can no
longer access the object. Preserve the inventory before any manual repair.
Missing or malformed attachment metadata also blocks operations and requires
checking all participating hosts before repairing the inventory.

Runtime ownership and device links live under `/run/rawstor-proxmox`. A backend
runs as `rawstor-proxmox-UUID.service`; inspect it with:

```sh
sudo systemctl status rawstor-proxmox-UUID.service
sudo journalctl -u rawstor-proxmox-UUID.service
sudo vdpa dev show
lsblk
```

An unknown systemd state or failed activation retains ownership. Do not remove
live ownership files, device links or in-flight recovery logs to force a retry.
The private per-volume backend recovery directory is retained across service
restarts. A missing or invalid log prevents recovery rather than starting with
empty recovery state.
