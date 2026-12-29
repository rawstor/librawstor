# Quick start

A mirrored virtual machine disk served from four hosts, every service run by
systemd:

| Host | Address | Runs | Packages |
|---|---|---|---|
| storage 1 | `192.168.0.11` | `rawstor-ost`, holds one copy of the data | `rawstor-ost` |
| storage 2 | `192.168.0.12` | `rawstor-ost`, holds the other copy | `rawstor-ost` |
| metadata | `192.168.0.13` | `rawstor-mds`, places the object's chunks on the OSTs and acts as the mirror's witness | `rawstor-mds` |
| hypervisor | any | `rawstor-vhost` and QEMU, the VM's disk | `rawstor-vhost` |

The hypervisor talks to the metadata host to find an object's chunks and to
both storage hosts to read and write them, and the metadata host talks to the
storage hosts. Addresses in locations are IPv4 addresses or host names
resolving to IPv4.

With two data copies, a quorum needs a third vote to tell a failed copy from
a network split. The witness is that vote: it stores no data, only the
mirror's state, and the MDS can host it, so no fifth machine is needed. With
it, the disk stays available when either storage host goes down.

Every connection runs over TLS, and a process without TLS settings refuses to
start, so the guide begins with [certificates](#certificates): a small CA of
its own, made with `rawstor pki`, and a certificate for each service.

Download the packages from [Downloads](downloads.md). Every host needs
`librawstor` (the library and the `rawstor` CLI) next to its own package:

```
VERSION=0.2.12

# Debian/Ubuntu, on a storage host; likewise rawstor-mds and
# rawstor-vhost on the other two
sudo apt install ./librawstor_${VERSION}_amd64.deb \
                 ./rawstor-ost_${VERSION}_amd64.deb

# RHEL/AlmaLinux
sudo dnf install ./librawstor-${VERSION}-0.x86_64.rpm \
                 ./rawstor-ost-${VERSION}-0.x86_64.rpm
```

Installing a package starts nothing. Each server is a systemd template unit,
one instance per OST or cluster, named after its id and configured by an
environment file in `/etc/rawstor/`.

## Certificates

A certificate names the process it belongs to by a SPIFFE ID,
`spiffe://<trust domain>/<type>/<name>`, and a peer is accepted only if its ID
is in the trust domain of the deployment and is of the type it is expected to be:
an OST's is `ost/<its id>`, an MDS's `mds/<name>`. `rawstor pki` builds the ID
from the type and the name, in the trust domain the CA was made for. Make the CA, and every
certificate, on one machine of yours that is not a storage host (it needs only
`librawstor`). The CA's private key, `ca/ca.key`, never leaves it; `rawstor pki`
needs no TLS settings itself.

```
TD=cluster.example
CLUSTER=$(cat /proc/sys/kernel/random/uuid)

rawstor pki init --trust-domain ${TD} ca
# an OST's id is made with its certificate, and `issue` prints it as `id`
OST1=$(rawstor pki issue --ca ca --cert ost1.crt --key ost1.key --format value --column cert_id ost)
OST2=$(rawstor pki issue --ca ca --cert ost2.crt --key ost2.key --format value --column cert_id ost)
rawstor pki issue --ca ca --cert mds.crt --key mds.key mds
rawstor pki issue --ca ca --cert hv1.crt --key hv1.key admin hv1
```

Certificates are valid for 7 days (`--validity`, `30d`, `12h`, ...). Before
they expire, `rawstor pki renew --ca ca --cert ost1.crt --key ost1.key`
replaces a certificate and its key with new ones for the same identity, and
`sudo systemctl reload rawstor-ost@${OST1}` makes the running service use them.

Each host gets the CA certificate, `ca/ca.crt`, and its own certificate and
key, in a directory the `rawstor` user can read, with the key private to it.
On storage host 1, with the files copied there:

```
sudo install -d /etc/rawstor/tls
sudo install -o rawstor -g rawstor -m 0644 ca.crt /etc/rawstor/tls/ca.crt
sudo install -o rawstor -g rawstor -m 0644 ost1.crt /etc/rawstor/tls/cert.crt
sudo install -o rawstor -g rawstor -m 0600 ost1.key /etc/rawstor/tls/cert.key
```

and the same on every other host with its own pair. The settings are four
lines, `KEY=VALUE`, that go into each service's config file and, for the
`rawstor` CLI, into the environment:

```
cat > tls.settings <<EOF
RAWSTOR_TLS_TRUST_DOMAIN=${TD}
RAWSTOR_TLS_CERT=/etc/rawstor/tls/cert.crt
RAWSTOR_TLS_KEY=/etc/rawstor/tls/cert.key
RAWSTOR_TLS_CA=/etc/rawstor/tls/ca.crt
EOF
```

## Storage hosts

On each of the two storage hosts, start the OST whose id the certificate
names (`OST1` here, `OST2` on the other), storing its data in
`/var/lib/rawstor/ost/<id>` (created on start and owned by the `rawstor`
user). It registers with the MDS on the metadata host (see below): the
location clients reach it at, and its place in the failure hierarchy, its own
rack and server. Until the MDS runs it logs the failure and tries again.

```
OST=${OST1}
(echo 'BIND_ADDR=0.0.0.0'; cat tls.settings
 echo 'MDS=mds://192.168.0.13'
 echo 'ADVERTISE=ost://192.168.0.11'          # .12 on the other
 echo 'DOMAIN_PATH=dc1/row1/rack1/host1'           # rack2/host2 on the other
) | sudo tee /etc/rawstor/ost/${OST}.conf
sudo systemctl enable --now rawstor-ost@${OST}

set -a; . ./tls.settings; set +a              # for the rawstor CLI
rawstor location info ost://192.168.0.11               # serving? (.12 on the other)
journalctl -u rawstor-ost@${OST}              # log
```

## Metadata host

The MDS decides which OSTs hold each chunk of an object, among those that have
registered with it. It also hosts a witness: it serves the witness subset of
the OST protocol on its own port, so it tells the clients an `ost://` location
with the MDS's port, `7776`, and its own place in the failure hierarchy:

```
(echo 'BIND_ADDR=0.0.0.0'; cat tls.settings
 echo 'ADVERTISE=ost://192.168.0.13:7776'
 echo 'DOMAIN_PATH=dc1/row1/rack3/host3'
) | sudo tee /etc/rawstor/mds/${CLUSTER}.conf
sudo systemctl enable --now rawstor-mds@${CLUSTER}

journalctl -u rawstor-mds@${CLUSTER} | grep registered   # both OSTs in?
```

The witness goes by the MDS's own id, the one in `mds.crt`, and a client
accepts the server at its address with that certificate.

Each member sits on its own server, so a chunk's two copies and its witness
never share a failure domain. An OST added later registers the same way;
changing an OST's domain or weight is a change to its own config and a
restart.

## Hypervisor

Copy `ca.crt`, `hv1.crt` and `hv1.key` here like on the other hosts, and the
`rawstor` commands below take `tls.settings` from the environment as above.

Create a 10 GiB mirrored object, split into 256 MiB chunks. For every chunk
the MDS places two copies on the two OSTs and, since the number of copies is
even, a witness on its own host. `rawstor` prints a card with the object's
id and target; `--format value --column object_id,target` prints just those
two, tab-separated, ready for the shell:

```
CREATED=$(rawstor object create mds://192.168.0.13 --size=10G --chunk-size=256M --mirrors=2 --format value --column object_id,target)
read -r OBJECT OBJECT_TARGET <<< "${CREATED}"

rawstor object slots ${OBJECT_TARGET}                # each copy's state, per chunk
```

Expose the object as a vhost-user disk. The `rawstor-vhost@` instance is
named after the object and listens on `/run/rawstor/<object>.sock`. It
opens `${LOCATION}/<object>`, with `LOCATION` taken from
`/etc/rawstor-vhost.conf`, so point it at the MDS:

```
(echo 'LOCATION=mds://192.168.0.13'; cat tls.settings) | sudo tee /etc/rawstor-vhost.conf
sudo systemctl enable --now rawstor-vhost@${OBJECT}
```

QEMU only needs permission to connect to that socket, which is a matter of
joining the `rawstor` group (`libvirt-qemu` on Debian/Ubuntu, `qemu` on
Fedora/RHEL):

```
sudo usermod -aG rawstor libvirt-qemu
```

Then give the guest the disk:

```
qemu-system-x86_64 \
    -enable-kvm -m 4G \
    -machine accel=kvm,memory-backend=mem \
    -object memory-backend-memfd,id=mem,size=4G,share=on \
    -chardev socket,id=rawstor1,reconnect=1,path=/run/rawstor/${OBJECT}.sock \
    -device vhost-user-blk-pci,chardev=rawstor1,num-queues=1,disable-legacy=on
```

A restarted `rawstor-vhost` instance picks up where it left off, so QEMU's
`reconnect=1` is enough to survive it. Later, grow the disk with
`rawstor object resize ${OBJECT_TARGET} --size=20G`. The details of every service
are in the reference pages ([rawstor-ost](ost.md), [rawstor-mds](mds-server.md), [rawstor-vhost](vhost.md), [rawstor-vduse](vduse.md)), and how a
mirror degrades and recovers is in [Mirroring](mirroring.md).

To build from a checkout and run everything by hand on one machine,
see [Building from source](building.md).

## Kubernetes

Instead of a VM disk, the same storage and metadata hosts can supply persistent
volumes to Kubernetes pods. You do not need the hypervisor, QEMU or
`rawstor-vhost` for this setup. Each Kubernetes node that uses a volume instead
needs the host's `rawstor-vduse` backend and the Rawstor CSI node plugin.

**CSI is part of unreleased 0.4.0**, not the older package version used in the VM
example above. A CSI container image and a matching ready-to-apply deployment
manifest must be supplied for your prerelease installation; this guide does not
assume that a public image or release installation bundle exists. First follow
[CSI installation](csi.md#availability) to prepare the Linux/systemd nodes,
install the driver, configure both controller and host TLS credentials, and
create the `rawstor-mirrored` StorageClass. That class uses this guide's MDS at
`mds://192.168.0.13:7776`, two data copies and ext4.

Once the controller and node plugins are running, save the following as
`rawstor-demo.yaml`. The PVC requests 10 GiB of storage, and the pod mounts it at
`/data`:

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: rawstor-demo
spec:
  accessModes:
    - ReadWriteOnce
  storageClassName: rawstor-mirrored
  resources:
    requests:
      storage: 10Gi
---
apiVersion: v1
kind: Pod
metadata:
  name: rawstor-demo
spec:
  containers:
    - name: app
      image: busybox:1.37.0
      command: ["sh", "-c", "sleep 86400"]
      volumeMounts:
        - name: data
          mountPath: /data
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: rawstor-demo
```

Run these commands in your application namespace. The pod must be scheduled on a
node prepared for Rawstor; if only some nodes are prepared, add an appropriate
node selector to the pod before applying it.

```sh
kubectl apply -f rawstor-demo.yaml
kubectl get pvc rawstor-demo
kubectl wait --for=condition=Ready pod/rawstor-demo --timeout=180s
kubectl exec rawstor-demo -- sh -c 'echo "Hello from Rawstor" > /data/hello'
kubectl exec rawstor-demo -- cat /data/hello
```

The claim should become `Bound`. To check persistence across pod recreation,
delete only the pod, apply the file again, wait for readiness and read the file:

```sh
kubectl delete pod rawstor-demo
kubectl apply -f rawstor-demo.yaml
kubectl wait --for=condition=Ready pod/rawstor-demo --timeout=180s
kubectl exec rawstor-demo -- cat /data/hello
```

Grow the claim online to 20 GiB:

```sh
kubectl patch pvc rawstor-demo --type=merge \
  -p '{"spec":{"resources":{"requests":{"storage":"20Gi"}}}}'
kubectl describe pvc rawstor-demo
kubectl exec rawstor-demo -- df -h /data
```

Wait for the PVC and filesystem to show the new capacity. CSI volume creation
and expansion require whole GiB: use `10Gi` or `20Gi`, not `10G` or `1500Mi`.
Chunks are always 1 GiB; there is no StorageClass chunk-size tuning.

When finished, remove the example:

```sh
kubectl delete pod rawstor-demo
kubectl delete pvc rawstor-demo
```

The example StorageClass uses `reclaimPolicy: Delete`: deleting the claim also
deletes its backing Rawstor object. Do not delete a claim whose data you need to
keep. For raw block devices, read-only volumes, other access modes and
troubleshooting, see [Kubernetes persistent volumes](csi.md).
