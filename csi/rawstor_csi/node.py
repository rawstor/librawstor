import os
import subprocess
import threading

import grpc

from . import device
from .controller import READ_ONLY, check_capabilities
from .proto import pb, pb_grpc

BLOCK_FILE = "device"
# The file systems the node can grow when the volume does.
GROWABLE = ("ext2", "ext3", "ext4", "xfs")
# The option that keeps a read-only mount from replaying the journal.
NO_REPLAY = {
    "ext2": "ro", "ext3": "noload", "ext4": "noload", "xfs": "norecovery"}


def _run(*args):
    return subprocess.run(args, capture_output=True, text=True)


def _mounted(path):
    return _run("mountpoint", "-q", path).returncode == 0


def _source(path):
    """The device a mount point is on."""
    r = _run("findmnt", "-n", "-o", "SOURCE", path)
    return r.stdout.strip() or None


def _read_only(path):
    r = _run("findmnt", "-n", "-o", "OPTIONS", path)
    return "ro" in r.stdout.strip().split(",")


def _blank(node):
    """Whether the first and last MiB of the device are all zeros. Raises if
    the device cannot be read: then nothing is known about its content."""
    name = os.path.basename(node)
    with open(f"/sys/class/block/{name}/size") as f:
        size = int(f.read()) * 512
    span = min(1 << 20, size)
    with open(node, "rb") as f:
        head = f.read(span)
        f.seek(max(size - span, 0))
        tail = f.read(span)
    return not any(head) and not any(tail)


def _fstype(node):
    """The file system on the device, "" if it is blank. A probe that cannot
    tell, or a device with data on it that blkid does not know, is an error:
    formatting then could destroy a volume's data."""
    r = _run("blkid", "-p", "-o", "value", "-s", "TYPE", node)
    if r.returncode == 0 and r.stdout.strip():
        return r.stdout.strip()
    if r.returncode not in (0, 2):
        raise RuntimeError(f"cannot probe {node}: {r.stderr.strip()}")
    # blkid also exits 2 when it cannot read the device, so a device is only
    # taken as empty when it reads and its ends are zero.
    try:
        blank = _blank(node)
    except OSError as e:
        raise RuntimeError(f"cannot read {node}: {e}") from None
    if not blank:
        raise RuntimeError(f"unrecognized data on {node}")
    return ""


class Node(pb_grpc.NodeServicer):
    def __init__(self, node_id, *, insecure=False, vduse_args=()):
        self._node_id = node_id
        self._insecure = insecure
        self._vduse_args = vduse_args
        self._stop = threading.Event()
        self._supervisor = None

    def start(self):
        """Keep the backends of the attached devices running."""
        self._supervisor = threading.Thread(
            target=device.supervise,
            args=(self._stop, self._insecure, self._vduse_args),
            daemon=True)
        self._supervisor.start()

    def stop(self):
        self._stop.set()
        if self._supervisor is not None:
            self._supervisor.join()

    def NodeGetCapabilities(self, request, context):
        rpc = pb.NodeServiceCapability.RPC
        return pb.NodeGetCapabilitiesResponse(capabilities=[
            pb.NodeServiceCapability(rpc=rpc(type=t))
            for t in (rpc.STAGE_UNSTAGE_VOLUME, rpc.EXPAND_VOLUME)])

    def NodeGetInfo(self, request, context):
        return pb.NodeGetInfoResponse(node_id=self._node_id)

    def _need(self, context, **fields):
        for name, value in fields.items():
            if not value:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT, f"{name} is required")

    def NodeStageVolume(self, request, context):
        self._need(context, volume_id=request.volume_id,
                   staging_target_path=request.staging_target_path)
        why = check_capabilities([request.volume_capability])
        if why:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, why)
        stage = request.staging_target_path
        cap = request.volume_capability
        try:
            node = device.attach(
                request.volume_id, insecure=self._insecure,
                extra_args=self._vduse_args)
            if cap.HasField("block"):
                # The staging path is a directory; the device is bound onto a
                # file inside it, which publish binds in turn.
                os.makedirs(stage, exist_ok=True)
                bound = os.path.join(stage, BLOCK_FILE)
                if not _mounted(bound):
                    if not os.path.exists(bound):
                        open(bound, "a").close()
                    self._check(_run("mount", "--bind", node, bound))
            else:
                os.makedirs(stage, exist_ok=True)
                if not _mounted(stage):
                    fstype = cap.mount.fs_type or "ext4"
                    if fstype not in GROWABLE:
                        context.abort(
                            grpc.StatusCode.INVALID_ARGUMENT,
                            f"unsupported file system {fstype}")
                    reader = cap.access_mode.mode in READ_ONLY
                    if not _fstype(node):
                        # A new volume is formatted here even for a reader: a
                        # file system to mount read-only has to exist first.
                        self._check(_run("mkfs." + fstype, node))
                    opts = list(cap.mount.mount_flags)
                    if reader:
                        # No journal replay: a reader must not write.
                        opts += ["ro", NO_REPLAY[fstype]]
                        opts = list(dict.fromkeys(opts))
                    cmd = ["mount", "-t", fstype]
                    if opts:
                        cmd += ["-o", ",".join(opts)]
                    self._check(_run(*cmd, node, stage))
        except (device.DeviceError, OSError, RuntimeError) as e:
            context.abort(grpc.StatusCode.INTERNAL, str(e))
        return pb.NodeStageVolumeResponse()

    @staticmethod
    def _check(r):
        if r.returncode:
            raise RuntimeError(r.stderr.strip())

    def NodeUnstageVolume(self, request, context):
        self._need(context, volume_id=request.volume_id,
                   staging_target_path=request.staging_target_path)
        stage = request.staging_target_path
        try:
            if os.path.exists(stage) and _mounted(stage):
                # A filesystem volume: what is inside belongs to the user.
                self._check(_run("umount", stage))
            else:
                bound = os.path.join(stage, BLOCK_FILE)
                if os.path.exists(bound):
                    if _mounted(bound):
                        self._check(_run("umount", bound))
                    os.unlink(bound)
            device.detach(request.volume_id)
        except (device.DeviceError, OSError, RuntimeError) as e:
            context.abort(grpc.StatusCode.INTERNAL, str(e))
        return pb.NodeUnstageVolumeResponse()

    def NodePublishVolume(self, request, context):
        self._need(context, volume_id=request.volume_id,
                   staging_target_path=request.staging_target_path,
                   target_path=request.target_path)
        why = check_capabilities([request.volume_capability])
        if why:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, why)
        target = request.target_path
        block = request.volume_capability.HasField("block")
        source = request.staging_target_path
        if block:
            source = os.path.join(source, BLOCK_FILE)
        try:
            if block:
                if not os.path.exists(target):
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    open(target, "a").close()
            else:
                os.makedirs(target, exist_ok=True)
            if not _mounted(target):
                self._check(_run("mount", "--bind", source, target))
            if ((request.readonly
                 or request.volume_capability.access_mode.mode in READ_ONLY)
                    and not _read_only(target)):
                # A retry after a remount that failed finds the bind and
                # makes it read-only; one that fails again leaves nothing
                # mounted.
                r = _run("mount", "-o", "remount,bind,ro", target)
                if r.returncode:
                    _run("umount", target)
                    raise RuntimeError(r.stderr.strip())
        except (OSError, RuntimeError) as e:
            context.abort(grpc.StatusCode.INTERNAL, str(e))
        return pb.NodePublishVolumeResponse()

    def NodeUnpublishVolume(self, request, context):
        self._need(context, volume_id=request.volume_id,
                   target_path=request.target_path)
        target = request.target_path
        try:
            if os.path.exists(target) and _mounted(target):
                self._check(_run("umount", target))
            if os.path.isfile(target):
                os.unlink(target)
            elif os.path.isdir(target):
                os.rmdir(target)
        except (OSError, RuntimeError) as e:
            context.abort(grpc.StatusCode.INTERNAL, str(e))
        return pb.NodeUnpublishVolumeResponse()

    def NodeExpandVolume(self, request, context):
        self._need(context, volume_id=request.volume_id,
                   volume_path=request.volume_path)
        try:
            device.reload(request.volume_id)
            node = device.block_node(request.volume_id)
            if node and request.capacity_range.required_bytes:
                device.wait_size(node, request.capacity_range.required_bytes)
            src = _source(request.volume_path)
            if src and not request.volume_capability.HasField("block"):
                fstype = _fstype(src)
                if fstype.startswith("ext"):
                    self._check(_run("resize2fs", src))
                elif fstype == "xfs":
                    self._check(_run("xfs_growfs", request.volume_path))
        except (device.DeviceError, OSError, RuntimeError) as e:
            context.abort(grpc.StatusCode.INTERNAL, str(e))
        return pb.NodeExpandVolumeResponse(
            capacity_bytes=request.capacity_range.required_bytes)
