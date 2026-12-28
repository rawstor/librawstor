import os
import subprocess

import grpc

from . import device
from .controller import check_capabilities
from .proto import pb, pb_grpc

BLOCK_FILE = "device"
# The file systems the node can grow when the volume does.
GROWABLE = ("ext2", "ext3", "ext4", "xfs")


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


def _fstype(node):
    return _run("blkid", "-o", "value", "-s", "TYPE", node).stdout.strip()


class Node(pb_grpc.NodeServicer):
    def __init__(self, node_id, *, insecure=False, vduse_args=()):
        self._node_id = node_id
        self._insecure = insecure
        self._vduse_args = vduse_args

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
                    if not _fstype(node):
                        self._check(_run("mkfs." + fstype, node))
                    opts = list(cap.mount.mount_flags)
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
            if request.readonly and not _read_only(target):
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
