import errno
import os

import grpc

from .proto import pb, pb_grpc
from .store import ALIGN, default_chunk_size, round_up, volume_id

DEFAULT_SIZE = 1 << 30
Mode = pb.VolumeCapability.AccessMode
SINGLE_NODE = (
    Mode.SINGLE_NODE_WRITER,
    Mode.SINGLE_NODE_SINGLE_WRITER,
    Mode.SINGLE_NODE_MULTI_WRITER,
    Mode.SINGLE_NODE_READER_ONLY,
)
# Several nodes can open one object, and writers on several of them are
# coordinated by the mirror register (docs/multiattach.md). A file system is
# not made for that: only readers share one, writers share a block volume.
MULTI_NODE_READER = Mode.MULTI_NODE_READER_ONLY
MULTI_NODE_READERS = (MULTI_NODE_READER,)
MULTI_NODE_WRITERS = (
    Mode.MULTI_NODE_SINGLE_WRITER,
    Mode.MULTI_NODE_MULTI_WRITER,
)
READ_ONLY = (Mode.SINGLE_NODE_READER_ONLY, Mode.MULTI_NODE_READER_ONLY)
# The file systems the node can make, mount and grow when the volume does.
GROWABLE = ("ext2", "ext3", "ext4", "xfs")


def check_capabilities(caps):
    """None if every capability can be served, else why not."""
    if not caps:
        return "volume capabilities are required"
    for cap in caps:
        mode = cap.access_mode.mode
        if mode not in SINGLE_NODE + MULTI_NODE_READERS + MULTI_NODE_WRITERS:
            return "unsupported access mode"
        if not cap.HasField("block") and not cap.HasField("mount"):
            return "an access type is required"
        if cap.HasField("mount") and (cap.mount.fs_type or "ext4") not in GROWABLE:
            return f"unsupported file system {cap.mount.fs_type}"
        if cap.HasField("mount") and mode in MULTI_NODE_WRITERS:
            return ("a file system cannot be written from several nodes: "
                    "use a block volume")
    return None


def requested_size(rng, align=ALIGN):
    """The size to make the volume, None if the limit leaves no room."""
    size = round_up(rng.required_bytes or DEFAULT_SIZE, align)
    if rng.limit_bytes and size > rng.limit_bytes:
        return None
    return size


class Controller(pb_grpc.ControllerServicer):
    def __init__(self, store, default_location=None):
        self._store = store
        self._default_location = default_location or os.environ.get(
            "RAWSTOR_LOCATION")

    def _location(self, params, context):
        location = params.get("location") or self._default_location
        if not location:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "no location: set the location parameter or RAWSTOR_LOCATION")
        return location

    def _spec(self, params, context):
        spec = {"width": 1}
        try:
            for key in ("width", "chunk_size", "stripe_width"):
                if key in params:
                    spec[key] = int(params[key])
            if "failure_domain" in params:
                spec["failure_domain"] = params["failure_domain"]
        except ValueError:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT, "invalid storage class parameter")
        return spec

    def ControllerGetCapabilities(self, request, context):
        types = (
            pb.ControllerServiceCapability.RPC.CREATE_DELETE_VOLUME,
            pb.ControllerServiceCapability.RPC.EXPAND_VOLUME,
        )
        return pb.ControllerGetCapabilitiesResponse(capabilities=[
            pb.ControllerServiceCapability(
                rpc=pb.ControllerServiceCapability.RPC(type=t))
            for t in types])

    def CreateVolume(self, request, context):
        if not request.name:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "name is required")
        why = check_capabilities(request.volume_capabilities)
        if why:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, why)
        if request.HasField("volume_content_source"):
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT,
                "snapshots and clones are not supported")
        params = dict(request.parameters)
        location = self._location(params, context)
        spec = self._spec(params, context)
        # A volume is a multiple of its chunk size, which is what lets it grow.
        wanted = request.capacity_range.required_bytes or DEFAULT_SIZE
        spec.setdefault("chunk_size", default_chunk_size(wanted))
        size = requested_size(request.capacity_range, spec["chunk_size"] or ALIGN)
        if size is None:
            context.abort(
                grpc.StatusCode.OUT_OF_RANGE, "limit_bytes is below the size")
        vid = volume_id(location, request.name)

        try:
            found = self._store.info(vid)
            if found is None:
                self._store.create(vid, size, **spec)
                have = size
            else:
                have = found[0]
        except OSError as e:
            context.abort(grpc.StatusCode.INTERNAL, f"create failed: {e}")
        if have != size:
            context.abort(
                grpc.StatusCode.ALREADY_EXISTS,
                f"volume exists with another size: {have}")
        return pb.CreateVolumeResponse(volume=pb.Volume(
            volume_id=vid, capacity_bytes=have))

    def DeleteVolume(self, request, context):
        if not request.volume_id:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT, "volume_id is required")
        try:
            self._store.remove(request.volume_id)
        except OSError as e:
            context.abort(grpc.StatusCode.INTERNAL, f"remove failed: {e}")
        return pb.DeleteVolumeResponse()

    def ControllerExpandVolume(self, request, context):
        if not request.volume_id:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT, "volume_id is required")
        try:
            found = self._store.info(request.volume_id)
            if found is None:
                context.abort(grpc.StatusCode.NOT_FOUND, "no such volume")
            have, chunk = found
            size = requested_size(request.capacity_range, chunk or ALIGN)
            if size is None:
                context.abort(
                    grpc.StatusCode.OUT_OF_RANGE,
                    "limit_bytes is below the size")
            if size > have:
                self._store.resize(request.volume_id, size)
                have = size
        except OSError as e:
            code = (grpc.StatusCode.INVALID_ARGUMENT if e.errno == errno.EINVAL
                    else grpc.StatusCode.INTERNAL)
            context.abort(code, f"resize failed: {e}")
        # The node has the filesystem to grow; a block volume needs nothing.
        return pb.ControllerExpandVolumeResponse(
            capacity_bytes=have, node_expansion_required=True)

    def ValidateVolumeCapabilities(self, request, context):
        if check_capabilities(request.volume_capabilities):
            return pb.ValidateVolumeCapabilitiesResponse()
        return pb.ValidateVolumeCapabilitiesResponse(
            confirmed=pb.ValidateVolumeCapabilitiesResponse.Confirmed(
                volume_context=request.volume_context,
                volume_capabilities=request.volume_capabilities,
                parameters=request.parameters))
