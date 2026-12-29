import errno
import os

import grpc

from .proto import pb, pb_grpc
from .volume import ALIGN, default_chunk_size, round_up, volume_id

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
# Mixed reader/writer publication needs independent per-publish devices;
# the shared node attachment cannot implement MULTI_NODE_SINGLE_WRITER.
MULTI_NODE_WRITERS = (Mode.MULTI_NODE_MULTI_WRITER,)
READ_ONLY = (Mode.SINGLE_NODE_READER_ONLY, Mode.MULTI_NODE_READER_ONLY)
# The file systems the node can make, mount and grow when the volume does.
GROWABLE = ("ext2", "ext3", "ext4", "xfs")
# mkfs.xfs(8) requires a data section of at least 300 MiB.
FILESYSTEM_MIN_SIZE = {"xfs": 300 << 20}


def check_capabilities(caps):
    """None if every capability can be served, else why not."""
    if not caps:
        return "volume capabilities are required"
    filesystems = {cap.mount.fs_type or "ext4" for cap in caps
                   if cap.HasField("mount")}
    if len(filesystems) > 1:
        return "one volume cannot serve different file systems"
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


def requested_size(rng, context, align=ALIGN, default=DEFAULT_SIZE):
    """Choose an aligned size in the range without inflating tiny claims."""
    required, limit = rng.required_bytes, rng.limit_bytes
    if required < 0 or limit < 0:
        context.abort(grpc.StatusCode.INVALID_ARGUMENT,
                      "capacity bytes must not be negative")
    if 0 < required < ALIGN:
        context.abort(grpc.StatusCode.INVALID_ARGUMENT,
                      f"required_bytes must be at least {ALIGN}")
    wanted = required or min(default, limit or default)
    size = round_up(wanted, align)
    if limit and size > limit:
        # With no lower bound, choose a smaller aligned size below the limit.
        size = limit // align * align if not required else 0
    if size < ALIGN:
        context.abort(grpc.StatusCode.OUT_OF_RANGE,
                      "capacity range leaves no room for an aligned volume")
    return size


class Controller(pb_grpc.ControllerServicer):
    def __init__(self, default_location=None):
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
                domain = params["failure_domain"]
                if domain not in ("ost", "server", "rack", "row", "dc"):
                    raise ValueError("invalid failure domain")
                import rawstor

                spec["failure_domain"] = rawstor.FAILURE_DOMAINS[domain]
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
        import rawstor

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
        requested_spec = spec.copy()
        size = requested_size(request.capacity_range, context)
        minimum = max((FILESYSTEM_MIN_SIZE.get(cap.mount.fs_type, 0)
                       for cap in request.volume_capabilities
                       if cap.HasField("mount")), default=0)
        # A volume is a multiple of its chunk size, which is what lets it grow.
        spec.setdefault("chunk_size", default_chunk_size(size))
        if spec["chunk_size"] <= 0:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT,
                          "chunk_size must be positive")
        vid = volume_id(location, request.name)

        try:
            target = rawstor.Target(vid)
            try:
                found = target.spec()
            except OSError as e:
                if e.errno != errno.ENOENT:
                    raise
                found = None
            if found is None:
                required = request.capacity_range.required_bytes
                if 0 < required < spec["chunk_size"]:
                    context.abort(
                        grpc.StatusCode.INVALID_ARGUMENT,
                        "required_bytes must be at least chunk_size "
                        f"({spec['chunk_size']}) for a new volume")
                have = requested_size(request.capacity_range, context,
                                      spec["chunk_size"])
            else:
                # Only an explicit chunk size constrains a retry: the default
                # is derived from the requested size, not the existing volume.
                for key, value in requested_spec.items():
                    if getattr(found, key) != value:
                        context.abort(
                            grpc.StatusCode.ALREADY_EXISTS,
                            f"volume exists with incompatible {key}")
                have = found.size
                rng = request.capacity_range
                if (have < rng.required_bytes or
                        (rng.limit_bytes and have > rng.limit_bytes)):
                    context.abort(
                        grpc.StatusCode.ALREADY_EXISTS,
                        f"volume exists outside the capacity range: {have}")
            if have < minimum:
                context.abort(
                    grpc.StatusCode.INVALID_ARGUMENT,
                    f"xfs requires a volume of at least {minimum} bytes "
                    "(300 MiB)")
            if found is None:
                target.create(size=have, **spec)
        except OSError as e:
            context.abort(grpc.StatusCode.INTERNAL, f"create failed: {e}")
        return pb.CreateVolumeResponse(volume=pb.Volume(
            volume_id=vid, capacity_bytes=have))

    def DeleteVolume(self, request, context):
        import rawstor

        if not request.volume_id:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT, "volume_id is required")
        try:
            rawstor.Target(request.volume_id).remove()
        except OSError as e:
            if e.errno != errno.ENOENT:
                context.abort(grpc.StatusCode.INTERNAL, f"remove failed: {e}")
        return pb.DeleteVolumeResponse()

    def ControllerExpandVolume(self, request, context):
        import rawstor

        if not request.volume_id:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT, "volume_id is required")
        try:
            target = rawstor.Target(request.volume_id)
            found = target.spec()
            have = found.size
            size = requested_size(request.capacity_range, context,
                                  found.chunk_size or ALIGN, default=have)
            if (request.capacity_range.limit_bytes and
                    have > request.capacity_range.limit_bytes):
                context.abort(grpc.StatusCode.OUT_OF_RANGE,
                              "existing size exceeds limit_bytes")
            if size > have:
                target.resize(size)
                have = size
        except OSError as e:
            if e.errno == errno.ENOENT:
                context.abort(grpc.StatusCode.NOT_FOUND, "no such volume")
            code = (grpc.StatusCode.INVALID_ARGUMENT if e.errno == errno.EINVAL
                    else grpc.StatusCode.INTERNAL)
            context.abort(code, f"resize failed: {e}")
        # The node has the filesystem to grow; a block volume needs nothing.
        return pb.ControllerExpandVolumeResponse(
            capacity_bytes=have, node_expansion_required=True)

    def ValidateVolumeCapabilities(self, request, context):
        import rawstor

        if not request.volume_id:
            context.abort(
                grpc.StatusCode.INVALID_ARGUMENT, "volume_id is required")
        try:
            found = rawstor.Target(request.volume_id).spec()
        except OSError as e:
            if e.errno == errno.ENOENT:
                context.abort(grpc.StatusCode.NOT_FOUND, "no such volume")
            context.abort(grpc.StatusCode.INTERNAL, f"lookup failed: {e}")
        if check_capabilities(request.volume_capabilities):
            return pb.ValidateVolumeCapabilitiesResponse()
        requested = self._spec(dict(request.parameters), context)
        for key, value in requested.items():
            if key not in request.parameters:
                continue
            if getattr(found, key) != value:
                return pb.ValidateVolumeCapabilitiesResponse(
                    message=f"incompatible {key}")
        return pb.ValidateVolumeCapabilitiesResponse(
            confirmed=pb.ValidateVolumeCapabilitiesResponse.Confirmed(
                volume_context=request.volume_context,
                volume_capabilities=request.volume_capabilities,
                parameters=request.parameters))
