"""The generated CSI stubs.

`setup.py` generates them at build time. From a source tree they are made on
first import with grpcio-tools.
"""

import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))


def _generate():
    import grpc_tools
    from grpc_tools import protoc

    well_known = os.path.join(os.path.dirname(grpc_tools.__file__), "_proto")
    src = os.path.join(os.path.dirname(_here), "proto")
    rc = protoc.main([
        "protoc", f"-I{src}", f"-I{well_known}", f"--python_out={_here}",
        f"--grpc_python_out={_here}", os.path.join(src, "csi.proto")])
    if rc:
        raise RuntimeError("protoc failed")


if not os.path.exists(os.path.join(_here, "csi_pb2_grpc.py")):
    _generate()

# The generated modules import each other by their top-level names.
if _here not in sys.path:
    sys.path.insert(0, _here)

import csi_pb2 as pb  # noqa: E402
import csi_pb2_grpc as pb_grpc  # noqa: E402

__all__ = ["pb", "pb_grpc"]
