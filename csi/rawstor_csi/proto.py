"""The CSI stubs generated at build time."""

import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))

# The generated modules import each other by their top-level names.
if _here not in sys.path:
    sys.path.insert(0, _here)

import csi_pb2 as pb  # noqa: E402
import csi_pb2_grpc as pb_grpc  # noqa: E402

__all__ = ["pb", "pb_grpc"]
