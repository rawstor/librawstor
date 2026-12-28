import os
import sys

from setuptools import setup
from setuptools.command.build_py import build_py


class BuildPy(build_py):
    """Generate the gRPC stubs of proto/csi.proto into the package."""

    def run(self):
        import grpc_tools
        from grpc_tools import protoc

        here = os.path.dirname(os.path.abspath(__file__))
        out = os.path.join(here, "rawstor_csi")
        well_known = os.path.join(
            os.path.dirname(grpc_tools.__file__), "_proto")
        rc = protoc.main([
            "protoc", f"-I{here}/proto", f"-I{well_known}", f"--python_out={out}",
            f"--grpc_python_out={out}", f"{here}/proto/csi.proto"])
        if rc:
            sys.exit(rc)
        super().run()


setup(cmdclass={"build_py": BuildPy})
