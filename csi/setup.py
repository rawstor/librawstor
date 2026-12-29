import os
import sys
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


def get_config():
    ret = {}
    with open(Path(__file__).parent / "config.py", encoding="utf-8") as f:
        exec(f.read(), ret)
    return ret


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
            "protoc", f"-I{here}/proto", f"-I{well_known}",
            f"--python_out={out}", f"--grpc_python_out={out}",
            f"{here}/proto/csi.proto"])
        if rc:
            sys.exit(rc)
        self.copy_file(os.path.join(here, "config.py"),
                       os.path.join(out, "config.py"))
        super().run()


if __name__ == "__main__":
    setup(
        name="rawstor-csi",
        version=get_config()["package_version"],
        description="Container Storage Interface driver for Rawstor",
        python_requires=">=3.9",
        license="LGPL-3.0-or-later",
        license_files=["COPYING"],
        packages=["rawstor_csi"],
        install_requires=["grpcio", "protobuf"],
        entry_points={
            "console_scripts": [
                "rawstor-csi-controller = rawstor_csi.main:controller_main",
                "rawstor-csi-node = rawstor_csi.main:node_main",
            ]},
        cmdclass={"build_py": BuildPy},
    )
