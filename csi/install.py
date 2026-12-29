"""Install the two programs with independent, private copies of their modules."""

import argparse
import shutil
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="/")
    parser.add_argument("--prefix", default="/usr")
    parser.add_argument("--build-lib", default="build/lib")
    parser.add_argument("--libdir")
    parser.add_argument("--python", default="/usr/bin/python3")
    parser.add_argument("--component", choices=("controller", "node"))
    args = parser.parse_args()
    prefix = Path(args.root) / args.prefix.lstrip("/")
    libdir = Path(args.libdir) if args.libdir else Path(args.prefix) / "lib"
    for component in ([args.component] if args.component else ("controller", "node")):
        name = f"rawstor-csi-{component}"
        private = libdir / name
        destination = Path(args.root) / str(private).lstrip("/") / "rawstor_csi"
        shutil.copytree(Path(args.build_lib) / "rawstor_csi", destination,
                        dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        launcher = prefix / "bin" / name
        launcher.parent.mkdir(parents=True, exist_ok=True)
        launcher.write_text(
            f"#!{args.python}\n"
            "import sys\n"
            f"sys.path.insert(0, {str(private)!r})\n"
            f"from rawstor_csi.main import {component}_main\n"
            f"{component}_main()\n", encoding="utf-8")
        launcher.chmod(0o755)


if __name__ == "__main__":
    main()
