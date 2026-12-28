"""The two CSI programs: `rawstor-csi-controller` on the control plane and
`rawstor-csi-node` on every host that mounts volumes. They are separate
tools because they need different things: the controller only reaches the
MDS, the node runs rawstor-vduse and mounts as root."""

import argparse
import os
import socket
from concurrent import futures

import grpc

from .controller import Controller
from .identity import Identity
from .node import Node
from .proto import pb_grpc


def version():
    """The version of the installed package, which is the one of the build."""
    from importlib import metadata

    try:
        return metadata.version("rawstor-csi")
    except metadata.PackageNotFoundError:
        return "unknown"


def _common(prog, desc, argv):
    p = argparse.ArgumentParser(prog=prog, description=desc)
    p.add_argument(
        "--endpoint", default="unix:///csi/csi.sock",
        help="gRPC endpoint, unix:///path")
    p.add_argument(
        "--insecure", action="store_true",
        help="no TLS towards rawstor; passed to rawstor-vduse")
    p.add_argument("-v", "--version", action="version", version=version())
    return p


def parse_controller(argv=None):
    p = _common(
        "rawstor-csi-controller", "Rawstor CSI controller", argv)
    p.add_argument(
        "--location", default=os.environ.get("RAWSTOR_LOCATION"),
        help="default location of new volumes")
    return p.parse_args(argv)


def parse_node(argv=None):
    p = _common("rawstor-csi-node", "Rawstor CSI node", argv)
    p.add_argument("--node-id", default=socket.gethostname())
    return p.parse_args(argv)


def _serve(prog, args, server):
    # The RPCs act on the host as root or on the storage and nothing
    # authenticates a caller, so the only transport is a Unix socket only the
    # orchestrator can reach.
    if not args.endpoint.startswith("unix://"):
        raise SystemExit(f"{prog}: the endpoint must be unix:///path")
    path = args.endpoint[len("unix://"):]
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    if os.path.exists(path):
        os.unlink(path)
    server.add_insecure_port(args.endpoint)
    os.chmod(path, 0o600)
    server.start()
    server.wait_for_termination()


def controller_server(args, store=None):
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pb_grpc.add_IdentityServicer_to_server(Identity(version()), server)
    if store is None:
        import rawstor

        if args.insecure:
            rawstor.initialize(insecure=True)
        from .store import Store

        store = Store()
    pb_grpc.add_ControllerServicer_to_server(
        Controller(store, args.location), server)
    return server


def node_server(args, node=None):
    node = node or Node(args.node_id, insecure=args.insecure)
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pb_grpc.add_IdentityServicer_to_server(Identity(version()), server)
    pb_grpc.add_NodeServicer_to_server(node, server)
    return server


def controller_main(argv=None):
    args = parse_controller(argv)
    _serve("rawstor-csi-controller", args, controller_server(args))


def node_main(argv=None):
    args = parse_node(argv)
    _serve("rawstor-csi-node", args, node_server(args))


if __name__ == "__main__":
    controller_main()
