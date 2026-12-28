import argparse
import os
import socket
from concurrent import futures

import grpc

from .controller import Controller
from .identity import Identity
from .node import Node
from .proto import pb_grpc

VERSION = "0.4.0"


def parse(argv=None):
    p = argparse.ArgumentParser(
        prog="rawstor-csi", description="Rawstor CSI driver")
    p.add_argument(
        "--endpoint", default="unix:///csi/csi.sock",
        help="gRPC endpoint, unix:///path")
    p.add_argument(
        "--mode", choices=("controller", "node", "all"), default="all",
        help="services to serve")
    p.add_argument("--node-id", default=socket.gethostname())
    p.add_argument(
        "--location", default=os.environ.get("RAWSTOR_LOCATION"),
        help="default location of new volumes")
    p.add_argument(
        "--insecure", action="store_true",
        help="no TLS towards rawstor; passed to rawstor-vduse")
    p.add_argument("-v", "--version", action="version", version=VERSION)
    return p.parse_args(argv)


def build_server(args, store=None):
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pb_grpc.add_IdentityServicer_to_server(Identity(VERSION), server)
    if args.mode in ("controller", "all"):
        if store is None:
            import rawstor

            if args.insecure:
                rawstor.initialize(insecure=True)
            from .store import Store

            store = Store()
        pb_grpc.add_ControllerServicer_to_server(
            Controller(store, args.location), server)
    if args.mode in ("node", "all"):
        pb_grpc.add_NodeServicer_to_server(
            Node(args.node_id, insecure=args.insecure), server)
    return server


def main(argv=None):
    args = parse(argv)
    # The RPCs act on the host as root and nothing authenticates a caller, so
    # the only transport is a Unix socket only the orchestrator can reach.
    if not args.endpoint.startswith("unix://"):
        raise SystemExit("rawstor-csi: the endpoint must be unix:///path")
    path = args.endpoint[len("unix://"):]
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    if os.path.exists(path):
        os.unlink(path)
    server = build_server(args)
    server.add_insecure_port(args.endpoint)
    os.chmod(path, 0o600)
    server.start()
    server.wait_for_termination()


if __name__ == "__main__":
    main()
