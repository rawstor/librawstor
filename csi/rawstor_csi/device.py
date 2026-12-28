"""Attaching an object to the host as a block device over VDUSE: the
`rawstor-vduse` process serves it, `vdpa dev add` puts it on the vDPA bus and
the kernel's virtio-vdpa driver turns it into a `/dev/vdX` node."""

import glob
import os
import signal
import subprocess
import time

from .store import object_uuid

STATE_DIR = os.environ.get("RAWSTOR_CSI_STATE", "/run/rawstor-csi")
ATTACH_TIMEOUT = 30.0


class DeviceError(Exception):
    pass


def _pidfile(vid):
    return os.path.join(STATE_DIR, object_uuid(vid) + ".pid")


def _vdpa_dir(vid):
    return f"/sys/bus/vdpa/devices/{object_uuid(vid)}"


def _find_block(vid):
    nodes = glob.glob(_vdpa_dir(vid) + "/virtio*/block/*")
    return "/dev/" + os.path.basename(nodes[0]) if nodes else None


def _run(*args):
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode:
        raise DeviceError(f"{args[0]} failed: {r.stderr.strip()}")


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _read_pid(vid):
    try:
        with open(_pidfile(vid)) as f:
            return int(f.read())
    except (OSError, ValueError):
        return None


def attach(vid, *, insecure=False, extra_args=()):
    """The block device node of the object, attaching it first if needed."""
    node = _find_block(vid)
    if node:
        return node
    os.makedirs(STATE_DIR, exist_ok=True)
    pid = _read_pid(vid)
    if pid is None or not _alive(pid):
        cmd = ["rawstor-vduse"]
        if insecure:
            cmd.append("--insecure")
        cmd += [*extra_args, vid]
        proc = subprocess.Popen(
            cmd, start_new_session=True, stdin=subprocess.DEVNULL)
        with open(_pidfile(vid), "w") as f:
            f.write(str(proc.pid))
    deadline = time.monotonic() + ATTACH_TIMEOUT
    added = os.path.isdir(_vdpa_dir(vid))
    while time.monotonic() < deadline:
        if not added:
            try:
                _run("vdpa", "dev", "add", "name", object_uuid(vid),
                     "mgmtdev", "vduse")
                added = True
            except DeviceError:
                # rawstor-vduse has not created its device yet.
                pass
        node = _find_block(vid)
        if node:
            return node
        time.sleep(0.2)
    detach(vid)
    raise DeviceError("the block device did not appear")


def detach(vid):
    if os.path.isdir(_vdpa_dir(vid)):
        _run("vdpa", "dev", "del", object_uuid(vid))
    pid = _read_pid(vid)
    if pid is not None and _alive(pid):
        os.kill(pid, signal.SIGTERM)
    try:
        os.unlink(_pidfile(vid))
    except FileNotFoundError:
        pass


def reload(vid):
    """Make rawstor-vduse read the size of the object again."""
    pid = _read_pid(vid)
    if pid is not None and _alive(pid):
        os.kill(pid, signal.SIGHUP)
