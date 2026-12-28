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


def _start_time(pid):
    """The start time of a process, which tells a process from a later one
    that reuses its PID."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def _read_pid(vid):
    """The PID of the rawstor-vduse this driver started, None if it is gone
    or the PID now belongs to another process."""
    try:
        with open(_pidfile(vid)) as f:
            pid, started, target = f.read().split(maxsplit=2)
        pid = int(pid)
    except (OSError, ValueError):
        return None
    if _start_time(pid) != started:
        return None
    if target != vid:
        # The device is named by the object UUID alone, so another target
        # with the same UUID cannot be attached beside it.
        raise DeviceError(f"{object_uuid(vid)} is attached from {target}")
    return pid


def _serving(vid):
    """Whether the backend holds the VDUSE device open, which it does once it
    has created or taken over the device."""
    pid = _read_pid(vid)
    if pid is None:
        return False
    # The in-flight log is made once the device is set up.
    if not os.path.exists(
            f"/dev/shm/rawstor-vduse-{object_uuid(vid)}.inflight"):
        return False
    want = "/dev/vduse/" + object_uuid(vid)
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                if os.readlink(f"/proc/{pid}/fd/{fd}") == want:
                    return True
            except OSError:
                pass
    except OSError:
        pass
    return False


def _spawn(vid, insecure, extra_args):
    cmd = ["rawstor-vduse"]
    if insecure:
        cmd.append("--insecure")
    cmd += [*extra_args, vid]
    proc = subprocess.Popen(
        cmd, start_new_session=True, stdin=subprocess.DEVNULL)
    with open(_pidfile(vid), "w") as f:
        f.write(f"{proc.pid} {_start_time(proc.pid)} {vid}")


def attach(vid, *, insecure=False, extra_args=()):
    """The block device node of the object. A device left on the bus by a
    backend that died is served again by a new one."""
    os.makedirs(STATE_DIR, exist_ok=True)
    if _read_pid(vid) is None:
        _spawn(vid, insecure, extra_args)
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
        # A device left on the bus by a dead backend is there before the new
        # one serves it, so it is only handed out once the backend holds it.
        node = _find_block(vid)
        if node and _serving(vid):
            return node
        time.sleep(0.2)
    detach(vid)
    raise DeviceError("the block device did not appear")


def detach(vid):
    if os.path.isdir(_vdpa_dir(vid)):
        _run("vdpa", "dev", "del", object_uuid(vid))
    pid = _read_pid(vid)
    if pid is not None:
        os.kill(pid, signal.SIGTERM)
    try:
        os.unlink(_pidfile(vid))
    except FileNotFoundError:
        pass


def reload(vid):
    """Make rawstor-vduse read the size of the object again."""
    pid = _read_pid(vid)
    if pid is not None:
        os.kill(pid, signal.SIGHUP)


def wait_size(node, size, timeout=ATTACH_TIMEOUT):
    """Wait until the block device is at least `size` bytes."""
    path = f"/sys/class/block/{os.path.basename(node)}/size"
    deadline = time.monotonic() + timeout
    while True:
        try:
            with open(path) as f:
                if int(f.read()) * 512 >= size:
                    return
        except (OSError, ValueError):
            pass
        if time.monotonic() >= deadline:
            raise DeviceError("the block device did not grow")
        time.sleep(0.2)


def block_node(vid):
    return _find_block(vid)
