"""Attaching an object to the host as a block device over VDUSE: the
`rawstor-vduse` process serves it, `vdpa dev add` puts it on the vDPA bus and
the kernel's virtio-vdpa driver turns it into a `/dev/vdX` node."""

import contextlib
import fcntl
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
    """The start time of a running process, which tells a process from a
    later one that reuses its PID. A zombie is not running, though it has a
    start time until it is reaped."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        if fields[0] == "Z":
            return None
        return fields[19]
    except (OSError, IndexError):
        return None


def _record(vid):
    """(pid, start time, target) of the backend this driver started for the
    object's UUID, None if it started none."""
    try:
        with open(_pidfile(vid)) as f:
            pid, started, target = f.read().split(maxsplit=2)
        return int(pid), started, target
    except (OSError, ValueError):
        return None


def _check_owner(vid):
    """The device is named by the object UUID alone, so a target other than
    the one it was made for cannot use it, dead backend or not, until it is
    detached."""
    rec = _record(vid)
    if rec is not None and rec[2] != vid:
        raise DeviceError(f"{object_uuid(vid)} is attached from {rec[2]}")


def _read_pid(vid):
    """The PID of the live rawstor-vduse this driver started for the object,
    None if it is gone or the PID now belongs to another process."""
    _check_owner(vid)
    rec = _record(vid)
    if rec is None or _start_time(rec[0]) != rec[1]:
        return None
    return rec[0]


@contextlib.contextmanager
def _locked(vid):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(os.path.join(STATE_DIR, object_uuid(vid) + ".lock"), "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def _serving(vid):
    """Whether the backend holds the VDUSE device open and has its in-flight
    log mapped. Only the mapping shows the backend got past checking the log;
    a log file left by an earlier backend does not count, as only this
    process's own mappings are read. Whether the mapped log is the old one or
    a new one made because the old one was lost is not told."""
    pid = _read_pid(vid)
    if pid is None:
        return False
    uid = object_uuid(vid)
    device = "/dev/vduse/" + uid
    log = f"/dev/shm/rawstor-vduse-{uid}.inflight"
    opened = set()
    mapped = set()
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                opened.add(os.readlink(f"/proc/{pid}/fd/{fd}"))
            except OSError:
                pass
        with open(f"/proc/{pid}/maps") as f:
            for line in f:
                parts = line.split(maxsplit=5)
                if len(parts) == 6:
                    mapped.add(parts[5].strip().removesuffix(" (deleted)"))
    except OSError:
        return False
    # An open log descriptor is not enough: the backend opens the log before
    # it checks and maps it, and goes on without it if that fails.
    return device in opened and log in mapped


def _spawn(vid, insecure, extra_args):
    cmd = ["rawstor-vduse"]
    if insecure:
        cmd.append("--insecure")
    cmd += [*extra_args, vid]
    proc = subprocess.Popen(
        cmd, start_new_session=True, stdin=subprocess.DEVNULL)
    # Replaced whole: a crash leaves the old record, never an empty one, and
    # the owner of a device is not forgotten.
    tmp = _pidfile(vid) + ".new"
    with open(tmp, "w") as f:
        f.write(f"{proc.pid} {_start_time(proc.pid)} {vid}")
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, _pidfile(vid))


def attach(vid, *, insecure=False, extra_args=()):
    """The block device node of the object. A device left on the bus by a
    backend that died is served again by a new one."""
    with _locked(vid):
        return _attach(vid, insecure, extra_args)


def _attach(vid, insecure, extra_args):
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
    _detach(vid)
    raise DeviceError("the block device did not appear")


def detach(vid):
    with _locked(vid):
        _detach(vid)


def _detach(vid):
    _check_owner(vid)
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
    with _locked(vid):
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


def recover(insecure=False, extra_args=()):
    """Start a new backend for every device whose backend died while it was
    in use. The kernel gives up on a device whose backend does not come back
    within its message timeout (docs/vduse.md), so this runs often."""
    try:
        names = os.listdir(STATE_DIR)
    except OSError:
        return
    for name in names:
        if not name.endswith(".pid"):
            continue
        try:
            with open(os.path.join(STATE_DIR, name)) as f:
                target = f.read().split(maxsplit=2)[2]
        except (OSError, IndexError):
            continue
        try:
            with _locked(target):
                rec = _record(target)
                if (rec is not None and _start_time(rec[0]) != rec[1]
                        and os.path.isdir(_vdpa_dir(target))):
                    _spawn(target, insecure, extra_args)
        except (OSError, DeviceError):
            continue


def supervise(stop, insecure=False, extra_args=(), interval=2.0):
    """Run recover() every `interval` seconds until the event `stop` is set."""
    while not stop.wait(interval):
        recover(insecure, extra_args)
