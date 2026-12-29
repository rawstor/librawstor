"""Attaching an object to the host as a block device over VDUSE.

The `rawstor-vduse` backend runs as a transient systemd unit of the host,
`rawstor-vduse-UUID.service`, started with `systemd-run`. It is not a child of
the driver: it outlives the driver and its pod, systemd restarts it, and its
journal is the host's. `vdpa dev add` puts the device on the vDPA bus and the
kernel's virtio-vdpa driver turns it into a `/dev/vdX` node.

In a container the host's tools are reached with nsenter into PID 1
(RAWSTOR_CSI_NSENTER=1), which needs the pod to be privileged with the host's
PID namespace."""

import contextlib
import fcntl
import glob
import os
import subprocess
import time

from .volume import object_uuid

STATE_DIR = os.environ.get("RAWSTOR_CSI_STATE", "/run/rawstor-csi")
ATTACH_TIMEOUT = 30.0
# Exit codes rawstor-vduse ends with when retrying cannot help (docs/vduse.md).
NO_RETRY = "66 77 78"
RUNNING = ("active", "activating", "reloading")


class DeviceError(Exception):
    pass


def _host(*args, check=True):
    """Run a command on the host."""
    prefix = []
    if os.environ.get("RAWSTOR_CSI_NSENTER") == "1":
        prefix = ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "-p", "--"]
    r = subprocess.run([*prefix, *args], capture_output=True, text=True)
    if check and r.returncode:
        raise DeviceError(f"{args[0]} failed: {r.stderr.strip()}")
    return r


def _unit(vid):
    return f"rawstor-vduse-{object_uuid(vid)}"


def _owner_file(vid):
    return os.path.join(STATE_DIR, object_uuid(vid) + ".owner")


def _vdpa_dir(vid):
    return f"/sys/bus/vdpa/devices/{object_uuid(vid)}"


def _find_block(vid):
    nodes = glob.glob(_vdpa_dir(vid) + "/virtio*/block/*")
    return "/dev/" + os.path.basename(nodes[0]) if nodes else None


def _show(vid, prop):
    """The property of the unit, None if systemd cannot be asked."""
    r = _host("systemctl", "show", "-p", prop, "--value",
              _unit(vid) + ".service", check=False)
    if r.returncode:
        return None
    return r.stdout.strip()


def _state(vid):
    """The ActiveState of the unit, None if it cannot be asked. A query that
    failed is not a unit that is not there: the owner is kept on it."""
    return _show(vid, "ActiveState")


def _owner(vid):
    """The target the device of the object UUID was attached for, None if
    there is none."""
    try:
        with open(_owner_file(vid)) as f:
            return f.read().strip() or None
    except OSError:
        return None


def _check_owner(vid):
    """The device is named by the object UUID alone, so a target other than
    the one it was made for cannot use it until it is detached."""
    owner = _owner(vid)
    if owner is not None and owner != vid:
        raise DeviceError(f"{object_uuid(vid)} is attached from {owner}")


def _set_owner(vid):
    # Replaced whole: a crash leaves the old record, never an empty one.
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = _owner_file(vid) + ".new"
    with open(tmp, "w") as f:
        f.write(vid)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, _owner_file(vid))


def _forget(vid):
    try:
        os.unlink(_owner_file(vid))
    except FileNotFoundError:
        # Teardown is idempotent: an absent owner record is already forgotten.
        pass


@contextlib.contextmanager
def _locked(vid):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(os.path.join(STATE_DIR, object_uuid(vid) + ".lock"), "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def _start(vid, insecure, extra_args):
    cmd = [
        "systemd-run", "--quiet", "--collect", "--unit", _unit(vid),
        "--description", f"rawstor-vduse for {vid}",
        "-p", "Type=notify", "-p", "NotifyAccess=main",
        "-p", f"TimeoutStartSec={int(ATTACH_TIMEOUT)}",
        "-p", "Restart=always", "-p", "RestartSec=2",
        "-p", f"RestartPreventExitStatus={NO_RETRY}",
        "-p", "User=rawstor", "-p", "Group=rawstor",
        "-p", "LimitMEMLOCK=infinity", "-p", "LimitNOFILE=65536",
        "-p", "NoNewPrivileges=yes", "-p", "ProtectSystem=strict",
        "-p", "ProtectHome=yes", "-p", "ReadWritePaths=/run/rawstor-vduse",
    ]
    # The TLS settings and the tuning knobs of this process are the backend's.
    for key, value in os.environ.items():
        if key.startswith("RAWSTOR_") and not key.startswith("RAWSTOR_CSI_"):
            cmd += ["--setenv", f"{key}={value}"]
    cmd.append("/usr/bin/rawstor-vduse")
    if insecure:
        cmd.append("--insecure")
    cmd += [*extra_args, vid]
    _host(*cmd)


def attach(vid, *, insecure=False, extra_args=()):
    """The block device node of the object. A backend that is not running is
    started as a unit; one that is, even if it is being restarted, is not."""
    with _locked(vid):
        return _attach(vid, insecure, extra_args)


@contextlib.contextmanager
def staged_attachment(vid, *, insecure=False, extra_args=()):
    """Keep an attachment locked through staging, rolling back a failed stage.

    A running backend or an existing vDPA device may serve other staging paths
    and is never detached on failure. Activation failures retain ownership:
    systemd may still restart the backend after the start command fails.
    """
    with _locked(vid):
        _check_owner(vid)
        state = _state(vid)
        if state is None:
            raise DeviceError(f"cannot query {_unit(vid)}.service")
        reused = state in RUNNING or os.path.isdir(_vdpa_dir(vid))
        node = _attach(vid, insecure, extra_args, state=state)
        try:
            yield node
        except BaseException:
            if not reused:
                _detach(vid)
            raise


def _attach(vid, insecure, extra_args, *, state=None):
    _check_owner(vid)
    _set_owner(vid)
    started = False
    if state is None:
        state = _state(vid)
    if state is None:
        raise DeviceError(f"cannot query {_unit(vid)}.service")
    if state not in RUNNING:
        # Keep ownership even if activation fails: Restart=always may still
        # bring this target's backend up. Only confirmed detach releases it.
        _start(vid, insecure, extra_args)
        started = True
    deadline = time.monotonic() + ATTACH_TIMEOUT
    added = os.path.isdir(_vdpa_dir(vid))
    while time.monotonic() < deadline:
        if not added:
            try:
                _host("vdpa", "dev", "add", "name", object_uuid(vid),
                      "mgmtdev", "vduse")
                added = True
            except DeviceError:
                # rawstor-vduse has not created its device yet.
                pass
        # Type=notify becomes active only after backend recovery and setup.
        node = _find_block(vid)
        if node and _state(vid) == "active":
            return node
        time.sleep(0.2)
    if started and not os.path.isdir(_vdpa_dir(vid)):
        # Nothing was attached before this call, so nothing is lost.
        _detach(vid)
    # A device that was there is not taken away: a retry finds it again, and
    # a mount on it may still be in use.
    raise DeviceError("the block device did not appear")


@contextlib.contextmanager
def unstaged_attachment(vid):
    """Serialize unmount and teardown with staging the same volume."""
    with _locked(vid):
        _check_owner(vid)
        yield
        _detach(vid)


def detach(vid):
    with _locked(vid):
        _detach(vid)


def _detach(vid):
    _check_owner(vid)
    if os.path.isdir(_vdpa_dir(vid)):
        _host("vdpa", "dev", "del", object_uuid(vid))
    # A unit that is not there is already stopped; one that stays up keeps the
    # device's owner, so no other target gets a device its backend still serves.
    _host("systemctl", "stop", _unit(vid) + ".service", check=False)
    state = _state(vid)
    if state is None or state in RUNNING:
        raise DeviceError(f"{_unit(vid)} did not stop")
    _forget(vid)


def reload(vid):
    """Make rawstor-vduse read the size of the object again."""
    with _locked(vid):
        _check_owner(vid)
        _host("systemctl", "kill", "--signal=SIGHUP", "--kill-whom=main",
              _unit(vid) + ".service", check=False)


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
            # Sysfs can be temporarily unavailable during resize; retry until timeout.
            pass
        if time.monotonic() >= deadline:
            raise DeviceError("the block device did not grow")
        time.sleep(0.2)


def block_node(vid):
    return _find_block(vid)
