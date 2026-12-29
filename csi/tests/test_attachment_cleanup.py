import fcntl
import os
import tempfile
import unittest
from unittest import mock

from rawstor_csi import device


UID = "00000000-0000-0000-0000-000000000001"
VOLUME = f"mds://a:1/{UID}"
OTHER = f"mds://b:1/{UID}"


class TestAttachmentCleanup(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.vdpa = os.path.join(self.directory.name, "vdpa")
        self.owner = os.path.join(self.directory.name, UID + ".owner")
        self.state = "inactive"
        self.stop_state = "inactive"
        self.start_error = False
        self.delete_error = False
        self.calls = []
        self.query_states = []
        for patch in (
                mock.patch.object(device, "STATE_DIR", self.directory.name),
                mock.patch.object(device, "_vdpa_dir", return_value=self.vdpa),
                mock.patch.object(device, "_host", side_effect=self.host)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_unstage_holds_lock_before_unmount_and_through_detach(self):
        with device.staged_attachment(VOLUME):
            pass
        with device.unstaged_attachment(VOLUME):
            self.assert_locked()
            self.assert_owner()
            self.assertTrue(os.path.isdir(self.vdpa))
        self.assertFalse(os.path.isdir(self.vdpa))
        self.assertFalse(os.path.exists(self.owner))

    def test_failed_unmount_preserves_attachment(self):
        with device.staged_attachment(VOLUME):
            pass
        with self.assertRaisesRegex(RuntimeError, "unmount failed"):
            with device.unstaged_attachment(VOLUME):
                self.assert_locked()
                raise RuntimeError("unmount failed")
        self.assertTrue(os.path.isdir(self.vdpa))
        self.assert_owner()

    def assert_locked(self):
        path = os.path.join(self.directory.name, UID + ".lock")
        with open(path, "w") as lock:
            with self.assertRaises(BlockingIOError):
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def assert_owner(self, target=VOLUME):
        with open(self.owner) as owner:
            self.assertEqual(owner.read(), target)

    def make_device(self):
        block = os.path.join(self.vdpa, "virtio0", "block", "vda")
        os.makedirs(block, exist_ok=True)

    def host(self, *args, check=True):
        self.calls.append(args)
        result = mock.Mock(returncode=0, stdout="", stderr="")
        if args[:2] == ("systemctl", "show"):
            state = self.query_states.pop(0) if self.query_states else self.state
            result.returncode = int(state is None)
            result.stdout = state or ""
        elif args[0] == "systemd-run":
            self.state = "active"
            if self.start_error:
                raise device.DeviceError("start failed")
        elif args[:3] == ("vdpa", "dev", "add"):
            self.make_device()
        elif args[:3] == ("vdpa", "dev", "del"):
            self.assert_locked()
            self.assert_owner()
            if self.delete_error:
                raise device.DeviceError("delete failed")
            os.rmdir(os.path.join(self.vdpa, "virtio0", "block", "vda"))
            os.rmdir(os.path.join(self.vdpa, "virtio0", "block"))
            os.rmdir(os.path.join(self.vdpa, "virtio0"))
            os.rmdir(self.vdpa)
        elif args[:2] == ("systemctl", "stop"):
            self.assert_locked()
            self.assert_owner()
            self.state = self.stop_state
        else:
            self.fail(f"unexpected host command: {args}")
        return result

    def assert_no_cleanup(self):
        self.assertFalse(any(
            call[:3] == ("vdpa", "dev", "del")
            or call[:2] == ("systemctl", "stop") for call in self.calls))

    def fail_stage(self, **kwargs):
        with device.staged_attachment(VOLUME, **kwargs) as node:
            self.assertEqual(node, "/dev/vda")
            self.assert_locked()
            self.assert_owner()
            raise RuntimeError("stage failed")

    def test_success_keeps_attachment_and_releases_lock(self):
        with device.staged_attachment(
                VOLUME, insecure=True, extra_args=["--readonly"]) as node:
            self.assertEqual(node, "/dev/vda")
            self.assert_locked()
        self.assert_owner()
        self.assert_no_cleanup()
        self.assertTrue(os.path.isdir(self.vdpa))
        start = next(call for call in self.calls if call[0] == "systemd-run")
        self.assertEqual(start[-3:], ("--insecure", "--readonly", VOLUME))
        with open(os.path.join(self.directory.name, UID + ".lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_failed_new_reader_stage_allows_writable_retry(self):
        with self.assertRaisesRegex(RuntimeError, "stage failed"):
            self.fail_stage(extra_args=["--readonly"])
        self.assertFalse(os.path.exists(self.owner))
        self.assertFalse(os.path.isdir(self.vdpa))
        self.assertEqual(self.state, "inactive")
        with device.staged_attachment(VOLUME) as node:
            self.assertEqual(node, "/dev/vda")
        starts = [call for call in self.calls if call[0] == "systemd-run"]
        self.assertEqual(len(starts), 2)
        self.assertIn("--readonly", starts[0])
        self.assertNotIn("--readonly", starts[1])
        self.assert_owner()

    def test_failed_stage_never_stops_running_backend(self):
        for state in device.RUNNING:
            with self.subTest(state=state):
                self.state = "active"
                self.query_states = [state]
                with self.assertRaisesRegex(RuntimeError, "stage failed"):
                    self.fail_stage()
                self.assert_no_cleanup()
                self.assertFalse(any(
                    call[0] == "systemd-run" for call in self.calls))
                self.assert_owner()
                # Exercise the running-unit case without a preexisting device.
                os.rmdir(os.path.join(self.vdpa, "virtio0", "block", "vda"))
                os.rmdir(os.path.join(self.vdpa, "virtio0", "block"))
                os.rmdir(os.path.join(self.vdpa, "virtio0"))
                os.rmdir(self.vdpa)

    def test_failed_stage_never_removes_preexisting_device(self):
        self.make_device()
        with self.assertRaisesRegex(RuntimeError, "stage failed"):
            self.fail_stage()
        self.assert_no_cleanup()
        self.assertTrue(os.path.isdir(self.vdpa))
        self.assert_owner()

    def test_failed_stage_does_not_detach_successful_shared_attachment(self):
        with device.staged_attachment(VOLUME):
            pass
        with self.assertRaisesRegex(RuntimeError, "stage failed"):
            self.fail_stage(extra_args=["--readonly"])
        self.assert_no_cleanup()
        self.assertTrue(os.path.isdir(self.vdpa))
        self.assertEqual(len([
            call for call in self.calls if call[0] == "systemd-run"]), 1)

    def test_foreign_owner_is_rejected_without_host_changes(self):
        with device.staged_attachment(OTHER):
            pass
        calls = list(self.calls)
        with self.assertRaisesRegex(device.DeviceError, "attached from"):
            with device.staged_attachment(VOLUME):
                self.fail("foreign-owned attachment was exposed")
        self.assertEqual(self.calls, calls)
        self.assert_owner(OTHER)

    def test_unknown_initial_state_never_starts_or_detaches(self):
        self.query_states = [None]
        with self.assertRaisesRegex(device.DeviceError, "cannot query"):
            with device.staged_attachment(VOLUME):
                self.fail("unknown attachment was exposed")
        self.assert_no_cleanup()
        self.assertFalse(any(call[0] == "systemd-run" for call in self.calls))

    def test_failed_activation_keeps_owner_and_never_detaches(self):
        self.start_error = True
        with self.assertRaisesRegex(device.DeviceError, "start failed"):
            with device.staged_attachment(VOLUME):
                self.fail("failed activation was exposed")
        self.assert_owner()
        self.assert_no_cleanup()
        with self.assertRaisesRegex(device.DeviceError, "attached from"):
            with device.staged_attachment(OTHER):
                self.fail("foreign target reused a potentially restarting unit")

    def test_failed_cleanup_keeps_owner_if_device_delete_fails(self):
        self.delete_error = True
        with self.assertRaisesRegex(device.DeviceError, "delete failed") as error:
            self.fail_stage()
        self.assertIsInstance(error.exception.__context__, RuntimeError)
        self.assert_owner()
        self.assertEqual(self.state, "active")
        self.assertTrue(os.path.isdir(self.vdpa))

    def test_failed_cleanup_keeps_owner_until_stop_is_confirmed(self):
        for state in (*device.RUNNING, None):
            with self.subTest(state=state):
                self.stop_state = state
                self.state = "inactive"
                with self.assertRaisesRegex(device.DeviceError, "did not stop"):
                    self.fail_stage()
                self.assert_owner()
                with self.assertRaisesRegex(device.DeviceError, "attached from"):
                    with device.staged_attachment(OTHER):
                        self.fail("owner released before confirmed stop")

    def test_base_exception_also_rolls_back_new_attachment(self):
        with self.assertRaises(KeyboardInterrupt):
            with device.staged_attachment(VOLUME):
                raise KeyboardInterrupt()
        self.assertFalse(os.path.exists(self.owner))
        self.assertEqual(self.state, "inactive")
