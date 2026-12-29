import os
import tempfile
import unittest
from unittest import mock

import grpc

from rawstor_csi import device, node
from rawstor_csi.proto import pb


Mode = pb.VolumeCapability.AccessMode


def capability(mode=Mode.SINGLE_NODE_READER_ONLY, *, block=True):
    fields = {"block": pb.VolumeCapability.BlockVolume()} if block else {
        "mount": pb.VolumeCapability.MountVolume(fs_type="ext4")}
    return pb.VolumeCapability(
        access_mode=Mode(mode=mode), **fields)


class TestReadOnly(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.stage = os.path.join(self.directory.name, "stage")
        self.target = os.path.join(self.directory.name, "target")
        self.context = mock.Mock()
        self.context.abort.side_effect = RuntimeError("aborted")
        self.service = node.Node(
            "node", insecure=True, vduse_args=("--queues", "2"))
        self.ro = "1\n"
        self.getro_status = 0
        self.mounted = set()
        self.run = self.patch(node, "_run", side_effect=self.host)
        self.attach = self.patch(device, "staged_attachment")
        self.attach.return_value.__enter__.return_value = "/dev/vda"
        self.patch(node, "_fstype", return_value="ext4")

    def patch(self, obj, name, **kwargs):
        patch = mock.patch.object(obj, name, **kwargs)
        result = patch.start()
        self.addCleanup(patch.stop)
        return result

    def host(self, *args):
        result = mock.Mock(returncode=0, stdout="", stderr="")
        if args[0] == "blockdev":
            self.assertEqual(args[1], "--getro")
            result.returncode = self.getro_status
            result.stdout = self.ro
        elif args[0] == "mountpoint":
            result.returncode = 0 if args[-1] in self.mounted else 1
        elif args[0] == "mount":
            self.mounted.add(args[-1])
        elif args[0] == "findmnt":
            result.stdout = "ro"
        else:
            self.fail(f"unexpected host command: {args}")
        return result

    def stage_volume(self, cap):
        return self.service.NodeStageVolume(pb.NodeStageVolumeRequest(
            volume_id="volume", staging_target_path=self.stage,
            volume_capability=cap), self.context)

    def publish(self, cap, *, readonly=False):
        return self.service.NodePublishVolume(pb.NodePublishVolumeRequest(
            volume_id="volume", staging_target_path=self.stage,
            target_path=self.target, volume_capability=cap,
            readonly=readonly), self.context)

    def assert_no_mount(self):
        self.assertFalse(any(
            call.args[0] == "mount" for call in self.run.call_args_list))

    def test_reader_stage_starts_readonly_backend_for_block_and_filesystem(self):
        for mode in (Mode.SINGLE_NODE_READER_ONLY, Mode.MULTI_NODE_READER_ONLY):
            for block in (True, False):
                with self.subTest(mode=mode, block=block):
                    self.stage_volume(capability(mode, block=block))
                    self.attach.assert_called_with(
                        "volume", insecure=True,
                        extra_args=["--queues", "2", "--readonly"])
                    self.run.assert_any_call("blockdev", "--getro", "/dev/vda")

    def test_writer_stage_preserves_backend_args(self):
        self.ro = "0\n"
        self.stage_volume(capability(Mode.SINGLE_NODE_WRITER))
        self.attach.assert_called_once_with(
            "volume", insecure=True, extra_args=["--queues", "2"])
        self.run.assert_any_call("blockdev", "--getro", "/dev/vda")

    def test_writer_stage_rejects_existing_readonly_backend(self):
        for block in (True, False):
            with self.subTest(block=block):
                with self.assertRaisesRegex(RuntimeError, "aborted"):
                    self.stage_volume(capability(Mode.SINGLE_NODE_WRITER,
                                                 block=block))
        self.assert_no_mount()

    def test_reader_stage_rejects_existing_writable_attachment(self):
        self.ro = "0\n"
        for block in (True, False):
            with self.subTest(block=block):
                with self.assertRaisesRegex(RuntimeError, "aborted"):
                    self.stage_volume(capability(block=block))
        self.assert_no_mount()
        self.context.abort.assert_called_with(
            grpc.StatusCode.INTERNAL, mock.ANY)

    def test_readonly_block_publish_rejects_writable_device(self):
        self.ro = "0\n"
        for cap, readonly in (
                (capability(), False),
                (capability(Mode.MULTI_NODE_READER_ONLY), False),
                (capability(Mode.SINGLE_NODE_WRITER), True)):
            with self.subTest(mode=cap.access_mode.mode, readonly=readonly):
                with self.assertRaisesRegex(RuntimeError, "aborted"):
                    self.publish(cap, readonly=readonly)
        self.assert_no_mount()
        self.assertFalse(os.path.exists(self.target))
        self.attach.assert_not_called()

    def test_unknown_device_readonly_state_fails_closed(self):
        for status, output in ((1, "1"), (0, ""), (0, "yes"), (0, "2")):
            with self.subTest(status=status, output=output):
                self.getro_status, self.ro = status, output
                with self.assertRaisesRegex(RuntimeError, "aborted"):
                    self.publish(capability())
                with self.assertRaisesRegex(RuntimeError, "aborted"):
                    self.stage_volume(capability())
        self.assert_no_mount()

    def test_readonly_block_publish_accepts_confirmed_readonly_device(self):
        for cap, readonly in (
                (capability(), False),
                (capability(Mode.SINGLE_NODE_WRITER), True)):
            with self.subTest(mode=cap.access_mode.mode, readonly=readonly):
                self.publish(cap, readonly=readonly)
        self.run.assert_any_call(
            "blockdev", "--getro", os.path.join(self.stage, node.BLOCK_FILE))
        self.run.assert_any_call("blockdev", "--getro", self.target)
        self.run.assert_any_call(
            "mount", "--bind", os.path.join(self.stage, node.BLOCK_FILE),
            self.target)

    def test_existing_readonly_mount_does_not_hide_writable_block_device(self):
        self.mounted.add(self.target)
        self.ro = "0\n"
        with self.assertRaisesRegex(RuntimeError, "aborted"):
            self.publish(capability())
        self.assert_no_mount()

    def test_existing_target_is_checked_not_only_staging_device(self):
        self.mounted.add(self.target)
        original_host = self.host

        def host(*args):
            result = original_host(*args)
            if args == ("blockdev", "--getro", self.target):
                result.stdout = "0\n"
            return result

        self.run.side_effect = host
        with self.assertRaisesRegex(RuntimeError, "aborted"):
            self.publish(capability())
        self.assert_no_mount()

    def test_writable_block_publish_does_not_require_readonly_device(self):
        self.ro = "0\n"
        self.publish(capability(Mode.SINGLE_NODE_WRITER))
        self.assertFalse(any(
            call.args[0] == "blockdev" for call in self.run.call_args_list))

    def test_readonly_filesystem_publish_still_remounts_without_device_flag(self):
        self.ro = "0\n"
        self.patch(node, "_read_only", return_value=False)
        self.publish(capability(Mode.SINGLE_NODE_WRITER, block=False),
                     readonly=True)
        self.run.assert_any_call(
            "mount", "-o", "remount,bind,ro", self.target)
        self.assertFalse(any(
            call.args[0] == "blockdev" for call in self.run.call_args_list))
