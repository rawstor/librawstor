import stat
import unittest
from unittest import mock

from rawstor_csi import device, node
from rawstor_csi.proto import pb


class TestNodeExpand(unittest.TestCase):
    def expand(self, *, mode=stat.S_IFBLK, block_node="/dev/vda",
               source=None):
        context = mock.Mock()
        context.abort.side_effect = RuntimeError("aborted")
        request = pb.NodeExpandVolumeRequest(
            volume_id="volume", volume_path="/published",
            capacity_range=pb.CapacityRange(required_bytes=4 << 20))
        with mock.patch.object(device, "reload"), \
                mock.patch.object(device, "block_node", return_value=block_node), \
                mock.patch.object(device, "wait_size") as wait, \
                mock.patch.object(node.os, "stat", return_value=mock.Mock(st_mode=mode)), \
                mock.patch.object(node, "_source", return_value=source), \
                mock.patch.object(node, "_fstype", return_value="ext4") as probe, \
                mock.patch.object(node, "_run", return_value=mock.Mock(returncode=0)) as run:
            response = node.Node("node").NodeExpandVolume(request, context)
        return response, wait, probe, run

    def test_omitted_capability_on_raw_block_skips_filesystem_probe(self):
        response, wait, probe, run = self.expand()
        self.assertEqual(response.capacity_bytes, 4 << 20)
        wait.assert_called_once_with("/dev/vda", 4 << 20)
        probe.assert_not_called()
        run.assert_not_called()

    def test_missing_block_device_is_not_success(self):
        with self.assertRaisesRegex(RuntimeError, "aborted"):
            self.expand(block_node=None)

    def test_missing_mount_source_is_not_success(self):
        with self.assertRaisesRegex(RuntimeError, "aborted"):
            self.expand(mode=stat.S_IFDIR)

    def test_omitted_capability_on_filesystem_still_grows(self):
        _, _, probe, run = self.expand(mode=stat.S_IFDIR, source="/dev/vda")
        probe.assert_called_once_with("/dev/vda")
        run.assert_called_once_with("resize2fs", "/dev/vda")
