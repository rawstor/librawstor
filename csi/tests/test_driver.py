import os
import unittest

import grpc

from rawstor_csi import main
from rawstor_csi.proto import pb, pb_grpc


class FakeStore:
    def __init__(self):
        self.sizes = {}
        self.specs = {}

    def info(self, vid):
        if vid not in self.sizes:
            return None
        return self.sizes[vid], 1 << 20

    def create(self, vid, size, **spec):
        self.sizes[vid] = size
        self.specs[vid] = spec

    def resize(self, vid, size):
        self.sizes[vid] = size

    def remove(self, vid):
        self.sizes.pop(vid, None)


def mount_cap():
    return pb.VolumeCapability(
        mount=pb.VolumeCapability.MountVolume(),
        access_mode=pb.VolumeCapability.AccessMode(
            mode=pb.VolumeCapability.AccessMode.SINGLE_NODE_WRITER))


class TestDriver(unittest.TestCase):
    def setUp(self):
        self.store = FakeStore()
        args = main.parse(["--endpoint", "localhost:0",
                           "--location", "mds://mds:7776"])
        self.server = main.build_server(args, self.store)
        port = self.server.add_insecure_port("localhost:0")
        self.server.start()
        self.channel = grpc.insecure_channel(f"localhost:{port}")
        self.ctl = pb_grpc.ControllerStub(self.channel)
        self.addCleanup(self.server.stop, None)
        self.addCleanup(self.channel.close)

    def create(self, name="pvc-1", size=3 * (16 << 20), **kw):
        return self.ctl.CreateVolume(pb.CreateVolumeRequest(
            name=name, volume_capabilities=[mount_cap()],
            capacity_range=pb.CapacityRange(required_bytes=size), **kw))

    def test_plugin_info(self):
        info = pb_grpc.IdentityStub(self.channel).GetPluginInfo(
            pb.GetPluginInfoRequest())
        self.assertEqual(info.name, "csi.rawstor.io")

    def test_create_is_idempotent(self):
        a = self.create().volume
        b = self.create().volume
        self.assertEqual(a.volume_id, b.volume_id)
        self.assertTrue(a.volume_id.startswith("mds://mds:7776/"))
        self.assertEqual(a.capacity_bytes, 3 * (16 << 20))

    def test_size_is_rounded_up_to_the_chunk(self):
        self.assertEqual(self.create(size=1).volume.capacity_bytes, 16 << 20)

    def test_default_volume_has_a_chunk_size(self):
        vid = self.create().volume.volume_id
        self.assertEqual(self.store.specs[vid]["chunk_size"], 16 << 20)

    def test_content_source_is_refused(self):
        with self.assertRaises(grpc.RpcError) as e:
            self.ctl.CreateVolume(pb.CreateVolumeRequest(
                name="x", volume_capabilities=[mount_cap()],
                volume_content_source=pb.VolumeContentSource(
                    snapshot=pb.VolumeContentSource.SnapshotSource(
                        snapshot_id="s"))))
        self.assertEqual(e.exception.code(), grpc.StatusCode.INVALID_ARGUMENT)

    def test_create_with_another_size_conflicts(self):
        self.create()
        with self.assertRaises(grpc.RpcError) as e:
            self.create(size=5 * (16 << 20))
        self.assertEqual(e.exception.code(), grpc.StatusCode.ALREADY_EXISTS)

    def test_multi_node_is_refused(self):
        cap = mount_cap()
        cap.access_mode.mode = pb.VolumeCapability.AccessMode.MULTI_NODE_MULTI_WRITER
        with self.assertRaises(grpc.RpcError) as e:
            self.ctl.CreateVolume(pb.CreateVolumeRequest(
                name="x", volume_capabilities=[cap]))
        self.assertEqual(e.exception.code(), grpc.StatusCode.INVALID_ARGUMENT)

    def test_delete_is_idempotent(self):
        vid = self.create().volume.volume_id
        for _ in range(2):
            self.ctl.DeleteVolume(pb.DeleteVolumeRequest(volume_id=vid))
        self.assertEqual(self.store.sizes, {})

    def test_expand(self):
        vid = self.create().volume.volume_id
        r = self.ctl.ControllerExpandVolume(pb.ControllerExpandVolumeRequest(
            volume_id=vid, capacity_range=pb.CapacityRange(
                required_bytes=5 * (16 << 20))))
        self.assertEqual(r.capacity_bytes, 5 * (16 << 20))
        self.assertEqual(self.store.sizes[vid], 5 * (16 << 20))

    def test_expand_missing(self):
        with self.assertRaises(grpc.RpcError) as e:
            self.ctl.ControllerExpandVolume(pb.ControllerExpandVolumeRequest(
                volume_id="mds://mds:7776/none",
                capacity_range=pb.CapacityRange(required_bytes=1 << 20)))
        self.assertEqual(e.exception.code(), grpc.StatusCode.NOT_FOUND)


class TestNodePublish(unittest.TestCase):
    """A read-only publish whose remount fails is not left writable."""

    def setUp(self):
        from unittest import mock

        from rawstor_csi import node

        self.node = node
        self.calls = []
        self.mounted = False
        self.remount_fails = True

        def run(*args):
            self.calls.append(args)
            r = mock.Mock(returncode=0, stdout="", stderr="")
            if args[0] == "mount" and "remount,bind,ro" in args:
                if self.remount_fails:
                    r.returncode = 1
                    r.stderr = "busy"
                else:
                    self.ro = True
            elif args[0] == "mount":
                self.mounted = True
            elif args[0] == "umount":
                self.mounted = False
            elif args[0] == "mountpoint":
                r.returncode = 0 if self.mounted else 1
            elif args[0] == "findmnt":
                r.stdout = "ro" if getattr(self, "ro", False) else "rw"
            return r

        patch = mock.patch.object(node, "_run", run)
        patch.start()
        self.addCleanup(patch.stop)

    def publish(self, target):
        ctx = unittest.mock.Mock()
        ctx.abort.side_effect = RuntimeError("aborted")
        req = pb.NodePublishVolumeRequest(
            volume_id="v", staging_target_path="/stage", target_path=target,
            readonly=True, volume_capability=mount_cap())
        return self.node.Node("n").NodePublishVolume(req, ctx)

    def test_failed_remount_unmounts(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RuntimeError):
                self.publish(d + "/t")
            self.assertFalse(self.mounted)
            self.remount_fails = False
            self.publish(d + "/t")
            self.assertTrue(self.mounted)
            self.assertTrue(self.ro)


class TestNodeUnstage(unittest.TestCase):
    def test_filesystem_volume_keeps_a_user_file_named_device(self):
        import tempfile
        from unittest import mock

        from rawstor_csi import device, node

        with tempfile.TemporaryDirectory() as d:
            open(d + "/device", "w").close()

            def run(*args):
                return mock.Mock(returncode=0, stdout="", stderr="")

            ctx = mock.Mock()
            ctx.abort.side_effect = RuntimeError("aborted")
            req = pb.NodeUnstageVolumeRequest(
                volume_id="v", staging_target_path=d)
            with mock.patch.object(node, "_run", run), \
                    mock.patch.object(device, "detach"):
                node.Node("n").NodeUnstageVolume(req, ctx)
            self.assertTrue(os.path.exists(d + "/device"))


class TestDevice(unittest.TestCase):
    def test_other_target_with_the_same_uuid_is_refused(self):
        import tempfile
        from unittest import mock

        from rawstor_csi import device

        uid = "00000000-0000-0000-0000-000000000001"
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(device, "STATE_DIR", d), \
                mock.patch.object(device, "_start_time", lambda pid: "7"):
            with open(f"{d}/{uid}.pid", "w") as f:
                f.write(f"1 7 mds://a:1/{uid}")
            self.assertEqual(device._read_pid(f"mds://a:1/{uid}"), 1)
            with self.assertRaises(device.DeviceError):
                device._read_pid(f"mds://b:1/{uid}")

    def test_dead_backend_keeps_its_owner(self):
        import tempfile
        from unittest import mock

        from rawstor_csi import device

        uid = "00000000-0000-0000-0000-000000000001"
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(device, "STATE_DIR", d), \
                mock.patch.object(device, "_start_time", lambda pid: None):
            with open(f"{d}/{uid}.pid", "w") as f:
                f.write(f"1 7 mds://a:1/{uid}")
            self.assertIsNone(device._read_pid(f"mds://a:1/{uid}"))
            with self.assertRaises(device.DeviceError):
                device.attach(f"mds://b:1/{uid}")
            with self.assertRaises(device.DeviceError):
                device.detach(f"mds://b:1/{uid}")


if __name__ == "__main__":
    unittest.main()
