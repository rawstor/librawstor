import unittest

import grpc

from rawstor_csi import main
from rawstor_csi.proto import pb, pb_grpc


class FakeStore:
    def __init__(self):
        self.sizes = {}

    def size(self, vid):
        return self.sizes.get(vid)

    def create(self, vid, size, **spec):
        self.sizes[vid] = size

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

    def create(self, name="pvc-1", size=3 << 20, **kw):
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
        self.assertEqual(a.capacity_bytes, 3 << 20)

    def test_size_is_rounded_up(self):
        self.assertEqual(self.create(size=1).volume.capacity_bytes, 1 << 20)

    def test_create_with_another_size_conflicts(self):
        self.create()
        with self.assertRaises(grpc.RpcError) as e:
            self.create(size=5 << 20)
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
                required_bytes=8 << 20)))
        self.assertEqual(r.capacity_bytes, 8 << 20)
        self.assertEqual(self.store.sizes[vid], 8 << 20)

    def test_expand_missing(self):
        with self.assertRaises(grpc.RpcError) as e:
            self.ctl.ControllerExpandVolume(pb.ControllerExpandVolumeRequest(
                volume_id="mds://mds:7776/none",
                capacity_range=pb.CapacityRange(required_bytes=1 << 20)))
        self.assertEqual(e.exception.code(), grpc.StatusCode.NOT_FOUND)


if __name__ == "__main__":
    unittest.main()
