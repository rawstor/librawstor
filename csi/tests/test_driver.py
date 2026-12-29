import os
from types import SimpleNamespace
from unittest import TestCase, main as unittest_main, mock

import grpc

from rawstor_csi import main
from rawstor_csi.proto import pb, pb_grpc

from tests.test_validation import Backend


def mount_cap():
    return pb.VolumeCapability(
        mount=pb.VolumeCapability.MountVolume(),
        access_mode=pb.VolumeCapability.AccessMode(
            mode=pb.VolumeCapability.AccessMode.SINGLE_NODE_WRITER))


class TestPrivateRuntime(TestCase):
    def test_version_without_wheel_metadata(self):
        from rawstor_csi.config import package_version

        with mock.patch("importlib.metadata.version", side_effect=AssertionError):
            self.assertEqual(main.version(), package_version)
            self.assertNotEqual(main.version(), "unknown")

    def test_node_server_without_pyrawstor(self):
        with mock.patch.dict("sys.modules", {"rawstor": None}):
            server = main.node_server(main.parse_node([]))
            server.stop(None)


class TestDriver(TestCase):
    def setUp(self):
        self.backend = Backend()
        patch = mock.patch.dict("sys.modules", {"rawstor": SimpleNamespace(
            Target=self.backend.Target, FAILURE_DOMAINS=self.backend.domains)})
        patch.start()
        self.addCleanup(patch.stop)
        args = main.parse_controller([
            "--endpoint", "localhost:0", "--location", "mds://mds:7776"])
        self.server = main.controller_server(args)
        port = self.server.add_insecure_port("localhost:0")
        self.server.start()
        self.channel = grpc.insecure_channel(f"localhost:{port}")
        self.ctl = pb_grpc.ControllerStub(self.channel)
        self.addCleanup(self.server.stop, None)
        self.addCleanup(self.channel.close)

    def create(self, name="pvc-1", size=3 * (1 << 30), **kw):
        return self.ctl.CreateVolume(pb.CreateVolumeRequest(
            name=name, volume_capabilities=[mount_cap()],
            capacity_range=pb.CapacityRange(required_bytes=size), **kw))

    def test_insecure_controller_initializes_pyrawstor(self):
        args = main.parse_controller(["--insecure"])
        with mock.patch("rawstor.initialize", create=True) as initialize:
            server = main.controller_server(args)
            self.addCleanup(server.stop, None)
            initialize.assert_called_once_with(insecure=True)

    def test_secure_controller_keeps_pyrawstor_defaults(self):
        with mock.patch("rawstor.initialize", create=True) as initialize:
            server = main.controller_server(main.parse_controller([]))
            self.addCleanup(server.stop, None)
            initialize.assert_not_called()

    def test_plugin_info(self):
        info = pb_grpc.IdentityStub(self.channel).GetPluginInfo(
            pb.GetPluginInfoRequest())
        self.assertEqual(info.name, "csi.rawstor.io")

    def test_create_is_idempotent(self):
        a = self.create().volume
        b = self.create().volume
        self.assertEqual(a.volume_id, b.volume_id)
        self.assertTrue(a.volume_id.startswith("mds://mds:7776/"))
        self.assertEqual(a.capacity_bytes, 3 * (1 << 30))

    def test_unaligned_size_is_rejected(self):
        with self.assertRaises(grpc.RpcError) as caught:
            self.create(size=(1 << 30) + 1)
        self.assertEqual(caught.exception.code(), grpc.StatusCode.INVALID_ARGUMENT)
        self.assertEqual(self.backend.creates, [])

    def test_default_volume_has_a_chunk_size(self):
        vid = self.create().volume.volume_id
        self.assertEqual(self.backend.objects[vid].chunk_size, 1 << 30)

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
            self.create(size=5 * (1 << 30))
        self.assertEqual(e.exception.code(), grpc.StatusCode.ALREADY_EXISTS)

    def test_multi_node_writers_share_a_block_volume(self):
        mode = pb.VolumeCapability.AccessMode.MULTI_NODE_MULTI_WRITER
        cap = pb.VolumeCapability(
            block=pb.VolumeCapability.BlockVolume(),
            access_mode=pb.VolumeCapability.AccessMode(mode=mode))
        r = self.ctl.CreateVolume(pb.CreateVolumeRequest(
            name="x", volume_capabilities=[cap]))
        self.assertTrue(r.volume.volume_id)

    def test_multi_node_writers_on_a_file_system_are_refused(self):
        cap = mount_cap()
        cap.access_mode.mode = (
            pb.VolumeCapability.AccessMode.MULTI_NODE_MULTI_WRITER)
        with self.assertRaises(grpc.RpcError) as e:
            self.ctl.CreateVolume(pb.CreateVolumeRequest(
                name="x", volume_capabilities=[cap]))
        self.assertEqual(e.exception.code(), grpc.StatusCode.INVALID_ARGUMENT)

    def test_a_file_system_the_node_cannot_make_is_refused(self):
        cap = mount_cap()
        cap.mount.fs_type = "btrfs"
        with self.assertRaises(grpc.RpcError) as e:
            self.ctl.CreateVolume(pb.CreateVolumeRequest(
                name="x", volume_capabilities=[cap]))
        self.assertEqual(e.exception.code(), grpc.StatusCode.INVALID_ARGUMENT)

    def test_new_readonly_filesystems_are_rejected_before_allocation(self):
        for mode in (pb.VolumeCapability.AccessMode.SINGLE_NODE_READER_ONLY,
                     pb.VolumeCapability.AccessMode.MULTI_NODE_READER_ONLY):
            with self.subTest(mode=mode):
                cap = mount_cap()
                cap.access_mode.mode = mode
                with self.assertRaises(grpc.RpcError) as caught:
                    self.ctl.CreateVolume(pb.CreateVolumeRequest(
                        name="x", volume_capabilities=[cap]))
                self.assertEqual(caught.exception.code(),
                                 grpc.StatusCode.INVALID_ARGUMENT)
        self.assertEqual(self.backend.creates, [])

    def test_existing_filesystem_volume_accepts_reader_retry(self):
        volume = self.create(name="prepared").volume
        cap = mount_cap()
        cap.access_mode.mode = pb.VolumeCapability.AccessMode.MULTI_NODE_READER_ONLY
        response = self.ctl.CreateVolume(pb.CreateVolumeRequest(
            name="prepared", volume_capabilities=[cap],
            capacity_range=pb.CapacityRange(required_bytes=3 << 30)))
        self.assertEqual(response.volume, volume)
        confirmed = self.ctl.ValidateVolumeCapabilities(
            pb.ValidateVolumeCapabilitiesRequest(
                volume_id=volume.volume_id, volume_capabilities=[cap]))
        self.assertTrue(confirmed.HasField("confirmed"))
        self.assertEqual(len(self.backend.creates), 1)

    def test_new_readonly_raw_block_volume_is_supported(self):
        cap = pb.VolumeCapability(
            block=pb.VolumeCapability.BlockVolume(),
            access_mode=pb.VolumeCapability.AccessMode(
                mode=pb.VolumeCapability.AccessMode.MULTI_NODE_READER_ONLY))
        response = self.ctl.CreateVolume(pb.CreateVolumeRequest(
            name="readonly-block", volume_capabilities=[cap]))
        self.assertTrue(response.volume.volume_id)

    def test_delete_is_idempotent(self):
        vid = self.create().volume.volume_id
        for _ in range(2):
            self.ctl.DeleteVolume(pb.DeleteVolumeRequest(volume_id=vid))
        self.assertEqual(self.backend.objects, {})

    def test_expand(self):
        vid = self.create().volume.volume_id
        r = self.ctl.ControllerExpandVolume(pb.ControllerExpandVolumeRequest(
            volume_id=vid, capacity_range=pb.CapacityRange(
                required_bytes=5 * (1 << 30))))
        self.assertEqual(r.capacity_bytes, 5 * (1 << 30))
        self.assertEqual(self.backend.objects[vid].size, 5 * (1 << 30))

    def test_expand_missing(self):
        with self.assertRaises(grpc.RpcError) as e:
            self.ctl.ControllerExpandVolume(pb.ControllerExpandVolumeRequest(
                volume_id="mds://mds:7776/none",
                capacity_range=pb.CapacityRange(required_bytes=1 << 30)))
        self.assertEqual(e.exception.code(), grpc.StatusCode.NOT_FOUND)


class TestNodePublish(TestCase):
    """A read-only publish whose remount fails is not left writable."""

    def setUp(self):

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
        ctx = mock.Mock()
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


class TestNodeUnstage(TestCase):
    def test_filesystem_volume_keeps_a_user_file_named_device(self):
        import tempfile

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
                    mock.patch.object(device, "unstaged_attachment"):
                node.Node("n").NodeUnstageVolume(req, ctx)
            self.assertTrue(os.path.exists(d + "/device"))


class FakeHost:
    """The host's systemctl, systemd-run and vdpa, as far as attach and detach
    use them."""

    def __init__(self):
        self.calls = []
        self.state = "inactive"
        self.start_fails = False
        self.show_fails = False

    def __call__(self, *args, check=True):

        from rawstor_csi import device

        self.calls.append(args)
        r = mock.Mock(returncode=0, stdout="", stderr="")
        if args[0] == "systemctl" and args[1] == "show":
            if self.show_fails:
                r.returncode = 1
                r.stderr = "failed to connect to bus"
            r.stdout = self.state if "ActiveState" in args else "0"
        elif args[0] == "systemd-run":
            if self.start_fails:
                raise device.DeviceError("systemd-run failed: boom")
            self.state = "active"
        elif args[:2] == ("systemctl", "stop"):
            self.state = "inactive"
        return r

    def ran(self, name):
        return [c for c in self.calls if c[0] == name]


UID = "00000000-0000-0000-0000-000000000001"


class TestDevice(TestCase):
    def setUp(self):
        import tempfile

        from rawstor_csi import device

        self.device = device
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.host = FakeHost()
        for patch in (
                mock.patch.object(device, "STATE_DIR", self.dir.name),
                mock.patch.object(device, "_host", self.host),
                mock.patch.object(device, "_vdpa_dir", lambda v: self.dir.name),
                mock.patch.object(device, "_find_block", lambda v: "/dev/vda"),
                mock.patch.object(device, "ATTACH_TIMEOUT", 1.0)):
            patch.start()
            self.addCleanup(patch.stop)

    def owner(self):
        with open(f"{self.dir.name}/{UID}.owner") as f:
            return f.read()

    def test_attach_starts_a_unit_that_is_not_running(self):
        node = self.device.attach(f"mds://a:1/{UID}", insecure=True)
        self.assertEqual(node, "/dev/vda")
        run = self.host.ran("systemd-run")[0]
        self.assertIn(f"rawstor-vduse-{UID}", run)
        self.assertIn("Restart=always", run)
        self.assertIn("Type=notify", run)
        self.assertIn("NotifyAccess=main", run)
        self.assertIn("ReadWritePaths=/run/rawstor-vduse", run)
        self.assertEqual(run[-2:], ("--insecure", f"mds://a:1/{UID}"))
        self.assertEqual(self.owner(), f"mds://a:1/{UID}")

    def test_attach_does_not_start_a_unit_that_runs(self):

        self.host.state = "activating"
        with mock.patch.object(self.device, "_state", side_effect=["activating", "active"]):
            self.device.attach(f"mds://a:1/{UID}")
        self.assertEqual(self.host.ran("systemd-run"), [])

    def test_unit_gets_the_rawstor_settings_but_not_the_drivers(self):
        import os

        with mock.patch.dict(os.environ, {
                "RAWSTOR_TLS_CA": "/ca.pem", "RAWSTOR_CSI_STATE": "/x"}):
            self.device.attach(f"mds://a:1/{UID}")
        run = " ".join(self.host.ran("systemd-run")[0])
        self.assertIn("RAWSTOR_TLS_CA=/ca.pem", run)
        self.assertNotIn("RAWSTOR_CSI_STATE", run)

    def test_other_target_with_the_same_uuid_is_refused(self):
        self.device.attach(f"mds://a:1/{UID}")
        with self.assertRaises(self.device.DeviceError):
            self.device.attach(f"mds://b:1/{UID}")
        with self.assertRaises(self.device.DeviceError):
            self.device.detach(f"mds://b:1/{UID}")
        self.assertEqual(self.owner(), f"mds://a:1/{UID}")

    def test_owner_is_kept_while_the_backend_is_down(self):
        self.device.attach(f"mds://a:1/{UID}")
        self.host.state = "failed"
        with self.assertRaises(self.device.DeviceError):
            self.device.attach(f"mds://b:1/{UID}")

    def test_failed_start_keeps_owner_until_confirmed_detach(self):

        self.host.start_fails = True
        with mock.patch.object(
                self.device, "_vdpa_dir", lambda v: "/nonexistent"):
            with self.assertRaises(self.device.DeviceError):
                self.device.attach(f"mds://a:1/{UID}")
            self.assertEqual(self.owner(), f"mds://a:1/{UID}")
            # Systemd can restart the backend after the failed start call.
            self.host.state = "active"
            with self.assertRaises(self.device.DeviceError):
                self.device.attach(f"mds://b:1/{UID}")
            self.device.detach(f"mds://a:1/{UID}")
        self.assertFalse(os.path.exists(f"{self.dir.name}/{UID}.owner"))

    def test_detach_stops_the_unit_and_forgets_the_owner(self):
        import os

        self.device.attach(f"mds://a:1/{UID}")
        self.device.detach(f"mds://a:1/{UID}")
        self.assertEqual(self.host.state, "inactive")
        self.assertIn(("vdpa", "dev", "del", UID), self.host.calls)
        self.assertFalse(os.path.exists(f"{self.dir.name}/{UID}.owner"))

    def test_reload_signals_the_main_process(self):
        self.device.attach(f"mds://a:1/{UID}")
        self.device.reload(f"mds://a:1/{UID}")
        kill = self.host.ran("systemctl")[-1]
        self.assertIn("--signal=SIGHUP", kill)
        self.assertIn(f"rawstor-vduse-{UID}.service", kill)

    def test_attach_timeout_leaves_an_existing_device_alone(self):

        self.host.state = "activating"
        with mock.patch.object(self.device, "_state", lambda v: "activating"):
            with self.assertRaises(self.device.DeviceError):
                self.device.attach(f"mds://a:1/{UID}")
        self.assertEqual(self.host.state, "activating")
        self.assertEqual(self.host.ran("vdpa"), [])
        self.assertEqual(self.owner(), f"mds://a:1/{UID}")

    def test_attach_timeout_removes_a_device_it_started(self):
        import os

        gone = f"{self.dir.name}/gone"
        with mock.patch.object(self.device, "_find_block", lambda v: None), \
                mock.patch.object(self.device, "_vdpa_dir", lambda v: gone):
            with self.assertRaises(self.device.DeviceError):
                self.device.attach(f"mds://a:1/{UID}")
        self.assertEqual(self.host.state, "inactive")
        self.assertFalse(os.path.exists(f"{self.dir.name}/{UID}.owner"))

    def test_an_unanswered_query_keeps_the_owner(self):
        self.device.attach(f"mds://a:1/{UID}")
        self.host.show_fails = True
        with self.assertRaises(self.device.DeviceError):
            self.device.detach(f"mds://a:1/{UID}")
        self.assertEqual(self.owner(), f"mds://a:1/{UID}")
        with self.assertRaises(self.device.DeviceError):
            self.device.attach(f"mds://a:1/{UID}")
        self.assertEqual(len(self.host.ran("systemd-run")), 1)

    def test_detach_keeps_the_owner_if_the_unit_does_not_stop(self):

        self.device.attach(f"mds://a:1/{UID}")
        with mock.patch.object(self.device, "_state", lambda v: "active"):
            with self.assertRaises(self.device.DeviceError):
                self.device.detach(f"mds://a:1/{UID}")
        self.assertEqual(self.owner(), f"mds://a:1/{UID}")



class TestStage(TestCase):
    def test_a_blank_multi_node_reader_volume_is_not_formatted(self):
        import tempfile

        from rawstor_csi import device, node

        calls = []

        def run(*args):
            calls.append(args)
            r = mock.Mock(returncode=0, stdout="", stderr="")
            if args[0] == "mountpoint":
                r.returncode = 1
            elif args[0] == "blockdev":
                r.stdout = "1\n"
            return r

        cap = mount_cap()
        cap.access_mode.mode = pb.VolumeCapability.AccessMode.MULTI_NODE_READER_ONLY
        ctx = mock.Mock()
        ctx.abort.side_effect = RuntimeError("aborted")
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(node, "_run", run), \
                mock.patch.object(node, "_fstype", lambda n: ""), \
                mock.patch.object(device, "staged_attachment") as attachment:
            attachment.return_value.__enter__.return_value = "/dev/vda"
            req = pb.NodeStageVolumeRequest(
                volume_id="v", staging_target_path=d,
                volume_capability=cap)
            with self.assertRaises(RuntimeError):
                node.Node("n").NodeStageVolume(req, ctx)
        self.assertEqual([c for c in calls if c[0].startswith("mkfs")], [])


class TestFsProbe(TestCase):
    def probe(self, code, out="", blank=True):

        from rawstor_csi import node

        r = mock.Mock(returncode=code, stdout=out, stderr="boom")
        with mock.patch.object(node, "_run", lambda *a: r), \
                mock.patch.object(node, "_blank", lambda n: blank):
            return node._fstype("/dev/vda")

    def test_found(self):
        self.assertEqual(self.probe(0, "ext4\n"), "ext4")

    def test_nothing_on_the_device(self):
        self.assertEqual(self.probe(2), "")

    def test_exit_2_of_a_device_with_data_is_not_empty(self):
        with self.assertRaises(RuntimeError):
            self.probe(2, blank=False)

    def test_a_failed_probe_is_not_an_empty_device(self):
        with self.assertRaises(RuntimeError):
            self.probe(4)

    def test_an_unreadable_device_is_an_error(self):

        from rawstor_csi import node

        r = mock.Mock(returncode=2, stdout="", stderr="boom")
        with mock.patch.object(node, "_run", lambda *a: r), \
                mock.patch.object(node, "_blank", side_effect=OSError):
            with self.assertRaises(RuntimeError):
                node._fstype("/dev/vda")


if __name__ == "__main__":
    unittest_main()
