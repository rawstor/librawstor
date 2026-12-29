import errno
from types import SimpleNamespace
from unittest import TestCase, main as unittest_main, mock

import grpc

from rawstor_csi.controller import Controller
from rawstor_csi.proto import pb
from rawstor_csi.volume import ALIGN


class Abort(Exception):
    def __init__(self, code, details):
        self.code = code
        super().__init__(details)


def block_cap():
    return pb.VolumeCapability(
        block=pb.VolumeCapability.BlockVolume(),
        access_mode=pb.VolumeCapability.AccessMode(
            mode=pb.VolumeCapability.AccessMode.SINGLE_NODE_WRITER))


class Backend:
    """The pyrawstor Target interface, with numeric ObjectSpec domains."""

    domains = {"ost": 1, "server": 2, "rack": 3, "row": 4, "dc": 5}

    def __init__(self):
        self.objects = {}
        self.creates = []
        self.resizes = []
        self.lookups = []
        self.error = None

    def Target(self, vid):
        backend = self

        class Target:
            def spec(self):
                backend.lookups.append(vid)
                if backend.error:
                    raise backend.error
                if vid not in backend.objects:
                    raise FileNotFoundError(errno.ENOENT, "no such object")
                return backend.objects[vid]

            def create(self, size, width, chunk_size, stripe_width=0,
                       failure_domain=0):
                backend.creates.append((vid, size, dict(
                    width=width, chunk_size=chunk_size,
                    stripe_width=stripe_width, failure_domain=failure_domain)))
                backend.objects[vid] = SimpleNamespace(
                    size=size, width=width, chunk_size=chunk_size,
                    stripe_width=stripe_width,
                    failure_domain=backend.domains.get(failure_domain,
                                                       failure_domain))

            def resize(self, size):
                if backend.error:
                    raise backend.error
                backend.resizes.append((vid, size))
                backend.objects[vid].size = size

            def remove(self):
                if backend.error:
                    raise backend.error
                if vid not in backend.objects:
                    raise FileNotFoundError(errno.ENOENT, "no such object")
                del backend.objects[vid]

        return Target()


class TestValidation(TestCase):
    def setUp(self):
        self.backend = Backend()
        rawstor = SimpleNamespace(Target=self.backend.Target,
                                  FAILURE_DOMAINS=self.backend.domains)
        patch = mock.patch.dict("sys.modules", {"rawstor": rawstor})
        patch.start()
        self.addCleanup(patch.stop)
        self.controller = Controller("mds://mds:7776")
        self.context = mock.Mock()

        def abort(code, details):
            raise Abort(code, details)

        self.context.abort.side_effect = abort

    def create(self, parameters=None, required=8 * ALIGN, limit=0):
        return self.controller.CreateVolume(pb.CreateVolumeRequest(
            name="pvc-validation", volume_capabilities=[block_cap()],
            parameters=parameters or {},
            capacity_range=pb.CapacityRange(
                required_bytes=required, limit_bytes=limit)),
            self.context).volume

    def validate(self, vid, capabilities=None):
        return self.controller.ValidateVolumeCapabilities(
            pb.ValidateVolumeCapabilitiesRequest(
                volume_id=vid,
                volume_capabilities=([block_cap()] if capabilities is None
                                     else capabilities),
                volume_context={"context": "value"},
                parameters={"width": "1"}), self.context)

    def assert_aborts(self, code, call, *args, **kwargs):
        with self.assertRaises(Abort) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_create_preserves_backend_placement(self):
        volume = self.create({"width": "3", "chunk_size": str(ALIGN),
                              "stripe_width": "2", "failure_domain": "rack"})
        spec = self.backend.objects[volume.volume_id]
        self.assertEqual(spec.size, 8 * ALIGN)
        self.assertEqual(spec.width, 3)
        self.assertEqual(spec.chunk_size, ALIGN)
        self.assertEqual(spec.stripe_width, 2)
        self.assertEqual(spec.failure_domain, 3)

    def test_retry_and_validate_match_all_named_failure_domains(self):
        for domain, value in self.backend.domains.items():
            with self.subTest(domain=domain):
                self.backend.objects.clear()
                volume = self.create({"failure_domain": domain})
                self.assertEqual(self.backend.objects[volume.volume_id].failure_domain,
                                 value)
                self.assertEqual(self.create({"failure_domain": domain}), volume)
                response = self.controller.ValidateVolumeCapabilities(
                    pb.ValidateVolumeCapabilitiesRequest(
                        volume_id=volume.volume_id,
                        volume_capabilities=[block_cap()],
                        parameters={"failure_domain": domain}), self.context)
                self.assertTrue(response.HasField("confirmed"))

    def test_unspecified_domain_accepts_default_and_unknown_numeric_domain(self):
        volume = self.create()
        spec = self.backend.objects[volume.volume_id]
        for domain in (0, 99):
            with self.subTest(domain=domain):
                spec.failure_domain = domain
                self.assertEqual(self.create(), volume)
                self.assertTrue(self.validate(volume.volume_id).HasField("confirmed"))
                self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS,
                                   self.create, {"failure_domain": "rack"})

    def test_retry_rejects_each_incompatible_placement_parameter(self):
        self.create()
        for key, value in (("width", "2"),
                           ("stripe_width", "2"), ("failure_domain", "rack")):
            with self.subTest(parameter=key):
                self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS,
                                   self.create, {key: value})
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_checks_default_width(self):
        self.create({"width": "2"})
        self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS, self.create)
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_accepts_matching_explicit_placement(self):
        params = {"width": "2", "chunk_size": str(ALIGN),
                  "stripe_width": "2", "failure_domain": "rack"}
        volume = self.create(params)
        self.assertEqual(self.create(params), volume)
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_checks_current_backend_metadata_not_creation_parameters(self):
        volume = self.create({"width": "2"})
        self.backend.objects[volume.volume_id].width = 3
        # A new controller has no creation history; metadata is authoritative.
        self.controller = Controller("mds://mds:7776")
        self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS,
                           self.create, {"width": "2"})
        self.assertEqual(self.create({"width": "3"}), volume)

    def test_retry_accepts_expanded_volume_with_fixed_chunk(self):
        volume = self.create()
        expanded = 16 * ALIGN
        self.controller.ControllerExpandVolume(pb.ControllerExpandVolumeRequest(
            volume_id=volume.volume_id,
            capacity_range=pb.CapacityRange(required_bytes=expanded)),
            self.context)
        retry = self.create(required=expanded)
        self.assertEqual(retry.capacity_bytes, expanded)
        self.assertEqual(self.backend.objects[volume.volume_id].chunk_size, ALIGN)
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_accepts_larger_original_volume(self):
        volume = self.create(required=16 * ALIGN)
        self.assertEqual(self.create(), volume)
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_checks_fixed_chunk_against_current_metadata(self):
        volume = self.create()
        self.backend.objects[volume.volume_id].chunk_size = 2 * ALIGN
        self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS, self.create)
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_still_checks_capacity(self):
        self.create()
        for required, limit in ((9 * ALIGN, 0), (ALIGN, 7 * ALIGN)):
            with self.subTest(required=required, limit=limit):
                self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS,
                                   self.create, required=required, limit=limit)

    def test_validate_rejects_incompatible_placement(self):
        volume = self.create()
        for params in ({"width": "3"},
                       {"stripe_width": "2"}, {"failure_domain": "rack"}):
            with self.subTest(parameters=params):
                response = self.controller.ValidateVolumeCapabilities(
                    pb.ValidateVolumeCapabilitiesRequest(
                        volume_id=volume.volume_id,
                        volume_capabilities=[block_cap()], parameters=params),
                    self.context)
                self.assertFalse(response.HasField("confirmed"))

    def test_validate_rejects_conflicting_explicit_chunk(self):
        volume = self.create()
        self.assert_aborts(
            grpc.StatusCode.INVALID_ARGUMENT,
            self.controller.ValidateVolumeCapabilities,
            pb.ValidateVolumeCapabilitiesRequest(
                volume_id=volume.volume_id,
                volume_capabilities=[block_cap()],
                parameters={"chunk_size": str(2 * ALIGN)}), self.context)

    def test_validate_accepts_fixed_explicit_chunk(self):
        volume = self.create()
        response = self.controller.ValidateVolumeCapabilities(
            pb.ValidateVolumeCapabilitiesRequest(
                volume_id=volume.volume_id,
                volume_capabilities=[block_cap()],
                parameters={"chunk_size": str(ALIGN)}), self.context)
        self.assertTrue(response.HasField("confirmed"))

    def test_different_filesystem_alternatives_are_rejected(self):
        caps = [pb.VolumeCapability(
            mount=pb.VolumeCapability.MountVolume(fs_type=fs),
            access_mode=pb.VolumeCapability.AccessMode(
                mode=pb.VolumeCapability.AccessMode.SINGLE_NODE_WRITER))
                for fs in ("ext4", "xfs")]
        from rawstor_csi.controller import check_capabilities
        self.assertIsNotNone(check_capabilities(caps))
        caps[1].mount.fs_type = ""
        self.assertIsNone(check_capabilities(caps))

    def test_mixed_single_writer_mode_is_not_advertised_as_supported(self):
        from rawstor_csi.controller import check_capabilities
        cap = block_cap()
        cap.access_mode.mode = pb.VolumeCapability.AccessMode.MULTI_NODE_SINGLE_WRITER
        self.assertIsNotNone(check_capabilities([cap]))
        volume = self.create()
        self.assertFalse(self.validate(volume.volume_id, [cap]).HasField("confirmed"))

    def test_unknown_failure_domain_is_invalid_argument(self):
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                           {"failure_domain": "datacenter"})
        self.assertEqual(self.backend.lookups, [])
        self.assertEqual(self.backend.creates, [])

    def test_validate_requires_volume_id_without_lookup(self):
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.validate, "")
        self.assertEqual(self.backend.lookups, [])

    def test_validate_missing_volume_is_not_found(self):
        self.assert_aborts(grpc.StatusCode.NOT_FOUND, self.validate, "missing")

    def test_validate_deleted_volume_is_not_found(self):
        volume = self.create()
        self.backend.Target(volume.volume_id).remove()
        self.assert_aborts(grpc.StatusCode.NOT_FOUND,
                           self.validate, volume.volume_id)

    def test_validate_existing_volume_confirms_capabilities(self):
        volume = self.create()
        response = self.validate(volume.volume_id)
        self.assertTrue(response.HasField("confirmed"))
        self.assertEqual(list(response.confirmed.volume_capabilities), [block_cap()])
        self.assertEqual(response.confirmed.volume_context, {"context": "value"})
        self.assertEqual(response.confirmed.parameters, {"width": "1"})

    def test_validate_unsupported_capabilities_remain_unconfirmed(self):
        volume = self.create()
        unsupported = block_cap()
        unsupported.access_mode.mode = 0
        for capabilities in ([], [unsupported]):
            with self.subTest(capabilities=capabilities):
                response = self.validate(volume.volume_id, capabilities)
                self.assertFalse(response.HasField("confirmed"))

    def test_validate_missing_volume_precedes_unsupported_capabilities(self):
        self.assert_aborts(grpc.StatusCode.NOT_FOUND,
                           self.validate, "missing", [])

    def test_delete_missing_volume_is_idempotent(self):
        request = pb.DeleteVolumeRequest(volume_id="missing")
        for _ in range(2):
            self.controller.DeleteVolume(request, self.context)

    def test_delete_backend_errors_are_internal(self):
        for error in (errno.EIO, errno.EACCES, errno.ETIMEDOUT):
            with self.subTest(errno=error):
                self.backend.error = OSError(error, "backend unavailable")
                self.assert_aborts(
                    grpc.StatusCode.INTERNAL, self.controller.DeleteVolume,
                    pb.DeleteVolumeRequest(volume_id="missing"), self.context)

    def test_expand_missing_volume_is_not_found(self):
        self.assert_aborts(
            grpc.StatusCode.NOT_FOUND, self.controller.ControllerExpandVolume,
            pb.ControllerExpandVolumeRequest(volume_id="missing"), self.context)

    def test_resize_invalid_argument_is_mapped_at_csi_boundary(self):
        volume = self.create()
        target = self.backend.Target(volume.volume_id)
        with mock.patch.object(target, "resize", side_effect=OSError(
                errno.EINVAL, "invalid size")), mock.patch(
                    "rawstor.Target", return_value=target):
            self.assert_aborts(
                grpc.StatusCode.INVALID_ARGUMENT,
                self.controller.ControllerExpandVolume,
                pb.ControllerExpandVolumeRequest(
                    volume_id=volume.volume_id,
                    capacity_range=pb.CapacityRange(required_bytes=16 * ALIGN)),
                self.context)

    def test_backend_lookup_errors_are_internal_not_absence(self):
        for error in (errno.EIO, errno.EACCES, errno.ETIMEDOUT):
            with self.subTest(errno=error):
                self.backend.error = OSError(error, "backend unavailable")
                self.assert_aborts(grpc.StatusCode.INTERNAL,
                                   self.validate, "missing")
                self.assert_aborts(grpc.StatusCode.INTERNAL, self.create)
                self.assert_aborts(
                    grpc.StatusCode.INTERNAL,
                    self.controller.ControllerExpandVolume,
                    pb.ControllerExpandVolumeRequest(volume_id="missing"),
                    self.context)


if __name__ == "__main__":
    unittest_main()
