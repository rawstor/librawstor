import errno
import unittest
from types import SimpleNamespace
from unittest import mock

import grpc

from rawstor_csi.controller import Controller
from rawstor_csi.proto import pb
from rawstor_csi.store import ALIGN, Store, default_chunk_size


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
                backend.creates.append(vid)
                backend.objects[vid] = SimpleNamespace(
                    size=size, width=width, chunk_size=chunk_size,
                    stripe_width=stripe_width,
                    failure_domain=backend.domains.get(failure_domain,
                                                       failure_domain))

            def resize(self, size):
                backend.objects[vid].size = size

            def remove(self):
                backend.objects.pop(vid, None)

        return Target()


class TestValidation(unittest.TestCase):
    def setUp(self):
        self.backend = Backend()
        rawstor = SimpleNamespace(Target=self.backend.Target,
                                  FAILURE_DOMAINS=self.backend.domains)
        with mock.patch.dict("sys.modules", {"rawstor": rawstor}):
            self.store = Store()
        self.controller = Controller(self.store, "mds://mds:7776")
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

    def test_store_spec_preserves_backend_placement_and_info_tuple(self):
        volume = self.create({"width": "3", "chunk_size": str(2 * ALIGN),
                              "stripe_width": "2", "failure_domain": "rack"})
        self.assertEqual(self.store.spec(volume.volume_id), {
            "size": 8 * ALIGN, "width": 3, "chunk_size": 2 * ALIGN,
            "stripe_width": 2, "failure_domain": "rack"})
        self.assertEqual(self.store.info(volume.volume_id),
                         (8 * ALIGN, 2 * ALIGN))
        self.assertEqual(
            self.backend.objects[volume.volume_id].failure_domain, 3)

    def test_store_spec_converts_all_named_failure_domains(self):
        for domain in self.backend.domains:
            with self.subTest(domain=domain):
                self.backend.objects.clear()
                volume = self.create({"failure_domain": domain})
                self.assertEqual(self.store.spec(volume.volume_id)[
                    "failure_domain"], domain)
                self.assertEqual(self.create({"failure_domain": domain}), volume)

    def test_store_spec_preserves_default_and_unknown_numeric_domain(self):
        volume = self.create()
        spec = self.backend.objects[volume.volume_id]
        for domain in (0, 99):
            with self.subTest(domain=domain):
                spec.failure_domain = domain
                self.assertEqual(self.store.spec(volume.volume_id)[
                    "failure_domain"], domain)

    def test_store_missing_metadata_is_none(self):
        self.assertIsNone(self.store.spec("missing"))
        self.assertIsNone(self.store.info("missing"))

    def test_retry_rejects_each_incompatible_placement_parameter(self):
        self.create()
        for key, value in (("width", "2"), ("chunk_size", str(2 * ALIGN)),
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
        params = {"width": "2", "chunk_size": str(2 * ALIGN),
                  "stripe_width": "2", "failure_domain": "rack"}
        volume = self.create(params)
        self.assertEqual(self.create(params), volume)
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_checks_current_backend_metadata_not_creation_parameters(self):
        volume = self.create({"width": "2"})
        self.backend.objects[volume.volume_id].width = 3
        # A new controller has no creation history; metadata is authoritative.
        self.controller = Controller(self.store, "mds://mds:7776")
        self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS,
                           self.create, {"width": "2"})
        self.assertEqual(self.create({"width": "3"}), volume)

    def test_retry_accepts_expanded_volume_with_different_derived_chunk(self):
        volume = self.create()
        expanded = 2 << 30
        self.assertNotEqual(default_chunk_size(expanded),
                            default_chunk_size(volume.capacity_bytes))
        self.controller.ControllerExpandVolume(pb.ControllerExpandVolumeRequest(
            volume_id=volume.volume_id,
            capacity_range=pb.CapacityRange(required_bytes=expanded)),
            self.context)
        retry = self.create(required=expanded)
        self.assertEqual(retry.capacity_bytes, expanded)
        self.assertEqual(self.store.info(volume.volume_id)[1], ALIGN)
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_without_explicit_chunk_accepts_larger_original_chunk(self):
        volume = self.create(required=2 << 30)
        retry = self.create()
        self.assertEqual(retry, volume)
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_compares_explicit_chunk_even_after_expansion(self):
        volume = self.create({"chunk_size": str(2 * ALIGN)})
        self.store.resize(volume.volume_id, 2 << 30)
        self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS, self.create,
                           {"chunk_size": str(ALIGN)}, required=2 << 30)
        self.assertEqual(self.create({"chunk_size": str(2 * ALIGN)},
                                     required=2 << 30).capacity_bytes, 2 << 30)

    def test_retry_still_checks_capacity(self):
        self.create()
        for required, limit in ((9 * ALIGN, 0), (ALIGN, 7 * ALIGN)):
            with self.subTest(required=required, limit=limit):
                self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS,
                                   self.create, required=required, limit=limit)

    def test_validate_rejects_incompatible_placement(self):
        volume = self.create()
        for params in ({"width": "3"}, {"chunk_size": str(2 * ALIGN)},
                       {"stripe_width": "2"}, {"failure_domain": "rack"}):
            with self.subTest(parameters=params):
                response = self.controller.ValidateVolumeCapabilities(
                    pb.ValidateVolumeCapabilitiesRequest(
                        volume_id=volume.volume_id,
                        volume_capabilities=[block_cap()], parameters=params),
                    self.context)
                self.assertFalse(response.HasField("confirmed"))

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
        self.store.remove(volume.volume_id)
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

    def test_backend_lookup_errors_are_internal_not_absence(self):
        for error in (errno.EIO, errno.EACCES, errno.ETIMEDOUT):
            with self.subTest(errno=error):
                self.backend.error = OSError(error, "backend unavailable")
                self.assert_aborts(grpc.StatusCode.INTERNAL,
                                   self.validate, "missing")
                self.assert_aborts(grpc.StatusCode.INTERNAL, self.create)
                with self.assertRaises(OSError) as caught:
                    self.store.info("missing")
                self.assertEqual(caught.exception.errno, error)


if __name__ == "__main__":
    unittest.main()
