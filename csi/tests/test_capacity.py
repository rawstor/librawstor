from types import SimpleNamespace
from unittest import TestCase, main as unittest_main, mock

import grpc

from rawstor_csi.controller import Controller, DEFAULT_SIZE
from rawstor_csi.proto import pb
from rawstor_csi.volume import ALIGN
from tests.test_validation import Backend


class Abort(Exception):
    def __init__(self, code, details):
        self.code = code
        super().__init__(details)


class TestCapacity(TestCase):
    def setUp(self):
        self.backend = Backend()
        patch = mock.patch.dict("sys.modules", {"rawstor": SimpleNamespace(
            Target=self.backend.Target, FAILURE_DOMAINS=self.backend.domains)})
        patch.start()
        self.addCleanup(patch.stop)
        self.controller = Controller("mds://mds:7776")
        self.context = mock.Mock()

        def abort(code, details):
            raise Abort(code, details)

        self.context.abort.side_effect = abort

    def create(self, required=0, limit=0, parameters=None, filesystems=None):
        caps = [pb.VolumeCapability(
            mount=pb.VolumeCapability.MountVolume(fs_type=fs),
            access_mode=pb.VolumeCapability.AccessMode(
                mode=pb.VolumeCapability.AccessMode.SINGLE_NODE_WRITER))
                for fs in filesystems] if filesystems is not None else [
            pb.VolumeCapability(
                block=pb.VolumeCapability.BlockVolume(),
                access_mode=pb.VolumeCapability.AccessMode(
                    mode=pb.VolumeCapability.AccessMode.SINGLE_NODE_WRITER))]
        request = pb.CreateVolumeRequest(
            name="pvc-capacity",
            volume_capabilities=caps,
            parameters=parameters or {},
            capacity_range=pb.CapacityRange(
                required_bytes=required, limit_bytes=limit))
        return self.controller.CreateVolume(request, self.context).volume

    def expand(self, vid, required=0, limit=0):
        request = pb.ControllerExpandVolumeRequest(
            volume_id=vid, capacity_range=pb.CapacityRange(
                required_bytes=required, limit_bytes=limit))
        return self.controller.ControllerExpandVolume(request, self.context)

    def assert_aborts(self, code, call, *args, **kwargs):
        with self.assertRaises(Abort) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_explicit_zero_chunk_size_is_rejected_without_creating(self):
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                           required=3 * ALIGN, parameters={"chunk_size": "0"})
        self.assertEqual(self.backend.creates, [])

    def test_fixed_chunk_size_is_preserved_and_expandable(self):
        volume = self.create(3 * ALIGN, parameters={"chunk_size": str(ALIGN)})
        self.assertEqual(volume.capacity_bytes, 3 * ALIGN)
        self.assertEqual(self.backend.objects[volume.volume_id].chunk_size, ALIGN)
        expanded = self.expand(volume.volume_id, 5 * ALIGN)
        self.assertEqual(expanded.capacity_bytes, 5 * ALIGN)

    def test_conflicting_chunk_sizes_are_rejected_without_lookup(self):
        for chunk in (-1, 1 << 20, ALIGN - 1, 2 * ALIGN):
            with self.subTest(chunk=chunk):
                self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                                   ALIGN, parameters={"chunk_size": str(chunk)})
        self.assertEqual(self.backend.lookups, [])
        self.assertEqual(self.backend.creates, [])

    def test_retry_accepts_expanded_volume_within_range(self):
        volume = self.create(3 * ALIGN)
        self.expand(volume.volume_id, 5 * ALIGN)
        retry = self.create(3 * ALIGN, 6 * ALIGN)
        self.assertEqual(retry.volume_id, volume.volume_id)
        self.assertEqual(retry.capacity_bytes, 5 * ALIGN)
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_accepts_larger_volume_without_upper_bound(self):
        volume = self.create(5 * ALIGN)
        self.assertEqual(self.create(3 * ALIGN).volume_id, volume.volume_id)
        self.assertEqual(len(self.backend.creates), 1)

    def test_retry_rejects_existing_volume_outside_range(self):
        self.create(5 * ALIGN)
        for required, limit in ((6 * ALIGN, 0), (3 * ALIGN, 4 * ALIGN)):
            with self.subTest(required=required, limit=limit):
                self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS,
                                   self.create, required, limit)
        self.assertEqual(len(self.backend.creates), 1)

    def test_tiny_positive_claims_are_rejected_without_allocation(self):
        for required in (1, 512, ALIGN - 1):
            with self.subTest(required=required):
                self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT,
                                   self.create, required)
        self.assertEqual(self.backend.creates, [])

    def test_minimum_claim_is_accepted(self):
        self.assertEqual(self.create(ALIGN).capacity_bytes, ALIGN)

    def test_omitted_capacity_keeps_default(self):
        request = pb.CreateVolumeRequest(
            name="default", volume_capabilities=[pb.VolumeCapability(
                block=pb.VolumeCapability.BlockVolume(),
                access_mode=pb.VolumeCapability.AccessMode(
                    mode=pb.VolumeCapability.AccessMode.SINGLE_NODE_WRITER))])
        volume = self.controller.CreateVolume(request, self.context).volume
        self.assertEqual(volume.capacity_bytes, DEFAULT_SIZE)
        self.assertEqual(self.backend.objects[volume.volume_id].chunk_size, ALIGN)

    def test_limit_only_selects_default_within_range(self):
        for limit in (ALIGN, ALIGN + 1, 5 * ALIGN - 1):
            with self.subTest(limit=limit):
                self.assertEqual(self.create(limit=limit).capacity_bytes, ALIGN)
        self.assertEqual(len(self.backend.creates), 1)

    def test_unaligned_upper_bound_is_accepted(self):
        self.assertEqual(self.create(3 * ALIGN, 3 * ALIGN + 1).capacity_bytes,
                         3 * ALIGN)

    def test_limit_below_minimum_is_rejected_without_creating(self):
        self.assert_aborts(grpc.StatusCode.OUT_OF_RANGE, self.create,
                           limit=ALIGN - 1)
        self.assertEqual(self.backend.creates, [])

    def test_unaligned_request_is_not_rounded_to_fit_limit(self):
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                           required=3 * ALIGN + 1, limit=4 * ALIGN - 1)
        self.assertEqual(self.backend.creates, [])

    def test_expansion_rejects_existing_size_above_limit_without_resize(self):
        volume = self.create(5 * ALIGN)
        self.assert_aborts(grpc.StatusCode.OUT_OF_RANGE, self.expand,
                           volume.volume_id, 3 * ALIGN, 4 * ALIGN)
        self.assertEqual(self.backend.resizes, [])
        self.assertEqual(self.backend.objects[volume.volume_id].size, 5 * ALIGN)

    def test_expansion_does_not_shrink_volume_within_range(self):
        volume = self.create(5 * ALIGN)
        response = self.expand(volume.volume_id, 3 * ALIGN, 6 * ALIGN)
        self.assertEqual(response.capacity_bytes, 5 * ALIGN)
        self.assertEqual(self.backend.resizes, [])

    def test_expansion_without_lower_bound_does_not_choose_create_default(self):
        volume = self.create(3 * ALIGN)
        response = self.expand(volume.volume_id, limit=5 * ALIGN)
        self.assertEqual(response.capacity_bytes, 3 * ALIGN)
        self.assertEqual(self.backend.resizes, [])

    def test_unaligned_expansion_is_not_rounded(self):
        volume = self.create(3 * ALIGN)
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.expand,
                           volume.volume_id, 4 * ALIGN + 1, 5 * ALIGN - 1)
        self.assertEqual(self.backend.resizes, [])

    def test_tiny_positive_expansion_is_rejected(self):
        volume = self.create(3 * ALIGN)
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.expand,
                           volume.volume_id, 1)
        self.assertEqual(self.backend.resizes, [])

    def test_xfs_accepts_minimum_whole_gib_volume(self):
        volume = self.create(ALIGN, ALIGN, filesystems=["xfs"])
        self.assertEqual(volume.capacity_bytes, ALIGN)

    def test_xfs_default_and_limit_only_creation(self):
        volume = self.create(filesystems=["xfs"])
        self.assertEqual(volume.capacity_bytes, DEFAULT_SIZE)
        self.assertEqual(self.create(limit=ALIGN + 1, filesystems=["xfs"]), volume)

    def test_xfs_sub_gib_request_is_not_inflated(self):
        for required in (299 << 20, 300 << 20, 512 << 20):
            with self.subTest(required=required):
                self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                                   required, filesystems=["xfs"])
        self.assertEqual(self.backend.creates, [])

    def test_multiple_mount_capabilities_cannot_bypass_alignment(self):
        for filesystems in (["ext4", "xfs"], ["xfs", "ext4"], ["", "xfs"]):
            with self.subTest(filesystems=filesystems):
                self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                                   ALIGN - 1, filesystems=filesystems)
        self.assertEqual(self.backend.creates, [])

    def test_other_filesystems_accept_minimum_claim(self):
        for fs in ("", "ext2", "ext3", "ext4"):
            with self.subTest(fs=fs):
                self.assertEqual(self.create(ALIGN, filesystems=[fs]).capacity_bytes,
                                 ALIGN)

    def test_xfs_retry_uses_existing_size_not_requested_lower_bound(self):
        volume = self.create(ALIGN, filesystems=["xfs"])
        self.expand(volume.volume_id, 4 * ALIGN)
        retry = self.create(ALIGN, 5 * ALIGN, filesystems=["xfs"])
        self.assertEqual(retry.capacity_bytes, 4 * ALIGN)
        self.assertEqual(len(self.backend.creates), 1)
        self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS, self.create,
                           ALIGN, 3 * ALIGN, filesystems=["xfs"])

    def test_xfs_retry_rejects_existing_unformattable_volume(self):
        volume = self.create(ALIGN)
        self.backend.objects[volume.volume_id].size = 200 << 20
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                           filesystems=["xfs"])
        self.assertEqual(len(self.backend.creates), 1)

    def test_xfs_expansion_does_not_shrink(self):
        volume = self.create(3 * ALIGN, filesystems=["xfs"])
        response = self.expand(volume.volume_id, ALIGN, 4 * ALIGN)
        self.assertEqual(response.capacity_bytes, 3 * ALIGN)
        self.assertEqual(self.backend.resizes, [])
        response = self.expand(volume.volume_id, 4 * ALIGN, 4 * ALIGN + 1)
        self.assertEqual(response.capacity_bytes, 4 * ALIGN)

    def test_unaligned_positive_claims_are_rejected_without_allocation(self):
        for required in (ALIGN + 1, 3 * ALIGN - 1, 10**9):
            with self.subTest(required=required):
                self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT,
                                   self.create, required)
        self.assertEqual(self.backend.creates, [])

    def test_retry_rejects_unaligned_lower_bound(self):
        self.create(3 * ALIGN)
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                           ALIGN + 1)
        self.assertEqual(len(self.backend.creates), 1)

    def test_noop_expansion_rejects_unaligned_lower_bound(self):
        volume = self.create(3 * ALIGN)
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.expand,
                           volume.volume_id, ALIGN + 1)
        self.assertEqual(self.backend.resizes, [])

    def test_required_capacity_exceeding_limit_is_rejected(self):
        self.assert_aborts(grpc.StatusCode.OUT_OF_RANGE, self.create,
                           3 * ALIGN, 3 * ALIGN - 1)
        self.assertEqual(self.backend.creates, [])

    def test_expansion_required_capacity_exceeding_limit_is_rejected(self):
        volume = self.create(ALIGN)
        self.assert_aborts(grpc.StatusCode.OUT_OF_RANGE, self.expand,
                           volume.volume_id, 3 * ALIGN, 3 * ALIGN - 1)
        self.assertEqual(self.backend.resizes, [])

    def test_fixed_chunk_does_not_depend_on_volume_capacity(self):
        for size in (ALIGN, 8 * ALIGN, 4096 * ALIGN):
            with self.subTest(size=size):
                self.backend.objects.clear()
                volume = self.create(size)
                self.assertEqual(volume.capacity_bytes, size)
                self.assertEqual(self.backend.objects[volume.volume_id].chunk_size,
                                 ALIGN)

    def test_retry_rejects_conflicting_explicit_chunk(self):
        self.create(3 * ALIGN)
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                           3 * ALIGN, parameters={"chunk_size": str(2 * ALIGN)})
        self.assertEqual(len(self.backend.creates), 1)

    def test_expansion_rejects_negative_capacity_without_resize(self):
        volume = self.create(ALIGN)
        for required, limit in ((-1, 0), (0, -1)):
            with self.subTest(required=required, limit=limit):
                self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.expand,
                                   volume.volume_id, required, limit)
        self.assertEqual(self.backend.resizes, [])

    def test_negative_capacity_is_rejected(self):
        for required, limit in ((-1, 0), (0, -1)):
            with self.subTest(required=required, limit=limit):
                self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT,
                                   self.create, required, limit)
        self.assertEqual(self.backend.creates, [])


if __name__ == "__main__":
    unittest_main()
