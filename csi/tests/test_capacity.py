import unittest
from unittest import mock

import grpc

from rawstor_csi.controller import Controller, DEFAULT_SIZE
from rawstor_csi.proto import pb
from rawstor_csi.store import ALIGN


class Abort(Exception):
    def __init__(self, code, details):
        self.code = code
        super().__init__(details)


class FakeStore:
    def __init__(self):
        self.volumes = {}
        self.creates = []
        self.resizes = []

    def info(self, vid):
        return self.volumes.get(vid)

    def spec(self, vid):
        found = self.info(vid)
        if found is None:
            return None
        params = next(spec for volume, _, spec in reversed(self.creates)
                      if volume == vid)
        return dict(stripe_width=0, failure_domain=0, **params, size=found[0])

    def create(self, vid, size, **spec):
        self.creates.append((vid, size, spec))
        self.volumes[vid] = (size, spec["chunk_size"])

    def resize(self, vid, size):
        _, chunk = self.volumes[vid]
        self.resizes.append((vid, size))
        self.volumes[vid] = (size, chunk)


class TestCapacity(unittest.TestCase):
    def setUp(self):
        self.store = FakeStore()
        self.controller = Controller(self.store, "mds://mds:7776")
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
        self.assertEqual(self.store.creates, [])

    def test_explicit_positive_chunk_size_is_preserved_and_expandable(self):
        volume = self.create(3 * ALIGN, parameters={"chunk_size": str(2 * ALIGN)})
        self.assertEqual(volume.capacity_bytes, 4 * ALIGN)
        self.assertEqual(self.store.info(volume.volume_id)[1], 2 * ALIGN)
        expanded = self.expand(volume.volume_id, 5 * ALIGN)
        self.assertEqual(expanded.capacity_bytes, 6 * ALIGN)

    def test_retry_accepts_expanded_volume_within_range(self):
        volume = self.create(3 * ALIGN)
        self.expand(volume.volume_id, 5 * ALIGN)
        retry = self.create(3 * ALIGN, 6 * ALIGN)
        self.assertEqual(retry.volume_id, volume.volume_id)
        self.assertEqual(retry.capacity_bytes, 5 * ALIGN)
        self.assertEqual(len(self.store.creates), 1)

    def test_retry_accepts_larger_volume_without_upper_bound(self):
        volume = self.create(5 * ALIGN)
        self.assertEqual(self.create(3 * ALIGN).volume_id, volume.volume_id)
        self.assertEqual(len(self.store.creates), 1)

    def test_retry_rejects_existing_volume_outside_range(self):
        self.create(5 * ALIGN)
        for required, limit in ((6 * ALIGN, 0), (3 * ALIGN, 4 * ALIGN)):
            with self.subTest(required=required, limit=limit):
                self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS,
                                   self.create, required, limit)
        self.assertEqual(len(self.store.creates), 1)

    def test_tiny_positive_claims_are_rejected_without_allocation(self):
        for required in (1, 512, ALIGN - 1):
            with self.subTest(required=required):
                self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT,
                                   self.create, required)
        self.assertEqual(self.store.creates, [])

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
        self.assertGreater(self.store.info(volume.volume_id)[1], 0)

    def test_limit_only_selects_size_below_default(self):
        limit = 512 << 20
        self.assertEqual(self.create(limit=limit).capacity_bytes, limit)

    def test_limit_only_rounds_down_to_chunk(self):
        limit = 5 * ALIGN - 1
        volume = self.create(limit=limit, parameters={"chunk_size": str(2 * ALIGN)})
        self.assertEqual(volume.capacity_bytes, 4 * ALIGN)

    def test_limit_below_minimum_is_rejected_without_creating(self):
        self.assert_aborts(grpc.StatusCode.OUT_OF_RANGE, self.create,
                           limit=ALIGN - 1)
        self.assertEqual(self.store.creates, [])

    def test_rounding_cannot_exceed_limit(self):
        self.assert_aborts(grpc.StatusCode.OUT_OF_RANGE, self.create,
                           required=3 * ALIGN + 1, limit=4 * ALIGN - 1)
        self.assertEqual(self.store.creates, [])

    def test_expansion_rejects_existing_size_above_limit_without_resize(self):
        volume = self.create(5 * ALIGN)
        self.assert_aborts(grpc.StatusCode.OUT_OF_RANGE, self.expand,
                           volume.volume_id, 3 * ALIGN, 4 * ALIGN)
        self.assertEqual(self.store.resizes, [])
        self.assertEqual(self.store.info(volume.volume_id)[0], 5 * ALIGN)

    def test_expansion_does_not_shrink_volume_within_range(self):
        volume = self.create(5 * ALIGN)
        response = self.expand(volume.volume_id, 3 * ALIGN, 6 * ALIGN)
        self.assertEqual(response.capacity_bytes, 5 * ALIGN)
        self.assertEqual(self.store.resizes, [])

    def test_expansion_without_lower_bound_does_not_choose_create_default(self):
        volume = self.create(3 * ALIGN)
        response = self.expand(volume.volume_id, limit=5 * ALIGN)
        self.assertEqual(response.capacity_bytes, 3 * ALIGN)
        self.assertEqual(self.store.resizes, [])

    def test_expansion_rounding_cannot_exceed_limit(self):
        volume = self.create(3 * ALIGN)
        self.assert_aborts(grpc.StatusCode.OUT_OF_RANGE, self.expand,
                           volume.volume_id, 4 * ALIGN + 1, 5 * ALIGN - 1)
        self.assertEqual(self.store.resizes, [])

    def test_tiny_positive_expansion_is_rejected(self):
        volume = self.create(3 * ALIGN)
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.expand,
                           volume.volume_id, 1)
        self.assertEqual(self.store.resizes, [])

    def test_xfs_too_small_creation_is_rejected_without_inflation(self):
        for required, limit in ((ALIGN, 0), (ALIGN, ALIGN),
                                (299 * ALIGN, 0), (0, 299 * ALIGN)):
            with self.subTest(required=required, limit=limit):
                with self.assertRaisesRegex(Abort, "xfs.*300 MiB") as caught:
                    self.create(required, limit, filesystems=["xfs"])
                self.assertEqual(caught.exception.code,
                                 grpc.StatusCode.INVALID_ARGUMENT)
        self.assertEqual(self.store.creates, [])

    def test_xfs_minimum_creation_is_accepted(self):
        size = 300 * ALIGN
        volume = self.create(size, size, filesystems=["xfs"])
        self.assertEqual(volume.capacity_bytes, size)

    def test_xfs_default_and_limit_only_creation(self):
        for limit, expected in ((0, DEFAULT_SIZE), (512 * ALIGN, 512 * ALIGN),
                                (300 * ALIGN, 300 * ALIGN)):
            with self.subTest(limit=limit):
                self.setUp()
                volume = self.create(limit=limit, filesystems=["xfs"])
                self.assertEqual(volume.capacity_bytes, expected)

    def test_xfs_chunk_rounding_cannot_bypass_minimum_or_limit(self):
        params = {"chunk_size": str(64 * ALIGN)}
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                           limit=300 * ALIGN, parameters=params,
                           filesystems=["xfs"])
        self.assert_aborts(grpc.StatusCode.OUT_OF_RANGE, self.create,
                           300 * ALIGN, 300 * ALIGN, parameters=params,
                           filesystems=["xfs"])
        self.assertEqual(self.store.creates, [])
        volume = self.create(300 * ALIGN, 320 * ALIGN, parameters=params,
                             filesystems=["xfs"])
        self.assertEqual(volume.capacity_bytes, 320 * ALIGN)

    def test_multiple_mount_capabilities_use_strongest_minimum(self):
        for filesystems in (["ext4", "xfs"], ["xfs", "ext4"], ["", "xfs"]):
            with self.subTest(filesystems=filesystems):
                self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT,
                                   self.create, ALIGN, filesystems=filesystems)
        self.assertEqual(self.store.creates, [])

    def test_other_filesystems_keep_minimum_claim(self):
        for fs in ("", "ext2", "ext3", "ext4"):
            with self.subTest(fs=fs):
                self.setUp()
                self.assertEqual(self.create(ALIGN, filesystems=[fs]).capacity_bytes,
                                 ALIGN)

    def test_xfs_retry_uses_existing_size_not_requested_lower_bound(self):
        volume = self.create(300 * ALIGN, filesystems=["xfs"])
        self.expand(volume.volume_id, 400 * ALIGN)
        retry = self.create(ALIGN, 500 * ALIGN, filesystems=["xfs"])
        self.assertEqual(retry.capacity_bytes, 400 * ALIGN)
        self.assertEqual(len(self.store.creates), 1)
        self.assert_aborts(grpc.StatusCode.ALREADY_EXISTS, self.create,
                           ALIGN, 299 * ALIGN, filesystems=["xfs"])

    def test_xfs_retry_rejects_existing_unformattable_volume(self):
        self.create(ALIGN)
        self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT, self.create,
                           ALIGN, filesystems=["xfs"])
        self.assertEqual(len(self.store.creates), 1)

    def test_xfs_expansion_does_not_apply_creation_minimum_to_lower_bound(self):
        volume = self.create(300 * ALIGN, filesystems=["xfs"])
        response = self.expand(volume.volume_id, ALIGN, 400 * ALIGN)
        self.assertEqual(response.capacity_bytes, 300 * ALIGN)
        self.assertEqual(self.store.resizes, [])
        response = self.expand(volume.volume_id, 301 * ALIGN)
        self.assertEqual(response.capacity_bytes, 301 * ALIGN)

    def test_required_smaller_than_explicit_chunk_is_rejected(self):
        with self.assertRaisesRegex(Abort, "required_bytes.*chunk_size") as caught:
            self.create(ALIGN, parameters={"chunk_size": str(64 * ALIGN)})
        self.assertEqual(caught.exception.code, grpc.StatusCode.INVALID_ARGUMENT)
        self.assertEqual(self.store.creates, [])

    def test_required_equal_to_explicit_chunk_is_accepted(self):
        volume = self.create(64 * ALIGN,
                             parameters={"chunk_size": str(64 * ALIGN)})
        self.assertEqual(volume.capacity_bytes, 64 * ALIGN)

    def test_chunk_minimum_does_not_reject_existing_retry_or_noop_expansion(self):
        params = {"chunk_size": str(64 * ALIGN)}
        volume = self.create(64 * ALIGN, parameters=params)
        retry = self.create(ALIGN, 64 * ALIGN, parameters=params)
        self.assertEqual(retry.capacity_bytes, 64 * ALIGN)
        self.assertEqual(len(self.store.creates), 1)
        self.assertEqual(self.expand(volume.volume_id, ALIGN).capacity_bytes,
                         64 * ALIGN)
        self.assertEqual(self.store.resizes, [])

    def test_limit_only_with_explicit_chunk_respects_limit(self):
        params = {"chunk_size": str(64 * ALIGN)}
        self.assert_aborts(grpc.StatusCode.OUT_OF_RANGE, self.create,
                           limit=63 * ALIGN, parameters=params)
        self.assertEqual(self.store.creates, [])
        volume = self.create(limit=100 * ALIGN, parameters=params)
        self.assertEqual(volume.capacity_bytes, 64 * ALIGN)

    def test_negative_capacity_is_rejected(self):
        for required, limit in ((-1, 0), (0, -1)):
            with self.subTest(required=required, limit=limit):
                self.assert_aborts(grpc.StatusCode.INVALID_ARGUMENT,
                                   self.create, required, limit)
        self.assertEqual(self.store.creates, [])


if __name__ == "__main__":
    unittest.main()
