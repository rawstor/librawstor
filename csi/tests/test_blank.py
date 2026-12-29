import io
import unittest
from unittest import mock

from rawstor_csi import node


class TestBlank(unittest.TestCase):
    def probe(self, data, reported=None):
        size = len(data) if reported is None else reported

        def opened(path, mode="r"):
            if path.startswith("/sys/"):
                return io.StringIO(str(size // 512))
            return io.BytesIO(data)

        with mock.patch("builtins.open", side_effect=opened):
            return node._blank("/dev/vda")

    def test_data_only_in_middle_is_not_blank(self):
        data = bytearray(3 << 20)
        data[(1 << 20) + 100] = 1
        self.assertFalse(self.probe(data))

    def test_all_bytes_zero(self):
        self.assertTrue(self.probe(bytes(3 << 20)))

    def test_short_read_is_not_blank(self):
        with self.assertRaises(OSError):
            self.probe(bytes(1 << 20), reported=3 << 20)

    def test_zero_size_is_not_blank(self):
        self.assertFalse(self.probe(b""))
