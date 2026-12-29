"""The storage calls the driver makes, over pyrawstor."""

import errno
import uuid

NAMESPACE = uuid.UUID("6f5f3f0e-7a0e-5b0a-9a52-52a3f7b6a001")
ALIGN = 1 << 20
MIN_CHUNK_SIZE = 1 << 20
MAX_CHUNK_SIZE = 64 << 20
CHUNKS_PER_VOLUME = 1024


def volume_id(location, name):
    """The target for a CSI volume name: the same name always gives the same
    object, so a repeated CreateVolume finds what the first one made."""
    return f"{location.rstrip('/')}/{uuid.uuid5(NAMESPACE, name)}"


def object_uuid(vid):
    return vid.rstrip("/").rsplit("/", 1)[-1]


def default_chunk_size(size):
    """A chunk size that keeps a volume to about CHUNKS_PER_VOLUME chunks
    but wastes little on a small one: a volume is a multiple of its chunk."""
    chunk = MIN_CHUNK_SIZE
    while chunk < MAX_CHUNK_SIZE and chunk * CHUNKS_PER_VOLUME < size:
        chunk <<= 1
    return chunk


def round_up(size, align=ALIGN):
    return (size + align - 1) // align * align


class Store:
    """Volumes are addressed by their target URI, `LOCATION/UUID`."""

    def __init__(self):
        import rawstor

        self._rawstor = rawstor

    def _target(self, vid):
        return self._rawstor.Target(vid)

    def spec(self, vid):
        """Backend size and placement, None if absent; domains use create names."""
        try:
            spec = self._target(vid).spec()
        except OSError as e:
            if e.errno == errno.ENOENT:
                return None
            raise
        domains = {value: name for name, value in
                   self._rawstor.FAILURE_DOMAINS.items()}
        return {
            "size": spec.size,
            "width": spec.width,
            "chunk_size": spec.chunk_size,
            "stripe_width": spec.stripe_width,
            "failure_domain": domains.get(spec.failure_domain,
                                          spec.failure_domain),
        }

    def info(self, vid):
        """(size, chunk_size) of the object, None if there is none."""
        spec = self.spec(vid)
        if spec is None:
            return None
        return spec["size"], spec["chunk_size"]

    def create(self, vid, size, **spec):
        self._target(vid).create(size=size, **spec)

    def resize(self, vid, size):
        self._target(vid).resize(size)

    def remove(self, vid):
        try:
            self._target(vid).remove()
        except OSError as e:
            if e.errno != errno.ENOENT:
                raise
