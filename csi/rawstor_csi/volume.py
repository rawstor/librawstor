"""CSI volume identifiers and capacity alignment."""

import uuid

NAMESPACE = uuid.UUID("6f5f3f0e-7a0e-5b0a-9a52-52a3f7b6a001")
# CSI volumes use fixed 1 GiB chunks and whole-chunk capacities.
ALIGN = 1 << 30


def volume_id(location, name):
    """The target for a CSI volume name: the same name always gives the same
    object, so a repeated CreateVolume finds what the first one made."""
    return f"{location.rstrip('/')}/{uuid.uuid5(NAMESPACE, name)}"


def object_uuid(vid):
    return vid.rstrip("/").rsplit("/", 1)[-1]
