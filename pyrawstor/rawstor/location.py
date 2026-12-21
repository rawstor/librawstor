from __future__ import annotations

import os
from collections.abc import Callable, Iterator

from . import librawstor
from .constants import OBJ_DOMAIN_DEFAULT
from .target import Target, object_spec


class Location:
    def __init__(self, uri: str):
        self._uri = uri

    @property
    def uri(self):
        return self._uri

    def __hash__(self) -> int:
        return hash(self._uri)

    def __repr__(self) -> str:
        return f"<Location {repr(self._uri)}>"

    def __lt__(self, other: "Location") -> bool:
        if not isinstance(other, Location):
            return NotImplemented
        return self._uri < other._uri

    def __le__(self, other: "Location") -> bool:
        if not isinstance(other, Location):
            return NotImplemented
        return self._uri <= other._uri

    def __gt__(self, other: "Location") -> bool:
        if not isinstance(other, Location):
            return NotImplemented
        return self._uri > other._uri

    def __ge__(self, other: "Location") -> bool:
        if not isinstance(other, Location):
            return NotImplemented
        return self._uri >= other._uri

    def __eq__(self, other: "Location") -> bool:
        if not isinstance(other, Location):
            return NotImplemented
        return self._uri == other._uri

    def create(
        self, *, size: int, width: int, chunk_size: int = 0,
        stripe_width: int = 0,
        failure_domain: int | str = OBJ_DOMAIN_DEFAULT,
        uuid: str | None = None
    ) -> Target:
        return Target(
            librawstor.object_create_at(
                self._uri, uuid,
                object_spec(
                    size=size, width=width, chunk_size=chunk_size,
                    stripe_width=stripe_width,
                    failure_domain=failure_domain)))

    def create_from_file(
        self, path: str | os.PathLike, *, width: int, size: int = 0,
        chunk_size: int = 0, stripe_width: int = 0,
        failure_domain: int | str = OBJ_DOMAIN_DEFAULT,
        uuid: str | None = None,
        progress: Callable[[int], None] | None = None
    ) -> Target:
        """Create an object at this location and fill it with the contents of
        the file `path`; returns its Target. As for create(), `uuid` names it
        and a fresh one is generated if None. `size` of 0 is the size of the
        file (rounded up to `chunk_size` for an mds:// location); see
        Target.create_from_file() for that and `progress`. If anything fails
        once the object exists, it is removed again. See
        rawstor_location_create_from_file(), <rawstor/location.h>."""
        return Target(
            librawstor.object_create_at_from_file(
                self._uri, uuid, os.fspath(path),
                object_spec(
                    size=size, width=width, chunk_size=chunk_size,
                    stripe_width=stripe_width,
                    failure_domain=failure_domain),
                progress))

    def create_from(
        self, source: Target | str, *, width: int, size: int = 0,
        chunk_size: int = 0, stripe_width: int = 0,
        failure_domain: int | str = OBJ_DOMAIN_DEFAULT,
        uuid: str | None = None,
        progress: Callable[[int], None] | None = None
    ) -> Target:
        """Create an object at this location as a copy of `source`, another
        object or one of its versions; returns its Target. See
        create_from_file() and Target.create_from(). See
        rawstor_location_create_from_target(), <rawstor/location.h>."""
        if isinstance(source, Target):
            source = source.uri
        return Target(
            librawstor.object_create_at_from_target(
                self._uri, uuid, source,
                object_spec(
                    size=size, width=width, chunk_size=chunk_size,
                    stripe_width=stripe_width,
                    failure_domain=failure_domain),
                progress))

    def info(self) -> librawstor.LocationInfo:
        return librawstor.location_info(self._uri)

    def locations(self) -> Iterator[str]:
        """Yield the location URIs of the topology of the MDS this location
        names, in ascending order of their topology ids, a page at a time.
        Raises OSError (ENOTSUP) for a location that is not an mds:// one:
        only an MDS has a topology. See rawstor_location_topology(),
        <rawstor/location.h>."""
        token = None
        while True:
            page, token = librawstor.location_topology(self._uri, 0, token)
            yield from page
            if token is None:
                break

    def drain(
        self, from_: str, *, dead: bool = False,
        progress: Callable[[int, int], None] | None = None
    ) -> int:
        """Move every slot off one location of the topology of the MDS this
        location names, object by object, while the objects stay open and
        writable. `from_` is that location's URI, as locations() yields it,
        or its topology id (a UUID string). Give it weight 0 first, or the
        MDS may place chunks back on it. `dead` says the location is gone for
        good: its copies are never asked, read or released, and a chunk whose
        other members are not a majority of its voters is left as it is and
        reported (ECANCELED). Returns the number of chunks moved.
        `progress(done, total)` is called after each object. The call can be
        repeated after it was stopped or failed: it takes up what is left.

        Ctrl-C (or an exception of `progress`) stops the run cleanly, as for
        Target.migrate(), and then the exception is raised. Raises OSError:
        ENOENT for a location the topology does not have, ECANCELED if some
        chunks could not be moved (each is logged; run it again), ENOTSUP for
        a location that is not an mds:// one. The call holds the GIL while it
        runs. See rawstor_location_drain(), <rawstor/location.h>.

        A location that names an account moves that account's objects only,
        one that names none every object."""
        return librawstor.location_drain(
            self._uri, from_, 1 if dead else 0, progress)

    def objects(self, held_by: str | None = None) -> Iterator[Target]:
        """Yield the objects of this location, a page at a time. A location
        that names an account yields that account's objects, any other every
        object (docs/accounts.md).

        `held_by`, the URI of a location of the topology of the MDS this
        location names, as locations() yields it, limits them to the objects
        that have a slot or a version member on it: what it still holds
        before it can leave the topology (docs/migration.md). Raises OSError:
        ENOENT for a location the topology does not have, EINVAL for an empty
        `held_by` or a location that is not an mds:// one. See
        rawstor_location_list_held(), <rawstor/location.h>."""
        token = None
        while True:
            if held_by is None:
                page, token = librawstor.object_list(self._uri, 0, token)
            else:
                page, token = librawstor.object_list_held(
                    self._uri, held_by, 0, token)
            for target in page:
                yield Target(target)
            if token is None:
                break
