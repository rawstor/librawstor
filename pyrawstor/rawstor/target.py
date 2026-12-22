from __future__ import annotations

import os
from collections.abc import Callable, Iterator

from . import librawstor
from .constants import FAILURE_DOMAINS, OBJ_DOMAIN_DEFAULT


def object_spec(
    *, size: int, width: int, chunk_size: int = 0, stripe_width: int = 0,
    failure_domain: int | str = OBJ_DOMAIN_DEFAULT
) -> librawstor.ObjectSpec:
    """Build an ObjectSpec for create(). stripe_width and failure_domain
    are mds:// placement policy (docs/mds.md); failure_domain is either an
    OBJ_DOMAIN_* value or its FAILURE_DOMAINS name ("dc", "row", "rack",
    "server", "ost")."""
    if isinstance(failure_domain, str):
        try:
            failure_domain = FAILURE_DOMAINS[failure_domain]
        except KeyError:
            raise ValueError(
                f"invalid failure domain: {failure_domain!r}") from None
    return librawstor.ObjectSpec(
        size=size, width=width, chunk_size=chunk_size,
        stripe_width=stripe_width, failure_domain=failure_domain)


class Target:
    def __init__(self, uri: str):
        self._uri = uri

    @property
    def uri(self):
        return self._uri

    def __hash__(self) -> int:
        return hash(self._uri)

    def __repr__(self) -> str:
        return f"<Target {repr(self._uri)}>"

    def __lt__(self, other: "Target") -> bool:
        if not isinstance(other, Target):
            return NotImplemented
        return self._uri < other._uri

    def __le__(self, other: "Target") -> bool:
        if not isinstance(other, Target):
            return NotImplemented
        return self._uri <= other._uri

    def __gt__(self, other: "Target") -> bool:
        if not isinstance(other, Target):
            return NotImplemented
        return self._uri > other._uri

    def __ge__(self, other: "Target") -> bool:
        if not isinstance(other, Target):
            return NotImplemented
        return self._uri >= other._uri

    def __eq__(self, other: "Target") -> bool:
        if not isinstance(other, Target):
            return NotImplemented
        return self._uri == other._uri

    @property
    def account(self) -> str:
        """The account that owns the object this target addresses, as a UUID
        string: the one its URIs name as user information, the default
        account (DEFAULT_ACCOUNT) when they name none. Nothing is contacted.
        Raises OSError (EINVAL) if the URIs name different accounts."""
        return librawstor.target_account(self._uri)

    def create(
        self, *, size: int, width: int, chunk_size: int = 0,
        stripe_width: int = 0,
        failure_domain: int | str = OBJ_DOMAIN_DEFAULT
    ) -> None:
        librawstor.object_create(
            self._uri,
            object_spec(
                size=size, width=width, chunk_size=chunk_size,
                stripe_width=stripe_width, failure_domain=failure_domain))

    def create_version(self, uuid: str | None = None) -> "Target":
        """Take a native CoW version of this target's live version,
        returning the resulting Target (this target's own URI, with the
        version id actually used spliced onto it -- or this target
        itself, unchanged, if it already named a bound version). Three
        ways that id is picked (see rawstor_target_create_version()'s
        own doc comment, <rawstor/target.h>):
        - This target's own URI already names a specific version of its
          own (e.g. as returned by a previous create_version()) and
          `uuid` is None: that bound version IS the one taken.
        - This target names a plain object and `uuid` is None: a fresh
          id is generated.
        - `uuid` is given: that id is used verbatim -- but only if this
          target names a plain object; combining it with a target that
          already carries its own bound version raises OSError (EINVAL).
        """
        return Target(librawstor.object_create_version(self._uri, uuid))

    def export(
        self, path: str | os.PathLike,
        progress: Callable[[int], None] | None = None, *,
        force: bool = False
    ) -> None:
        """Write this object -- or, if this target names a bound version,
        that version -- to the file `path`, created or truncated. A regular
        file is written sparse. Nothing coordinates with other users of the
        object: exporting the live version of an object that is open (and
        possibly dirty) elsewhere reads whatever the storage holds, which is
        the caller's business to avoid -- export a version instead for a
        consistent point. See rawstor_target_export(), <rawstor/target.h>.

        `force` reads from the reachable mirror members even below quorum,
        as they are: the result may miss writes an unreachable member took.

        `progress`, if given, is called with the completion percentage
        (an int, 0 to 100; 100 means done), each value at most once, in increasing order.
        The call returns after the last one; an exception raised by
        `progress` stops further calls to it and is raised once the
        operation has finished (it cannot be cancelled)."""
        librawstor.object_export(self._uri, os.fspath(path), progress, force)

    def create_from_file(
        self, path: str | os.PathLike, *, width: int, size: int = 0,
        chunk_size: int = 0, stripe_width: int = 0,
        failure_domain: int | str = OBJ_DOMAIN_DEFAULT,
        progress: Callable[[int], None] | None = None
    ) -> None:
        """Create this object and fill it with the contents of the file
        `path`. `size` of 0 is the size of the file; a larger one pads with
        zeros, a smaller one is EINVAL. If anything fails once the object
        exists, it is removed again. See
        rawstor_target_create_from_file(), <rawstor/target.h>. `progress`
        is as for export()."""
        librawstor.object_create_from_file(
            self._uri, os.fspath(path),
            object_spec(
                size=size, width=width, chunk_size=chunk_size,
                stripe_width=stripe_width, failure_domain=failure_domain),
            progress)

    def create_from(
        self, source: "Target | str", *, width: int, size: int = 0,
        chunk_size: int = 0, stripe_width: int = 0,
        failure_domain: int | str = OBJ_DOMAIN_DEFAULT,
        progress: Callable[[int], None] | None = None
    ) -> None:
        """Create this object as a copy of `source`, another object or one
        of its versions (a Target whose URI names a bound version, e.g. from
        create_version() or versions()). `size` of 0 is the size of the
        source. Nothing is inherited from the source: `width` and the other
        placement parameters are this object's own. If anything fails once
        the object exists, it is removed again. See
        rawstor_target_create_from_target(), <rawstor/target.h>. `progress`
        is as for export()."""
        if isinstance(source, Target):
            source = source.uri
        librawstor.object_create_from_target(
            self._uri, source,
            object_spec(
                size=size, width=width, chunk_size=chunk_size,
                stripe_width=stripe_width, failure_domain=failure_domain),
            progress)

    def spec(self) -> librawstor.ObjectSpec:
        return librawstor.object_spec(self._uri)

    def meta(self) -> list[librawstor.ObjectMeta | None]:
        """One entry per mirror of the chunk addressed by this URI, in URI order: an ObjectMeta, or
        None for a mirror that didn't answer."""
        return librawstor.object_meta(self._uri)

    def sync_accept(
            self, config: librawstor.ObjectConfig, counter: int,
            proposer: int, member_index: int = 0,
            next_counter: int = 0, next_proposer: int = 0) -> bool:
        """Ask one real member (position `member_index` in meta()'s own
        per-chunk order) of the addressed chunk to accept `config` as the
        chunk's
        configuration under the ballot (`counter`, `proposer`): phase 2 of
        the chunk's configuration register (see
        rawstor_target_sync_accept(), <rawstor/target.h>). Returns whether
        the member accepted; a refusal means it holds a higher ballot. A
        sharp tool: a configuration decided by hand can desynchronize a
        target's copies in ways the library's own quorum/reconciliation
        logic isn't designed to recover from automatically -- not meant
        for routine use. A caller wanting every member of the chunk
        reached calls this once per member instead of relying on any
        fan-out here."""
        return librawstor.object_sync_accept(
            self._uri, config, counter, proposer, member_index,
            next_counter, next_proposer)

    def resize(self, size: int) -> None:
        """Grow this mds:// object to `size` bytes (a multiple of its
        chunk size; see rawstor_target_resize(), <rawstor/target.h>).
        Raises OSError: ENOTSUP if the backend can't grow (e.g. file://),
        EINVAL for a smaller or misaligned size."""
        if size < 0:
            raise ValueError("size cannot be negative")
        librawstor.object_resize(self._uri, size)

    def migrate(
        self, from_: str, to: str | None = None, *, dead: bool = False,
        progress: Callable[[int, int], None] | None = None
    ) -> int:
        """Move this mds:// object off the location `from_`, chunk by chunk,
        while it stays open and writable. `from_` and `to` are location URIs,
        as Location.locations() yields them; a `to` of None lets the MDS place
        the copies.
        `dead` says `from_` is gone for good: its copies are never asked,
        read or released, and a chunk whose other members are not a majority
        of its voters is left as it is and reported (ECANCELED).
        Returns the number of chunks moved. `progress(done, total)` is called
        after each batch of chunks. RAWSTOR_OPTS_RECONFIGURE_PARALLEL and
        RAWSTOR_OPTS_RECONFIGURE_ATTEMPTS set how many chunks are moved at a
        time and how many times each is tried.

        Ctrl-C (or an exception of `progress`) stops the run cleanly: no
        chunk is started, the chunks not yet committed are given up and the
        others finished (a chunk that cannot be is logged and left for
        another run), and then the exception is raised. Raises OSError:
        ECANCELED if some chunks could not be moved (each is logged; run it
        again), ENOENT for a location the topology does not have, EINVAL for a
        URI that several entries are at or a target that is not an mds://
        object. The call holds the GIL while it runs. See
        rawstor_target_migrate(), <rawstor/target.h>."""
        return librawstor.object_migrate(
            self._uri, from_, to, 1 if dead else 0, progress)

    def mirrors(
        self, width: int, *,
        progress: Callable[[int, int], None] | None = None
    ) -> int:
        """Give every chunk of this mds:// object `width` data copies (1 to
        255): grow the chunks that have fewer, shrink the ones that have
        more; a witness follows the parity of the width. Returns the number
        of chunks changed. Stops, and raises, as for migrate(); a run that
        fails or is stopped with chunks still to be changed leaves the
        object's width as it was. See
        rawstor_target_mirrors(), <rawstor/target.h>."""
        if not 1 <= width <= 255:
            raise ValueError("width must be between 1 and 255")
        return librawstor.object_mirrors(
            self._uri, width, progress)

    def transfer(self, account: str) -> None:
        """Make `account`, a UUID string, the owner of this object, with every
        copy of every chunk (and in the MDS, for an mds:// object). Raises
        OSError: ENOENT if an MDS does not know the account, EINVAL if it is
        not a UUID. Repeating it after a failure finishes
        the job (docs/accounts.md)."""
        librawstor.object_transfer(self._uri, account)

    def chunks(self) -> list["Target"]:
        """Addressable physical chunk targets, in ascending offset order."""
        return [Target(uri) for uri in librawstor.object_chunks(self._uri)]

    def slots(self) -> list["Target"]:
        """Physical member targets, ordered by chunk offset then member index.

        Resolve logical MDS object/chunk targets through their placement layout.
        Each returned target contains one URI, including any witness member;
        listing does not require the physical members to be reachable.
        """
        return [Target(uri) for uri in librawstor.object_slots(self._uri)]

    def versions(self) -> Iterator["Target"]:
        """Every version of this target's object, oldest first, each as
        its own Target (see rawstor_target_versions(),
        <rawstor/target.h>)."""
        for version in librawstor.object_versions(self._uri):
            yield Target(version)

    def remove(self) -> None:
        librawstor.object_remove(self._uri)
