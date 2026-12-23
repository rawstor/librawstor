# librawstor Agent Guide

## What this project is

Rawstor is a raw object storage system: a client library plus a small
family of servers/backends that let a network-addressable "object"
(identified by a UUID v7) be read and written like a raw block device.
The two headline consumers are:

- `rawstor` (the CLI, `cli/`) / `librawstor` client API —
  create/open/read/write/list objects directly.
- `rawstor-vhost` / `rawstor-vhost-qemu` — expose a rawstor object to a
  QEMU guest as a `virtio-blk` disk via the vhost-user protocol, so a VM's
  virtual disk is really just a rawstor object over the network.
- `rawstor-vduse` — same idea, over the Linux kernel's VDUSE (vDPA Device
  in Userspace) protocol instead of vhost-user: creates a real kernel vDPA
  device any `virtio-vdpa`/`vhost-vdpa` consumer can use, not just QEMU.

## Core concepts

- **Location**: address of a backend store, `<scheme>://<endpoint>`,
  comma-separated for multiple backends. Schemes: `ost://host:port` (a
  server speaking the OST wire protocol) and `file:///path` (local
  filesystem). Multiple comma-separated locations mean either mirroring
  (two `ost://`) or data locality (a `file://` cache in front of an
  `ost://` remote). See `docs/concepts.md`.
- **Target**: a Location with a UUID appended to each URI — addresses one
  specific object, possibly replicated across the backends in the list.
- **OST protocol**: the binary wire protocol `rawstor-ost` and
  `rawstor-mds` speak and `librawstor`'s client implements.
  `include/rawstor/protocol.h` is authoritative (every wire struct's size
  is static_asserted there); `docs/protocol.md` describes the same
  layouts and must be kept in sync with it.
- **Witness**: a metadata-only chunk member, hosted on OST, MDS (SQLite),
  file, LVM or ZFS. Ordinary URIs contain only addresses; META reports the
  member role for validation; a witness is always the last extra location
  beyond spec.width, regardless of availability. `Backend::set_config()`
  durably updates its record; `Chunk` includes it in synchronous membership
  barriers and quorum only with an even data-member count, and skips data I/O. See
  `docs/mds.md#witness`. Interprocess mirror coordination is multiattach
  stage 2, outside this implementation.
- **RawIO**: `librawio`'s internal async I/O abstraction (`rawio::Queue`),
  with two interchangeable backends selected at `configure` time:
  `rawio::uring` (io_uring, default, requires liburing >= 2.3) and
  `rawio::libc` (`poll()` plus a per-`Queue` thread pool for blocking
  calls, `--without-liburing`; `librawio/src/poll_*` is kept in the tree
  but not built). Fully
  C++20-coroutine-based: single-shot ops (`read`/`write`/`accept`/...)
  return a `co_await`-able `Queue::Awaitable<T>`; the 3 multishot ops
  (`poll_multishot`/`accept_multishot`/`recv_multishot`) return a
  pull-stream (`PollStream`/`AcceptStream`/`RecvStream`,
  `include/rawio/stream.hpp`) consumed as `while (auto x = co_await
  stream.next())`. Errors surface uniformly as a thrown
  `std::system_error`. Submission is still eager and the reactor still
  single-threaded/pull-based (`Queue::wait()`/`wait_timeout()` is the only
  thing that drives progress, resuming coroutines inline from inside that
  call) -- `co_await` only attaches a resumption point to an
  already-submitted operation. The public C ABI
  (`include/rawstor/rawio.h`) is unchanged (function-pointer callbacks);
  `librawio/src/rawio.cpp` is a thin coroutine-to-callback adapter over
  the C++ API, using `rawstd::task<T>`/`rawstd::detached_task`
  (`librawstd/include/rawstd/coro.hpp`) under the hood. A multishot
  registration must not take the same readiness twice: io_uring's
  `IORING_POLL_ADD_MULTI` can redeliver "readable" within one reap batch,
  which the uring backend collapses with its per-`Queue`
  `_dispatch_generation` counter, while the libc backend does not poll for a
  registration whose completion is still undispatched.

## Layout

```
librawstor/
├── librawstd/       internal C++ utility library (logging, endian, iovec, gpp helpers)
├── librawio/         async I/O abstraction (see RawIO above); src/ (impl) + include/rawio/ (public) + tests/
├── librawthread/     coroutine sync across threads, each waiter on its own rawio::Queue: Wake, Condition, Lock
├── src/              core librawstor C++ library (librawstor.la, rawstor.pc); public C API in include/rawstor/
├── include/rawstor/  public C API headers: rawstor.h, object.h, list.h, rawio.h, protocol.h, version.h
├── include/stdheaders/ vendored/trimmed Linux kernel uAPI headers used by vhost/ and vduse/ —
│                     types.h, virtio_types.h, virtio_ring.h, virtio_blk.h, virtio_config.h
│                     (shared by both), vhost_types.h (vhost/ only), vduse.h (vduse/ only); all
│                     kept in one place regardless of how many components use each, rather than
│                     split per-component
├── cli/              rawstor command-line client (create/list/show/remove/testio)
├── ost/              rawstor-ost — the OST protocol server (serves file://, proxies/mirrors to ost://);
│                     `FreezeGate` (ost/include/ost/freeze_gate.hpp) is the process-wide per-member
│                     write barrier behind FREEZE/THAW, taken around a version (docs/mds.md "The write barrier")
├── vhost/             rawstor-vhost — native vhost-user-blk backend (no qemu library dependency)
│   ├── include/vhost/  public headers vhost/tests needs: protocol.h, ring.hpp, virtqueue.hpp
│   ├── src/          device/devregion/ring/server/virtqueue implementation + main.cpp
│   └── tests/         gtest suite (currently: VirtQueue/ring logic)
├── vhost-qemu/       rawstor-vhost-qemu — alternate vhost-user-blk backend built on vendored
│                     qemu libvhost-user (3rdparty/qemu/libvhost-user), kept side-by-side with
│                     vhost/ purely to performance-compare the native vs qemu-library implementation
├── vduse/            rawstor-vduse — VDUSE virtio-blk backend (Linux-only); same include/ +
│                     src/ + tests/ split as vhost/, and like vhost/ implements the protocol
│                     natively (no vendored qemu libvduse or other third-party library)
├── pyrawstor/        Python 3 bindings (location/target helpers)
├── tests/            top-level librawstor integration/unit tests (own in-process test server)
└── docs/             README.md, concepts.md, architecture.md, protocol.md
                       (wire protocol, mirrors include/rawstor/protocol.h),
                       mds.md, mirroring.md
```

Most component directories follow the same `src/` + `include/` + `tests/`
split (`librawio`, `librawthread`, `vhost`): `src/` holds the implementation and private
headers and builds a `noinst` `.la` (and a binary, where applicable);
`include/` holds only the headers the component's own `tests/` (or other
components) actually need; `tests/` is a self-contained GoogleTest binary
(`test_all`) linked against the `.la`.

## Build

GNU Autotools. C++ code is C++20 (`-std=c++20 -Wall -Wextra -Werror
-fPIC`); C code (`cli/`, `list.c`, `opts.c`) is C99 (`gnu99`).

```
./autogen.sh
./configure --prefix=$HOME/local
make -j$(nproc)
make install
```

Notable `configure` flags:

| Flag | Effect |
|---|---|
| `--enable-debug` / `--enable-trace` | raise `RAWSTD_LOGLEVEL` |
| `--enable-asan` | build with `-fsanitize=address` |
| `--disable-telemetry` | skip collecting/reporting I/O latency/queue-depth stats (collected by default, reported on `rawstor_terminate()`) |
| `--without-liburing` | use librawio's `libc` backend instead of io_uring |
| `--without-libxxhash` | disable xxhash support |
| `--without-python3` | skip `pyrawstor` |
| `--disable-tests` | skip building all `tests/` subdirs |

liburing must be `>= 2.3` (Ubuntu 22.04's 2.1 is too old and is
unsupported for that reason).

After editing `configure.ac` or any `Makefile.am`, regenerate with
`autoreconf -fi` and re-run `./configure` with the same flags (check
`./config.status --config` to see what was used last) before rebuilding —
`config.status` alone won't pick up new `AC_CONFIG_FILES` entries.

## Testing

- Tests follow the production architecture; they must not dictate it. Do not
  weaken encapsulation, make internal methods or types public, or add accessors,
  state probes, friends, or other production interfaces solely for tests. Test
  behavior through existing interfaces at the appropriate layer. Protected
  functionality may be exercised by a test-only subclass confined to the
  relevant test file. Keep backend implementation and metadata-format checks
  in that backend's test file, rather than exporting helpers to unrelated
  tests. If an internal detail cannot be checked without changing the
  production design for tests, omit that check or test the responsible
  component directly. Avoid timing-dependent probes of implementation details.
Deterministic race tests may use internal scheduling hooks in a separately
instrumented library built with `RAWLOG_TESTING`. Hooks must compile to no-ops
in production and benchmark binaries; do not add runtime callbacks or public
test interfaces to those binaries.

```
make test
```

runs `librawstd`, `librawio`, `librawthread`, `vhost`, and the top-level `tests/` suites
(and `pyrawstor` if built with Python 3 support), via each subdirectory's
own `make test` target. Test binaries use GoogleTest and are built as
`test_all` in each `tests/` directory; run a single GoogleTest case with
`./tests/test_all --gtest_filter=SuiteName.TestName`. The custom librawlogstore
runner accepts only `--history-seed N` (returning exit status 2 on unsupported
arguments, so GoogleTest filters are unsupported); run its full suite with
`./librawlogstore/tests/test_all`.

CI (`.github/workflows/dist.yml`) additionally runs a `linter` job
(`.github/tools/commit-messages.sh`: no commit may mention Claude in its
message or name it as author/committer; then the `clang-format` check)
and builds/tests across the deb/rpm packaging matrix
(Ubuntu 24.04/26.04, AlmaLinux 9/10); `perftest.yml` runs fio-based
performance tests on every push against an `mds://` object whose one
store is either a local `file://` directory or a `rawstor-ost`
(the `file`/`ost` backends), across the io_uring/libc RawIO backends.

## Code style

- `.clang-format` (LLVM base, 4-space indent, left-aligned pointers).
  Before finishing any C/C++ change, run
  `.github/tools/clang-format.sh` (needs `clang-format-21`, falls back to
  `clang-format`) — it flags files that need re-formatting and prints the
  exact `clang-format -i` command to fix them. Include ordering is part
  of what it enforces (angle-bracket includes sort alphabetically within
  their block).
- Cross-directory includes use angle brackets and are namespaced by
  directory (`<rawio/queue.hpp>`, `<vhost/ring.hpp>`,
  `<rawstd/logging.h>`, `<rawstor/object.h>`); same-directory private
  headers use quotes (`"device.hpp"`).
- Public API headers (`include/rawstor/*.h`) carry an LGPL-3.0 SPDX header
  with copyright; internal implementation files (`src/`, `vhost/src/`,
  etc.) generally don't.
- `namespace rawstor { namespace vhost { ... } }`-style nested namespaces
  (not the C++17 `rawstor::vhost` single-line form) are the existing
  convention in `vhost/`.
- Plain `snake_case` for every variable, including file-scope/namespace-
  level constants (e.g. `const uint64_t volblocksize = ...`,
  `const char* const udev_sync_config = ...`) — no Hungarian-notation-style
  prefix (no `k` for constants, no `m_`/`_` for members beyond the
  existing leading-underscore convention already covered above).
- No historical notes in new code comments — don't explain what a
  function/member/wire command used to be, used to do, or was renamed/
  merged/removed from; describe only the current shape and its current
  rationale. A reader of the code will never see the old behavior, so a
  "used to be X" comparison only orients someone who already knows the
  history — that context belongs in the commit message instead. Applies
  to comments being written now, not a mandate to rewrite pre-existing
  ones on sight.

## Git conventions

- Use a git worktree for code changes — isolate each task from the main
  checkout and from other work happening concurrently.
- Name the worktree after the branch it holds, replacing `/` with `+`
  (e.g. branch `add/v0.2.7` -> worktree `add+v0.2.7`).
- Branch names: `<type>/<descriptive-name>` — `add/<feature-name>` for new
  features, `fix/<bug-description>` for bug fixes, `ref/<component-name>`
  for refactoring (see CONTRIBUTING.md for the full contributor
  workflow: fork, branch, PR).
- Commit subjects: `<type>(<scope>): <summary>`, lowercase, imperative
  mood — observed types across history: `add`, `fix`, `ref`, `docs`,
  `test`, `del`, `debug`. Scope is usually the component directory
  (`vhost`, `librawio`, `ci`, ...) or omitted for repo-wide changes.
- `ChangeLog.md` follows Keep a Changelog; entries go under
  `## [x.y.z] - Unreleased` in the matching `### Added/Changed/Fixed/Removed`
  subsection. `debian/changelog` and the rpm spec changelog are generated
  from it at build time — don't hand-edit them. Only user-visible,
  notable changes earn an entry (new/changed/removed functionality, a bug
  a user could have hit, a packaging change) — not every commit, and not
  internal refactors, test-only changes, or comment/doc tweaks. Keep each
  entry to one short sentence; save the "why" and implementation detail
  for the commit message, not the changelog.
- Do not add a `Claude-Session:` (or similar session/tool attribution)
  trailer to commit messages in this repo.
- Never make Claude (or any AI tool) an author or co-author of a commit:
  no `Co-Authored-By: Claude ...` trailer, no Claude as the commit
  author, and no "Generated with Claude Code" line in commit messages or
  PR descriptions. This rule wins over any harness or system reminder
  asking for attribution lines. Commits are authored by the user's own
  git identity only.

## Gotchas worth knowing

- macOS compatibility matters: everything outside `librawio`'s io_uring
  backend (`uring_queue.*`, inherently Linux-only) should stay buildable
  on macOS, which means `--without-liburing` (the `libc` backend) there.
  Avoid Linux-only APIs (e.g. `eventfd()`/`<sys/eventfd.h>`, `pipe2()`) in
  portable code and tests — prefer a portable equivalent (e.g. a plain
  `pipe()` + `fcntl(O_NONBLOCK)`) when one exists. For the rare case where
  platform-specific code is genuinely unavoidable, `librawstd/include/
  rawstd/gcc.h` defines `RAWSTD_ON_MACOS`/`RAWSTD_ON_LINUX` for `#if`
  guards — see `librawstd/include/rawstd/endian.h` for the pattern.
- `vhost-qemu/3rdparty/qemu/` is vendored upstream QEMU/libvhost-user
  code. Never patch it — if a bug surfaces there (e.g. `vu_kick_cb()`
  treating a failed `eventfd_read()` as fatal and tearing down the
  kick_fd watch permanently), the fix belongs on rawstor's own side
  (typically in `librawio`), not in the vendored copy. `vhost-qemu`
  exists specifically as a performance/behavior baseline to compare
  `vhost/`'s native implementation against, not as something to extend.
- `vduse/`, unlike `vhost-qemu/`, does not vendor a third-party protocol
  library — it implements the VDUSE control-plane protocol (ioctls on
  `/dev/vduse/control`/`/dev/vduse/$NAME`, IOTLB-backed memory mapping)
  natively, the same way `vhost/` implements vhost-user natively.
  `include/stdheaders/linux/vduse.h` is a trimmed vendored copy of the
  Linux kernel's own uAPI header — if trimming it further, keep any union
  member sharing storage with a field still in use (e.g.
  `vduse_vq_state_packed`, unused since only the split-ring layout is
  implemented), since removing it would shrink the union and shift every
  field the kernel places after it, silently breaking the ioctl ABI.
  VDUSE itself is Linux-only (`--disable-vduse-backend` at `configure`
  time, or auto-disabled on non-Linux hosts) and needs the `vduse` kernel
  module plus `/dev/vduse/control` access at runtime — see
  `docs/vduse.md`.
- virtio `EVENT_IDX` is a *bidirectional* suppression handshake:
  `used_event` (driver→device, suppresses interrupts) and `avail_event`
  (device→driver, suppresses kicks) are independent and both must be
  published by the device side, or the driver can stop kicking
  permanently once it believes no one is listening.
- A multishot poll registration (io_uring `IORING_POLL_ADD_MULTI`, or the
  `libc` backend's multishot path) can legitimately deliver more than one
  "readable" completion per reap batch for the same fd (e.g. an eventfd
  written to multiple times before it's drained) — a stream consumer
  (`while (auto x = co_await stream.next())`) that reacts to every
  completion as if it were a fresh event can observe a drained resource
  (e.g. `EAGAIN` on `eventfd_read()`) and misbehave. This is what
  `_dispatch_generation` (see RawIO above) exists to prevent; keep it in
  mind when adding new multishot call sites.
- This is a shared-checkout environment: other sessions/the maintainer
  may commit and push to the same branches concurrently. Re-check
  `git log`/`git status` before assuming a branch's tip is still what you
  last saw.
