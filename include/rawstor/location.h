/**
 * Copyright (C) 2025-2026, Vasily Stepanov (vasily.stepanov@gmail.com)
 *
 * SPDX-License-Identifier: LGPL-3.0
 */

#ifndef RAWSTOR_LOCATION_H
#define RAWSTOR_LOCATION_H

#include <rawstor/list.h>
#include <rawstor/rawstor.h>
#include <rawstor/target.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Location capacity/usage information.
 *
 * Contains aggregate space accounting for a location, as returned by
 * rawstor_location_info().
 */
struct RawstorLocationInfo {
    uint64_t used;  /**< Space occupied by rawstor objects, in bytes. */
    uint64_t total; /**< Total capacity of the backend, in bytes. */
};

/**
 * @brief Asynchronously retrieve aggregate space usage for a location.
 *
 * Given a location string (as defined in the Rawstor location/target
 * syntax), this function fills a RawstorLocationInfo structure with
 * space-accounting information about the backend(s) the location refers to.
 *
 * An mds:// location returns the sum of its topology's last successful
 * backend space samples, cached in the MDS database; unavailable backends
 * retain their last sample and unsampled backends contribute zero.
 *
 * The location may be a single backend URI or a comma-separated list of
 * backend URIs (mirroring / data locality). When multiple backends are
 * given, each is queried independently and the results are combined as
 * follows:
 * - @c total is the minimum of the per-backend totals (the smallest backend
 *   caps how much the whole location can actually hold).
 * - @c used is the maximum of the per-backend used values (mirrors are
 *   expected to hold the same data, but a mirror that is behind on writes
 *   would under-report; taking the maximum avoids that undercount).
 *
 * This function returns immediately; the actual result is reported via
 * @p cb once the operation completes.
 *
 * @param queue     Queue used to drive the asynchronous lookup.
 * @param location  Location string, e.g.:
 *                  - "ost://127.0.0.1:9090"
 *                  - "file:///var/rawstor"
 *                  - "ost://host1:9090,ost://host2:9090"        (mirroring)
 *                  - "file:///data,ost://host:9090"              (locality)
 * @param info      Out-parameter written exactly once, immediately before
 *                  @p cb is invoked: the location's space information on
 *                  success. Left untouched on error, and never written at
 *                  all if the lookup is never queued (see the return value
 *                  below).
 * @param cb        Callback invoked on completion.
 *                  - @p result is zero on success, or a negative errno on
 *                    failure (@c -EINVAL for invalid location syntax --
 *                    e.g. malformed URI, empty list, duplicate URIs --,
 *                    @c -ENOENT if the location does not exist or is
 *                    unreachable, @c -EIO for a network/filesystem error,
 *                    @c -EACCES if permission was denied).
 *                  - @p data is the same pointer passed as @p data below.
 *                  - Return zero on success. A negative errno value signals
 *                    an error back into the I/O completion machinery.
 * @param data      User-defined context pointer passed unchanged to @p cb.
 *
 * @return 0 if the lookup was successfully queued; negative errno on
 *         immediate failure (in which case neither @p info nor @p cb is
 *         ever touched). The actual result is delivered via @p info/@p cb.
 *
 * @see RawstorLocationInfo
 * @see Location and Target documentation in Rawstor user guide:
 * https://github.com/rawstor/librawstor/blob/main/docs/concepts.md
 */
int rawstor_location_info(
    RawIOQueue* queue, const char* location, struct RawstorLocationInfo* info,
    int (*cb)(ssize_t result, void* data), void* data
) RAWSTOR_NOEXCEPT;

/**
 * @brief Asynchronously list objects stored at the given location.
 *
 * This function retrieves a list of object identifiers (full target strings)
 * stored at the specified @p location. The location must be a comma separated
 * list of valid backend URI as described in the Locations and Targets
 * documentation. The function supports pagination via the @p token parameter,
 * allowing the caller to iterate over large sets of objects.
 *
 * The objects are returned in lexicographic order by their UUID. The
 * @p limit parameter restricts the maximum number of objects returned in a
 * single call. If @p limit is 0, the backend chooses an appropriate number
 * of objects to return. The backend may enforce its own maximum limit
 * (e.g., via the @c RAWSTOR_OPTS_LIST_LIMIT environment variable on the
 * server side) that caps the actual number of strings returned, regardless
 * of the @p limit value specified by the caller. If the number of objects
 * available exceeds the effective limit (either specified by the caller or
 * chosen by the backend), the function fills the @p token with an opaque
 * pagination token that must be passed in the subsequent call to continue
 * iteration. When the end of the list is reached, the token is set to an
 * empty state (as determined by @ref rawstor_pagination_token_empty).
 *
 * The caller is responsible for freeing the returned string list using
 * @ref rawstor_string_list_delete. The pagination token is a plain structure
 * of fixed size (16 bytes) and does not require explicit deallocation;
 * it should be zero‑initialized before the first call.
 *
 * This function returns immediately; the actual result is reported via
 * @p cb once the operation completes.
 *
 * @param queue     Queue used to drive the asynchronous listing.
 * @param location  Location string specifying the backend and endpoint
 *                  (e.g., "ost://host:port" or "file:///path"). Must not be
 *                  NULL and must be a valid location as per the library's
 *                  format. The behaviour is identical to the @p location
 *                  parameter of @ref rawstor_location_create.
 * @param limit     Maximum number of objects to return in this call. If 0, the
 *                  backend chooses the number of objects to return. The actual
 *                  number of objects returned may also be limited by the
 *                  backend's internal configuration (e.g., the
 *                  @c RAWSTOR_OPTS_LIST_LIMIT environment variable on the
 *                  server side).
 * @param targets   Out-parameter written exactly once, immediately before
 *                  @p cb is invoked: on success, a pointer to a newly
 *                  allocated @ref RawstorStringList. The list contains full
 *                  target strings (e.g., "ost://host:port/<uuid>") for each
 *                  object. The caller must destroy the list using
 *                  @ref rawstor_string_list_delete when it is no longer
 *                  needed. Left untouched on error, and never written at all
 *                  if the listing is never queued (see the return value
 *                  below).
 * @param token     Input/Output parameter for pagination. On the first call,
 *                  the caller must zero‑initialize the structure (e.g.,
 *                  `RawstorPaginationToken token = {};`). On success, the
 *                  function fills the token with an opaque value (before
 *                  @p cb is invoked) if more objects are available, or sets
 *                  it to an empty state otherwise (checkable via
 *                  @ref rawstor_pagination_token_empty). The caller must
 *                  pass the same token structure (with the value returned
 *                  from the previous call) in subsequent calls to retrieve
 *                  the next page. The token is opaque and must not be
 *                  modified by the caller. Must stay valid until @p cb runs.
 * @param cb        Callback invoked on completion.
 *                  - @p result is zero on success (the @p targets list and
 *                    @p token are valid), or a negative errno on failure
 *                    (@c -EINVAL for invalid @p location, @c -ENOMEM if
 *                    allocating the list failed, @c -ENOENT if @p location
 *                    does not exist or is unreachable, @c -EIO for a
 *                    network/filesystem error, @c -EACCES if permission was
 *                    denied). The function may report a partial listing even
 *                    on failure (e.g. if a backend becomes unavailable
 *                    mid‑iteration); callers should not rely on @p targets/
 *                    @p token when @p result is negative.
 *                  - @p data is the same pointer passed as @p data below.
 *                  - Return zero on success. A negative errno value signals
 *                    an error back into the I/O completion machinery.
 * @param data      User-defined context pointer passed unchanged to @p cb.
 *
 * @return 0 if the listing was successfully queued; negative errno on
 *         immediate failure (in which case neither @p targets, @p token, nor
 *         @p cb is ever touched). The actual result is delivered via
 *         @p targets/@p token/@p cb.
 *
 * @note If an invalid or corrupted token is passed (e.g., from a previous
 *       session or after modifications to the storage), the behaviour is
 *       undefined; the function may return incomplete or inconsistent results.
 *
 * @note Objects inserted into the already‑retrieved portion of the list
 *       between calls will not be visible in subsequent iterations; the
 *       token‑based pagination ensures consistency within the current
 *       iteration session.
 *
 * @see rawstor_string_list_delete
 * @see rawstor_pagination_token_empty
 * @see rawstor_location_create
 * @see Locations and Targets:
 * https://github.com/rawstor/librawstor/blob/main/docs/concepts.md
 */
/**
 * @brief The account that owns an object created without naming one, as a UUID
 *        string (docs/accounts.md).
 *
 * A target names its owner as user information. An address without user
 * information stands for the default account.
 */
#define RAWSTOR_DEFAULT_ACCOUNT "00000000-0000-0000-0000-000000000001"

/**
 * @brief Asynchronously list the locations of an MDS topology: the places an
 *        object's chunks can live.
 *
 * @p location must name exactly one `mds://` URI; -ENOTSUP otherwise. @p
 * locations receives the location URI of each entry of the topology, in
 * ascending order of the entries' topology ids. Free the list with @ref
 * rawstor_string_list_delete.
 *
 * Paginated like @ref rawstor_location_list: start with an empty token, and
 * pass the token returned by a call to the next one until
 * @ref rawstor_pagination_token_empty says nothing is left.
 *
 * @param queue      RawIO queue.
 * @param location   `mds://` location.
 * @param limit      Most locations to return; 0 means the library default.
 * @param locations  Receives the list on success.
 * @param token      In: where to resume (empty to start). Out: where the next
 *                   page resumes, empty after the last one. Must stay valid
 *                   until @p cb runs.
 * @param cb         Completion callback; @c result is 0 or a negative errno.
 * @param data       Passed to @p cb.
 *
 * @return 0 if @p cb will be invoked, a negative errno on immediate failure.
 */
int rawstor_location_topology(
    RawIOQueue* queue, const char* location, unsigned int limit,
    RawstorStringList** locations, RawstorPaginationToken* token,
    int (*cb)(ssize_t result, void* data), void* data
) RAWSTOR_NOEXCEPT;

/**
 * @brief Asynchronously list the objects of a location.
 *
 * @p targets receives the target of each object. A target names the account
 * that owns its object as user information
 * (`ost://<account>@host:port/<uuid>`), and none for an object of the default
 * account; @ref rawstor_target_account reads it back. Free the list with @ref
 * rawstor_string_list_delete.
 *
 * Only the objects of the account @p location names as user information
 * (`ost://<account>@host:port`) are listed (docs/accounts.md); a location
 * without one lists every object of the store.
 *
 * @param queue     Queue used to drive the asynchronous listing.
 * @param location  Location whose objects to list.
 * @param limit     Most objects to return; 0 for the library's default.
 * @param targets   Receives the list of targets on success.
 * @param token     Pagination cursor, updated to the next page's; empty once
 *                  nothing is left.
 * @param cb        Completion callback; its result is zero or a negative
 *                  errno.
 * @param data      Context pointer passed unchanged to @p cb.
 *
 * @return 0 if @p cb will be invoked, a negative errno on immediate failure.
 */
int rawstor_location_list(
    RawIOQueue* queue, const char* location, unsigned int limit,
    RawstorStringList** targets, RawstorPaginationToken* token,
    int (*cb)(ssize_t result, void* data), void* data
) RAWSTOR_NOEXCEPT;

/**
 * @brief Asynchronously list the objects that have a slot or a version member
 *        on one location of an MDS topology.
 *
 * @p location must name exactly one `mds://` URI, and @p held_by the topology
 * id (UUID) of one entry of its topology, or the location URI of one, as @ref
 * rawstor_location_topology lists it (a password in the user information is
 * ignored). @p targets receives the target of each object, as @ref
 * rawstor_location_list does, and the list is paged the same way. It is what
 * the location still holds: the objects to move before it can leave the
 * topology (docs/migration.md). An object appears once, however many of its
 * chunks and versions are there. -ENOENT for a location the topology does not
 * have, -EINVAL for an empty @p held_by or a
 * @p location that is not an MDS.
 *
 * @param queue     Queue used to drive the asynchronous listing.
 * @param location  `mds://` location.
 * @param held_by   Topology id or location URI of the topology entry.
 * @param limit     Most objects to return; 0 for the library's default.
 * @param targets   Receives the list of targets on success.
 * @param token     Pagination cursor, updated to the next page's; empty once
 *                  nothing is left.
 * @param cb        Completion callback; its result is zero or a negative
 *                  errno.
 * @param data      Context pointer passed unchanged to @p cb.
 *
 * @return 0 if @p cb will be invoked, a negative errno on immediate failure.
 */
int rawstor_location_list_held(
    RawIOQueue* queue, const char* location, const char* held_by,
    unsigned int limit, RawstorStringList** targets,
    RawstorPaginationToken* token, int (*cb)(ssize_t result, void* data),
    void* data
) RAWSTOR_NOEXCEPT;

/**
 * @brief Asynchronously move every slot off one location of an MDS topology.
 *
 * Migrates each object that has a slot or a version member on the entry
 * @p from names, one after another (docs/migration.md): the MDS places the new
 * members and the objects stay open and writable. Repeating the call after it
 * was stopped or killed takes up what is left. Close the entry to new
 * placement first (`--weight 0` on its OST), or the MDS may place chunks back
 * on it. How many chunks change at a time and how many times each is tried
 * are the process's settings (RawstorOpts::reconfigure_parallel and
 * reconfigure_attempts).
 *
 * A @p location that names an account (docs/accounts.md) moves the objects
 * of that account only, one that names none moves every object: the entry
 * holds nothing only once the latter has run.
 *
 * @param queue     Queue used to drive the asynchronous operation.
 * @param location  Exactly one `mds://` location.
 * @param from      The entry to empty, by its location URI as
 *                  @ref rawstor_location_topology lists it, or by its
 *                  topology id (UUID). A URI that several entries are at is
 *                  -EINVAL: name the one by its id.
 * @param dead      Non-zero when the entry is gone for good and will not
 *                  come back: its copies are never asked, never a source of
 *                  data and not released, and the members of each chunk that
 *                  stay must be a majority of the voters it had, or the chunk
 *                  is left as it is, logged, and the call ends with
 *                  -ECANCELED. A chunk whose only copy was there has no data
 *                  to move and fails the same way. Zero asks every member.
 * @param cancel    NULL, or a flag the caller sets (from a signal handler,
 *                  say) to stop the run, with an atomic store: no object is
 *                  started after that, and the chunk plans under way are given
 *                  up or finished as for @ref rawstor_target_migrate.
 * @param progress  NULL, or called after each object with the number of
 *                  objects dealt with and the number the location held when
 *                  the run began; @p data is passed unchanged.
 * @param cb        Completion callback.
 *                  - @p result is the number of chunks moved, or a negative
 *                    errno: -ENOENT for an entry the topology does not have,
 *                    -ECANCELED when a chunk could not be moved, a stopped
 *                    run left some where they were, or the entry still holds
 *                    an object (a busy one, or versions): each is logged and
 *                    another call takes it up.
 * @param data      Context pointer passed unchanged to @p cb and @p progress.
 *
 * @return 0 if @p cb will be invoked, a negative errno on immediate failure.
 */
int rawstor_location_drain(
    RawIOQueue* queue, const char* location, const char* from, int dead,
    const volatile int* cancel,
    void (*progress)(uint64_t done, uint64_t total, void* data),
    int (*cb)(ssize_t result, void* data), void* data
) RAWSTOR_NOEXCEPT;

/**
 * @brief Asynchronously create an empty object at the specified location
 *        with optional UUID, and return the constructed target string.
 *
 * This function creates a new object at the given @p location. If @p uuid is
 * NULL, the library automatically generates a unique UUID for the object;
 * otherwise, the provided UUID is used. The object metadata (size, etc.) is
 * provided via the @p spec structure.
 *
 * The account @p location names as user information owns the object, and the
 * default account when it names none (docs/accounts.md); the target names its
 * owner the same way, and none for the default account.
 *
 * The function constructs the full target identifier from @p location and
 * @p uuid according to the library's target format (e.g.,
 * "ost://host:port/<uuid>") -- this requires no I/O, so it happens
 * synchronously, before this call even returns. It then attempts to copy the
 * resulting string into the caller‑supplied buffer @p target of size @p size
 * bytes, **including** the terminating null character.
 *
 * The result delivered via @p cb follows the semantics of `snprintf()`:
 * - If the entire target string fits in the buffer, the full string
 *   (including the null terminator) is written to @p target synchronously
 *   (before this call returns), and the object creation itself is queued;
 *   @p cb eventually reports the number of characters that would have been
 *   written (excluding the terminating null) -- always non-negative, and
 *   less than @p size -- once the object is actually created, or a negative
 *   errno if that fails.
 * - If the buffer is too small to hold the complete target string, the
 *   object is **not** created, no data is written to @p target (or the
 *   buffer may be left unchanged), and -- since nothing needed to be queued
 *   -- @p cb is invoked synchronously, from within this same call, with the
 *   number of characters that would have been required (excluding the null
 *   terminator; always non-negative, and greater than or equal to @p size).
 *   This is exactly the same behaviour as `snprintf()` when the buffer is
 *   too small, except that here the object creation is aborted and the
 *   value is reported through @p cb rather than this call's own return
 *   value.
 * - On other errors (e.g., invalid parameters, memory allocation failure, I/O
 *   problems), @p cb receives a negative errno.
 *
 * @param queue     Queue used to drive the asynchronous create.
 * @param location  Location string specifying the backend and endpoint
 *                  (e.g., "ost://host:port"). Must not be NULL and must be a
 *                  valid location as per the library's format.
 * @param uuid      UUID string for the object. If NULL, a UUID is automatically
 *                  generated. If not NULL, it must be a valid UUID string.
 *                  Only read while this call is being queued -- need not
 *                  stay valid until @p cb runs.
 * @param spec      Pointer to a RawstorObjectSpec structure containing the
 *                  desired object metadata (e.g., size in bytes). The size
 *                  field must be set to the expected size of the object.
 *                  Only read while this call is being queued -- need not
 *                  stay valid until @p cb runs.
 * @param target    Output buffer that will receive the full target string
 *                  (e.g., "ost://host:port/<uuid>"). May be NULL only when
 *                  @p size is 0. Filled
 *                  synchronously (before this call returns) whenever the
 *                  string fits, whether or not the create itself later
 *                  succeeds.
 * @param size      Size of the @p target buffer in bytes, including space for
 *                  the terminating null character. The buffer must be large
 *                  enough to hold the complete string; if not, the object is
 *                  not created and the required length is reported via
 *                  @p cb.
 * @param cb        Callback invoked on completion (synchronously, from
 *                  within this same call, when @p target was too small --
 *                  see above -- or otherwise once the actual create
 *                  completes).
 *                  - @p result is the target string's length (see above) on
 *                    success or when @p target was too small, or a negative
 *                    errno on failure (e.g. @c -EINVAL for invalid
 *                    parameters, @c -ENOMEM, @c -EIO, etc;
 *                    implementation‑defined beyond that).
 *                  - @p data is the same pointer passed as @p data below.
 *                  - Return zero on success. A negative errno value signals
 *                    an error back into the I/O completion machinery.
 * @param data      User-defined context pointer passed unchanged to @p cb.
 *
 * @return 0 if @p cb has been (or will be) invoked -- whether synchronously
 *         (buffer too small) or once the create completes; negative errno on
 *         immediate failure (e.g. invalid @p uuid, malformed @p location),
 *         in which case @p cb is never invoked.
 *
 * @see RawstorObjectSpec
 * @see rawstor_target_create
 * @see Locations and Targets:
 * https://github.com/rawstor/librawstor/blob/main/docs/concepts.md
 */
int rawstor_location_create(
    RawIOQueue* queue, const char* location, const char* uuid,
    const struct RawstorObjectSpec* spec, char* target, size_t size,
    int (*cb)(ssize_t result, void* data), void* data
) RAWSTOR_NOEXCEPT;

/**
 * @brief Asynchronously create an object at a location from the contents of
 *        a file, and return the resulting target string.
 *
 * What rawstor_target_create_from_file() does for a target that is already
 * known, this does for a @p location and a @p uuid, as rawstor_location_
 * create() does for an empty object: the target string -- @p location with
 * @p uuid (a fresh UUIDv7 when NULL) spliced onto every URI, and the
 * owner's account named as rawstor_location_create() names it -- is written
 * into @p target before this call returns, before any I/O, and then the
 * object is created and filled. @p spec is as for
 * rawstor_target_create_from_file(): @p spec->width is mandatory,
 * @p spec->size 0 is the size of the file (rounded up to @p spec->chunk_size
 * for an mds:// location). For a location that is not an mds:// one,
 * @p spec->chunk_size splits the object into chunks of that size as
 * rawstor_location_create() does, which needs an explicit @p spec->size.
 *
 * The callback reports progress exactly as rawstor_target_export() describes
 * it: a percentage from 0 to 99 any number of times, each at most once and in
 * increasing order, then 100 on success or a negative errno on failure, either
 * being the last call. Unlike rawstor_location_create()'s, it never carries
 * the length of the target string, which is known when this call returns.
 *
 * @param queue     Queue used to drive the asynchronous operation.
 * @param location  Location, as for rawstor_location_create().
 * @param uuid      UUID of the new object, or NULL to generate one.
 * @param path      Source file: a regular file or a block device. Copied
 *                  before this call returns.
 * @param spec      The object's shape. Only read during this call.
 * @param target    Output buffer for the new object's target string, written
 *                  before this call returns. Size it as for
 *                  rawstor_location_create() (e.g. 65536 bytes).
 * @param size      Size of @p target in bytes, with the terminating null.
 * @param cancel    NULL, or a flag the caller sets to stop the operation, see
 *                  "Cancelling" at rawstor_target_export(). A cancelled
 *                  operation removes the object it created.
 * @param cb        Callback, as described above.
 * @param data      Passed to @p cb.
 *
 * @return 0 if the operation was started; a negative errno otherwise, in
 *         which case @p cb is never invoked: @c -EINVAL for a bad
 *         @p location, @p uuid or @p path, @c -ENAMETOOLONG if the target
 *         string does not fit @p target (nothing is created).
 *
 * @see rawstor_location_create
 * @see rawstor_target_create_from_file
 * @see rawstor_location_create_from_target
 */
int rawstor_location_create_from_file(
    RawIOQueue* queue, const char* location, const char* uuid, const char* path,
    const struct RawstorObjectSpec* spec, char* target, size_t size,
    const volatile int* cancel, int (*cb)(ssize_t result, void* data),
    void* data
) RAWSTOR_NOEXCEPT;

/**
 * @brief Asynchronously create an object at a location as a copy of another
 *        object, or of one of its versions, and return the resulting target
 *        string.
 *
 * Same as rawstor_location_create_from_file(), with @p source -- opened
 * read-only -- as the data, as for rawstor_target_create_from_target().
 *
 * @param queue     Queue used to drive the asynchronous operation.
 * @param location  Location, as for rawstor_location_create().
 * @param uuid      UUID of the new object, or NULL to generate one.
 * @param source    Object (or bound version) to copy.
 * @param spec      The new object's shape. Only read during this call.
 * @param target    Output buffer for the new object's target string.
 * @param size      Size of @p target in bytes, with the terminating null.
 * @param cancel    As for rawstor_location_create_from_file().
 * @param cb        Callback; see rawstor_location_create_from_file().
 * @param data      Passed to @p cb.
 *
 * @return As for rawstor_location_create_from_file().
 *
 * @see rawstor_location_create
 * @see rawstor_target_create_from_target
 */
int rawstor_location_create_from_target(
    RawIOQueue* queue, const char* location, const char* uuid,
    const char* source, const struct RawstorObjectSpec* spec, char* target,
    size_t size, const volatile int* cancel,
    int (*cb)(ssize_t result, void* data), void* data
) RAWSTOR_NOEXCEPT;

#ifdef __cplusplus
}
#endif

#endif // RAWSTOR_LOCATION_H
