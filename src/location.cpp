#include "location.hpp"

#include "image.hpp"
#include "opts.h"
#include "slot.hpp"
#include "target.hpp"

#include <rawstor/list.h>

#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/list.h>
#include <rawstd/logging.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <algorithm>
#include <exception>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

void validate_not_empty(const std::vector<rawstd::URI>& uris) {
    if (!uris.empty()) {
        return;
    }

    rawstd_error("Empty uri list\n");
    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
}

void validate_different_uris(const std::vector<rawstd::URI>& uris) {
    if (uris.empty()) {
        return;
    }

    std::set<rawstd::URI> seen;
    for (const auto& uri : uris) {
        if (seen.find(uri) != seen.end()) {
            rawstd_error("Different uris expected\n");
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        seen.insert(uri);
    }
}

// Location::create()'s own target-string construction, shared with
// rawstor_location_create()'s C ABI below (which can't just call
// Location::create() itself -- it needs the built string's own length
// synchronously, before any I/O, for its snprintf()-style contract).
// sp.chunk_size splits sp.size into size / chunk_size chunks, each
// mirrored across every URI in `uris` at its own offset -- the same
// (offset, mirror) shape a hand-built multi-offset -t/--target TARGET
// already names, so Target::create() (target.cpp) handles the actual
// per-chunk size split (and the chunk_size-must-be-a-power-of-two-
// dividing-size checks) identically either way. 0 (the default) means the
// ordinary single-chunk case, one chunk spanning the whole object.
// Every offset is stamped explicitly, even "0" -- Location::list()'s own
// returned target strings always do (its own doc comment above), and a
// caller comparing a freshly created target against one just listed
// (pyrawstor's own Target.__eq__, a raw string compare) needs the two to
// actually match.
//
// Never split (or offset-stamped) for mds://: an mds:// URI already
// names a whole object (docs/mds.md), and mds::Backend::create() does
// its own placement-driven chunking internally, off sp.size/sp.chunk_size
// directly, given exactly one whole-object call -- splitting or stamping
// an offset here too would make Target::create()'s own per-group fan-out
// call it more than once, each time with only that one group's own
// reduced chunk_sp.size. Location::list() likewise lists an mds:// object
// as its id alone, so a created target and a listed one still match.
std::vector<rawstd::URI> build_create_uris(
    const std::vector<rawstd::URI>& uris, const RawstdUUIDString& uuid_string,
    const RawstorObjectSpec& sp
) {
    bool is_mds = uris.size() == 1 && uris.front().scheme() == "mds";
    uint64_t num_chunks =
        (!is_mds && sp.chunk_size != 0 && sp.chunk_size < sp.size)
            ? sp.size / sp.chunk_size
            : 1;

    std::vector<rawstd::URI> ret;
    ret.reserve(uris.size() * num_chunks);
    for (uint64_t i = 0; i < num_chunks; ++i) {
        for (const auto& uri : uris) {
            rawstd::URI target(uri, uuid_string);
            if (!is_mds) {
                std::ostringstream oss;
                oss << std::hex << i * sp.chunk_size;
                target = rawstd::URI(target, oss.str());
            }
            ret.push_back(std::move(target));
        }
    }
    return ret;
}

// Accounts (docs/accounts.md): the account of a location is the user
// information of its URI, optional; the nil UUID stands for "no account".

// The account `uri` names, none without user information, EINVAL for anything
// that is not a UUID.
std::optional<RawstdUUID> account_of(const rawstd::URI& uri) {
    const std::string& name = uri.username();
    if (name.empty()) {
        return std::nullopt;
    }
    RawstdUUID id;
    if (rawstd_uuid_from_string(&id, name.c_str()) < 0) {
        // Not the whole URI: its user information may carry a password.
        rawstd_error(
            "%s://%s%s: account \"%s\" is not a UUID\n", uri.scheme().c_str(),
            uri.host().c_str(), uri.path().str().c_str(), name.c_str()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    return id;
}

// The account that owns what is created without naming one.
RawstdUUID default_account() {
    RawstdUUID id;
    rawstd_uuid_from_string(&id, RAWSTOR_DEFAULT_ACCOUNT);
    return id;
}

// The account an address names for an object owned by `owner`: none for the
// default account, which an address without one stands for.
std::optional<RawstdUUID> named_account(const RawstdUUID& owner) {
    RawstdUUID fallback = default_account();
    if (rawstd_uuid_cmp(&owner, &fallback) == 0) {
        return std::nullopt;
    }
    return owner;
}

// `uri` with `account` as its user information, none for no account.
rawstd::URI
with_account(const rawstd::URI& uri, const std::optional<RawstdUUID>& account) {
    std::string info;
    if (account) {
        RawstdUUIDString text;
        rawstd_uuid_to_string(&*account, &text);
        info = text;
    }
    std::string ret = uri.scheme() + "://";
    if (!info.empty()) {
        ret += info + "@";
    }
    ret += uri.host() + uri.path().str();
    if (!uri.query().str().empty()) {
        ret += "?" + uri.query().str();
    }
    if (!uri.fragment().empty()) {
        ret += "#" + uri.fragment();
    }
    return rawstd::URI(ret);
}

// `uri` as the address of an object owned by `owner`: it names the owner, the
// default account by naming none.
rawstd::URI address_of(const rawstd::URI& uri, const RawstdUUID& owner) {
    return with_account(uri, named_account(owner));
}

// The same for every URI of one object.
std::vector<rawstd::URI>
address_of(const std::vector<rawstd::URI>& uris, const RawstdUUID& owner) {
    std::vector<rawstd::URI> ret;
    ret.reserve(uris.size());
    for (const rawstd::URI& uri : uris) {
        ret.push_back(address_of(uri, owner));
    }
    return ret;
}

// RawstorPaginationToken now holds exactly a RawstdUUID's own bytes --
// direct copies, not an encoding of anything.
RawstdUUID decode_token(const RawstorPaginationToken& token) {
    RawstdUUID ret;
    memcpy(ret.bytes, token.bytes, sizeof(ret.bytes));
    return ret;
}

void encode_token(const RawstdUUID& id, RawstorPaginationToken& token) {
    memcpy(token.bytes, id.bytes, sizeof(id.bytes));
}

// One URI's worth of Location::info() work: connect a single-session
// Slot just for this call, do the one metadata op, close it again --
// failed or not (co_await isn't allowed inside a catch block, so the
// failure is only recorded there and rethrown after the close).
// Factored out so info()/list() can fan these out across every URI via
// rawstd::gather() instead of awaiting them one at a time.
rawstd::Task<RawstorLocationInfo>
info_one(rawio::Queue& queue, const rawstd::URI& location) {
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, location);
    RawstorLocationInfo ret{};
    std::exception_ptr error;
    try {
        ret = co_await slot->info();
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return ret;
}

// Location::list()'s per-URI result: the ChunkGroups it found plus the
// pagination token it reported (seeded from the caller's incoming token,
// same as the old sequential loop's per-iteration `loc_token` local) --
// .first/.second are unpacked back into those same names via structured
// bindings at every call site below, so the pair itself never needs to
// be read directly.
rawstd::Task<std::pair<std::vector<rawstor::ChunkGroup>, RawstdUUID>> list_one(
    rawio::Queue& queue, const rawstd::URI& location, unsigned int limit,
    RawstdUUID token, std::string held_by
) {
    std::pair<std::vector<rawstor::ChunkGroup>, RawstdUUID> ret;
    ret.second = token;
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, location);
    std::exception_ptr error;
    try {
        co_await slot->list_chunks(
            RawstdUUID{}, limit, ret.first, ret.second, account_of(location),
            RawstdUUID{}, held_by
        );
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return ret;
}

// C ABI adapter for rawstor_location_info(): `loc`/`queue` are captured by
// value/pointer into the coroutine's own frame rather than taken as a
// pre-built Task<RawstorLocationInfo> -- unlike ost/src/client.cpp's own
// launch-a-Task style adapters, Location::info() itself needs to be
// *called* from inside a coroutine that survives the whole await (a
// reference parameter to a coroutine isn't lifetime-extended past the
// initiating call the way an ordinary function's would be -- see co_
// target_open()'s own doc comment in ost/src/client.cpp for the general
// hazard), so this one calls it itself instead of receiving an
// already-submitted Task from its own (synchronous) caller. `info` is
// written exactly once, immediately before `cb` runs (same out-parameter
// convention as every other async rawstor_*() call in this codebase).
rawstd::DetachedTask launch_info_op_coro(
    rawstor::Location loc, rawio::Queue* queue, RawstorLocationInfo* info,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        *info = co_await loc.info(*queue);
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

void launch_info_op(
    rawstor::Location loc, rawio::Queue* queue, RawstorLocationInfo* info,
    int (*cb)(ssize_t result, void* data), void* data
) {
    launch_info_op_coro(std::move(loc), queue, info, cb, data);
    rawstd::DetachedTask::rethrow_if_pending();
}

// C ABI adapter for rawstor_location_list(): same "call Location::list()
// itself" shape as launch_info_op_coro() above and for the same reason
// (`targets`); `list_targets` is a coroutine-frame-local Location::list()
// fills, converted into the RawstorStringList* handed to `*targets` here
// -- exactly the post-processing rawstor_location_list()'s old
// synchronous body used to do right after its own run(), just moved to
// run after the now-async co_await instead.
rawstd::DetachedTask launch_list_op_coro(
    rawstor::Location loc, rawio::Queue* queue, unsigned int limit,
    std::string held_by, RawstorStringList** targets,
    RawstorPaginationToken* token, int (*cb)(ssize_t result, void* data),
    void* data
) {
    ssize_t result = 0;
    RawstorStringList* list = nullptr;
    try {
        std::list<rawstor::Target> list_targets;
        co_await loc.list(*queue, limit, list_targets, *token, held_by);

        list = (RawstorStringList*)rawstd_list_create(sizeof(const char*));
        if (list == nullptr) {
            throw std::bad_alloc();
        }
        for (const auto& t : list_targets) {
            std::string target = rawstd::URI::uris(t.uris());

            char* str = (char*)malloc(target.length() + 1);
            if (str == nullptr) {
                RAWSTD_THROW_ERRNO();
            }
            memcpy(str, target.c_str(), target.length() + 1);

            char** it = (char**)rawstd_list_append((RawstdList*)list);
            if (it == nullptr) {
                free(str);
                RAWSTD_THROW_ERRNO();
            }
            *it = str;
        }

        *targets = list;
    } catch (const std::system_error& e) {
        rawstor_string_list_delete(list);
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        rawstor_string_list_delete(list);
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        rawstor_string_list_delete(list);
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        rawstor_string_list_delete(list);
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

void launch_list_op(
    rawstor::Location loc, rawio::Queue* queue, unsigned int limit,
    const std::string& held_by, RawstorStringList** targets,
    RawstorPaginationToken* token, int (*cb)(ssize_t result, void* data),
    void* data
) {
    launch_list_op_coro(
        std::move(loc), queue, limit, held_by, targets, token, cb, data
    );
    rawstd::DetachedTask::rethrow_if_pending();
}

// Location::locations() as a RawstorStringList of location URIs, for
// rawstor_location_topology(); same launch-a-coroutine shape as
// launch_list_op_coro() above.
rawstd::DetachedTask launch_topology_op_coro(
    rawstor::Location loc, rawio::Queue* queue, unsigned int limit,
    RawstorStringList** locations, RawstorPaginationToken* token,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    RawstorStringList* list = nullptr;
    try {
        std::vector<std::string> found;
        std::vector<RawstdUUID> found_ids;
        co_await loc.locations(*queue, limit, found, found_ids, *token);

        list = (RawstorStringList*)rawstd_list_create(sizeof(const char*));
        if (list == nullptr) {
            throw std::bad_alloc();
        }
        for (const std::string& location : found) {
            char* str = (char*)malloc(location.size() + 1);
            if (str == nullptr) {
                RAWSTD_THROW_ERRNO();
            }
            memcpy(str, location.c_str(), location.size() + 1);

            char** it = (char**)rawstd_list_append((RawstdList*)list);
            if (it == nullptr) {
                free(str);
                RAWSTD_THROW_ERRNO();
            }
            *it = str;
        }

        *locations = list;
    } catch (const std::system_error& e) {
        rawstor_string_list_delete(list);
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        rawstor_string_list_delete(list);
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        rawstor_string_list_delete(list);
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        rawstor_string_list_delete(list);
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// rawstor_location_drain(): the number of chunks moved, or -ECANCELED when
// some could not be.
rawstd::DetachedTask launch_drain_op_coro(
    rawstor::Location loc, rawio::Queue* queue, std::string from, bool dead,
    unsigned int parallel, unsigned int attempts,
    std::function<bool()> cancelled,
    std::function<void(uint64_t, uint64_t)> progress,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        const rawstor::MigrateResult done = co_await loc.drain(
            *queue, from, parallel, attempts, cancelled, progress, dead
        );
        for (uint64_t offset : done.failed) {
            rawstd_error(
                "Chunk at %llu was not moved\n",
                static_cast<unsigned long long>(offset)
            );
        }
        if (done.left != 0) {
            rawstd_error(
                "Stopped: %llu chunk(s) or object(s) left as they were\n",
                static_cast<unsigned long long>(done.left)
            );
        }
        if (done.held != 0) {
            rawstd_error(
                "The location still holds %llu object(s)\n",
                static_cast<unsigned long long>(done.held)
            );
        }
        result = done.failed.empty() && done.left == 0 && done.held == 0
                     ? static_cast<ssize_t>(done.moved)
                     : -ECANCELED;
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// C ABI adapter for rawstor_location_create()'s actual object-creation
// step, once the target string is already known to fit the caller's
// buffer (see rawstor_location_create() itself for the synchronous,
// no-I/O-needed length computation and the too-small case, which never
// reaches this at all). `length` is threaded through as the success
// result -- rawstor_location_create() keeps its snprintf()-style
// contract (the target string's length, always < the buffer size on
// success) even though the actual CREATE is now asynchronous.
rawstd::DetachedTask launch_create_op_coro(
    rawstor::Target t, rawio::Queue* queue, RawstorObjectSpec spec,
    ssize_t length, int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = length;
    try {
        co_await t.create(*queue, spec);
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

void launch_create_op(
    rawstor::Target t, rawio::Queue* queue, const RawstorObjectSpec& spec,
    ssize_t length, int (*cb)(ssize_t result, void* data), void* data
) {
    launch_create_op_coro(std::move(t), queue, spec, length, cb, data);
    rawstd::DetachedTask::rethrow_if_pending();
}

// What creating an object at `location` under `uuid` (generated when NULL)
// comes to: the URIs of its chunks and the target string that names them.
struct CreatePlan {
    std::vector<rawstd::URI> uris;
    std::string target;
};

CreatePlan plan_create(
    const char* location, const char* uuid, const RawstorObjectSpec& sp
) {
    RawstdUUID id;
    int res;

    if (uuid == nullptr) {
        res = rawstd_uuid7_init(&id);
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
    } else {
        res = rawstd_uuid_from_string(&id, uuid);
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
    }

    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    CreatePlan plan;
    plan.uris = build_create_uris(rawstd::URI::uriv(location), uuid_string, sp);
    plan.target = rawstd::URI::uris(
        address_of(plan.uris, rawstor::Target(plan.uris).owner())
    );
    return plan;
}

// Shared by rawstor_location_create_from_file()/_target(): the target string
// is written into `target` before anything starts, as rawstor_location_
// create() does, and `start` begins the actual creation and fill. A target
// that does not fit is -ENAMETOOLONG: the callback of these functions reports
// progress, so it cannot carry the length that rawstor_location_create()'s
// does.
template <typename Start>
int create_from_location(
    const char* location, const char* uuid, const RawstorObjectSpec* spec,
    char* target, size_t size, Start&& start
) noexcept {
    try {
        RawstorObjectSpec sp = spec != nullptr ? *spec : RawstorObjectSpec{};
        CreatePlan plan = plan_create(location, uuid, sp);
        if (size == 0 || target == nullptr || plan.target.size() >= size) {
            return -ENAMETOOLONG;
        }
        memcpy(target, plan.target.c_str(), plan.target.size() + 1);
        return start(rawstor::Target(plan.uris), sp);
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc&) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

} // namespace

namespace rawstor {

rawstd::Task<void> Location::locations(
    rawio::Queue& queue, unsigned int limit,
    std::vector<std::string>& locations, std::vector<RawstdUUID>& ids,
    RawstorPaginationToken& token
) const {
    if (_uris.size() != 1 || _uris.front().scheme() != "mds") {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    if (limit == 0) {
        limit = rawstor_opts_list_limit();
    } else {
        limit = std::min(limit, rawstor_opts_list_limit());
    }

    RawstdUUID token_id = decode_token(token);
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, _uris.front());
    std::exception_ptr error;
    try {
        co_await slot->list_locations(limit, locations, ids, token_id);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    // As a URI prints, without the password its user information may carry.
    for (std::string& location : locations) {
        location = rawstd::URI(location).str();
    }
    encode_token(token_id, token);
}

rawstd::Task<MigrateResult> Location::drain(
    rawio::Queue& queue, const std::string& from, unsigned int parallel,
    unsigned int attempts, const std::function<bool()>& cancelled,
    const std::function<void(uint64_t done, uint64_t total)>& progress,
    bool dead
) const {
    // The entry: by id when `from` is a UUID, else by the URI it prints as.
    RawstdUUID wanted{};
    const bool by_id = rawstd_uuid_from_string(&wanted, from.c_str()) == 0;
    // Credentials, a trailing slash and the like do not tell two URIs apart.
    const std::string canonical =
        by_id ? std::string() : rawstd::URI(from).canonical();
    RawstdUUID id{};
    bool found = false;
    RawstorPaginationToken token{};
    do {
        std::vector<std::string> locations;
        std::vector<RawstdUUID> ids;
        co_await this->locations(queue, 0, locations, ids, token);
        for (size_t i = 0; i < locations.size(); ++i) {
            const bool matches =
                by_id ? rawstd_uuid_cmp(&ids[i], &wanted) == 0
                      : rawstd::URI(locations[i]).canonical() == canonical;
            if (!matches) {
                continue;
            }
            if (found) {
                rawstd_error(
                    "Several entries of the topology are at this location: "
                    "name the one to drain by its id\n"
                );
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            found = true;
            id = ids[i];
        }
        // A URI is looked for to the end: another entry may be at it too.
    } while (!(by_id && found) && !rawstor_pagination_token_empty(&token));
    if (!found) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    // The entry alone, by its id: another one may be at the same location.
    RawstdUUIDString id_text;
    rawstd_uuid_to_string(&id, &id_text);
    const std::string entry = id_text;

    // The objects it holds, all of them before the first moves: a move
    // changes what a later page of the listing returns. A location that names
    // an account lists that account's objects only.
    auto held = [&]() -> rawstd::Task<std::vector<Target>> {
        std::vector<Target> ret;
        RawstorPaginationToken page_token{};
        do {
            std::list<Target> page;
            co_await list(queue, 0, page, page_token, entry);
            for (Target& target : page) {
                ret.push_back(std::move(target));
            }
        } while (!rawstor_pagination_token_empty(&page_token));
        co_return ret;
    };
    const std::vector<Target> objects = co_await held();

    MigrateResult total;
    for (size_t i = 0; i < objects.size(); ++i) {
        if (cancelled && cancelled()) {
            total.left += objects.size() - i;
            break;
        }
        try {
            MigrateResult one = co_await objects[i].migrate(
                queue, id, RawstdUUID{}, parallel, attempts, cancelled, {}, dead
            );
            total.moved += one.moved;
            total.skipped += one.skipped;
            total.left += one.left;
            total.failed.insert(
                total.failed.end(), one.failed.begin(), one.failed.end()
            );
        } catch (const std::system_error& e) {
            // An object another operation holds is left for a later run, and
            // one removed meanwhile holds nothing: the rest go on. The
            // listing below tells what stayed.
            const int error = e.code().value();
            const bool stopped = error == ECANCELED && cancelled && cancelled();
            if (error != EBUSY && error != ENOENT && !stopped) {
                throw;
            }
            rawstd_warning(
                "Object %zu of %zu was not moved: %s\n", i + 1, objects.size(),
                strerror(error)
            );
        }
        if (progress) {
            progress(i + 1, objects.size());
        }
    }
    // A run that moved all it could is done only if nothing is left there: an
    // object whose versions alone are on it has no chunk to move.
    if (total.left == 0) {
        total.held = (co_await held()).size();
    }
    co_return total;
}

Location::Location(const std::vector<rawstd::URI>& uris) : _uris(uris) {
    validate_not_empty(_uris);
    validate_different_uris(_uris);
}

rawstd::Task<RawstorLocationInfo> Location::info(rawio::Queue& queue) const {
    std::vector<RawstorLocationInfo> infos =
        co_await rawstd::gather(_uris.size(), [&](size_t i) {
            return info_one(queue, _uris[i]);
        });

    RawstorLocationInfo ret = infos.front();
    for (const auto& it : infos) {
        // total is capped by the smallest backend; used takes the
        // largest reported value so a mirror that's behind on writes
        // doesn't make the location look emptier than it is. Includes
        // `ret`'s own source element (infos.front()) -- min/max against
        // itself is a no-op, so no need to skip it.
        ret.total = std::min(ret.total, it.total);
        ret.used = std::max(ret.used, it.used);
    }

    co_return ret;
}

rawstd::Task<void> Location::list(
    rawio::Queue& queue, unsigned int limit, std::list<Target>& targets,
    RawstorPaginationToken& token, const std::string& held_by
) const {
    RawstdUUID token_id = decode_token(token);

    // Only an MDS knows which locations of its topology hold what.
    if (!held_by.empty() &&
        !(_uris.size() == 1 && _uris.front().scheme() == "mds")) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // Every URI's LIST goes out concurrently instead of one at a time;
    // the per-URI groups/token are only merged below, once every URI has
    // answered.
    std::vector<std::pair<std::vector<ChunkGroup>, RawstdUUID>> listings =
        co_await rawstd::gather(_uris.size(), [&](size_t i) {
            return list_one(queue, _uris[i], limit, token_id, held_by);
        });

    // Merged across every URI, by id: each URI's own list_chunks() already
    // groups its own offsets under one id (ChunkGroup, backend.hpp), but
    // two different URIs can each hold a different offset of the same id
    // -- distinct chunks of the same multi-chunk object (docs/concepts.md's
    // own "internal multi-chunk form") -- which must come back as one
    // Target listing every chunk's own URI, not one Target per location.
    // A plain RawstdUUID has no built-in ordering, hence the explicit
    // comparator.
    auto id_less = [](const RawstdUUID& lhs, const RawstdUUID& rhs) -> bool {
        return rawstd_uuid_cmp(&lhs, &rhs) < 0;
    };
    std::map<
        RawstdUUID, std::vector<std::pair<uint64_t, rawstd::URI>>,
        decltype(id_less)>
        targets_map(id_less);
    RawstdUUID empty_id{};
    RawstdUUID next_token = empty_id;
    for (size_t i = 0; i < _uris.size(); ++i) {
        const rawstd::URI& location = _uris[i];
        const auto& [loc_groups, loc_token] = listings[i];
        // An mds:// object is addressed whole (build_create_uris()'s own
        // comment): its target names the id alone, no offset segment.
        for (const auto& group : loc_groups) {
            std::vector<std::pair<uint64_t, rawstd::URI>>& entries =
                targets_map[group.id];
            RawstdUUIDString uuid_string;
            rawstd_uuid_to_string(&group.id, &uuid_string);
            // The target names the owner of the object, not the account the
            // listing was asked for.
            const rawstd::URI owned = address_of(location, group.account);
            if (group.offsets.empty()) {
                entries.emplace_back(0, rawstd::URI(owned, uuid_string));
                continue;
            }
            for (uint64_t offset : group.offsets) {
                // Always stamped, even "0" -- parsing still accepts a
                // target string with no offset segment at all (implying
                // 0, TargetPath's own doc comment above), but a string
                // this library builds itself names every chunk's own
                // offset explicitly rather than relying on that default.
                std::ostringstream oss;
                oss << std::hex << offset;
                rawstd::URI member_location =
                    location.scheme() == "mds"
                        ? rawstd::URI("ost" + owned.str().substr(3))
                        : owned;
                rawstd::URI uri(
                    rawstd::URI(member_location, uuid_string), oss.str()
                );
                entries.emplace_back(offset, uri);
            }
        }
        if (rawstd_uuid_cmp(&loc_token, &empty_id) != 0) {
            if (rawstd_uuid_cmp(&next_token, &empty_id) == 0 ||
                rawstd_uuid_cmp(&loc_token, &next_token) < 0) {
                next_token = loc_token;
            }
        }
    }

    if (limit == 0) {
        limit = rawstor_opts_list_limit();
    } else {
        limit = std::min(limit, rawstor_opts_list_limit());
    }

    std::list<Target> ret;
    RawstdUUID last_id = empty_id;
    bool have_last = false;
    bool capped = false;
    for (auto& it : targets_map) {
        if (ret.size() >= limit) {
            capped = true;
            break;
        }
        // Each id's own chunks, sorted by offset -- stable, so two
        // entries sharing one offset (real mirrors of that chunk) keep
        // the order their own locations were listed in, matching every
        // other multi-URI ordering this codebase produces. The resulting
        // URI order is exactly parse_target_path()'s own expectation:
        // URIs sharing one offset are mirrors of the same chunk,
        // distinct chunks always differ, offsets ascending.
        std::vector<std::pair<uint64_t, rawstd::URI>>& chunks = it.second;
        std::stable_sort(
            chunks.begin(), chunks.end(), [](const auto& lhs, const auto& rhs) {
                return lhs.first < rhs.first;
            }
        );

        std::vector<rawstd::URI> uris;
        uris.reserve(chunks.size());
        for (const auto& [offset, uri] : chunks) {
            uris.push_back(uri);
        }
        ret.emplace_back(uris);

        have_last = true;
        last_id = it.first;
    }
    if (have_last) {
        if (capped && (rawstd_uuid_cmp(&next_token, &empty_id) == 0 ||
                       rawstd_uuid_cmp(&last_id, &next_token) < 0)) {
            next_token = last_id;
        }
    }

    targets.swap(ret);
    encode_token(next_token, token);
}

rawstd::Task<Target>
Location::create(rawio::Queue& queue, const RawstorObjectSpec& sp) const {
    RawstdUUID id;
    int res = rawstd_uuid7_init(&id);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    co_return co_await create(queue, id, sp);
}

rawstd::Task<Target> Location::create(
    rawio::Queue& queue, const RawstdUUID& uuid, const RawstorObjectSpec& sp
) const {
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&uuid, &uuid_string);

    Target t(build_create_uris(_uris, uuid_string, sp));
    co_await t.create(queue, sp);

    co_return Target(address_of(t.uris(), t.owner()));
}

} // namespace rawstor

int rawstor_location_list(
    RawIOQueue* queue, const char* location, unsigned int limit,
    RawstorStringList** targets, RawstorPaginationToken* token,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Location loc(rawstd::URI::uriv(location));
        launch_list_op(
            std::move(loc), static_cast<rawio::Queue*>(queue), limit,
            std::string{}, targets, token, cb, data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_location_list_held(
    RawIOQueue* queue, const char* location, const char* held_by,
    unsigned int limit, RawstorStringList** targets,
    RawstorPaginationToken* token, int (*cb)(ssize_t result, void* data),
    void* data
) noexcept {
    try {
        if (held_by == nullptr || held_by[0] == '\0') {
            return -EINVAL;
        }
        rawstor::Location loc(rawstd::URI::uriv(location));
        launch_list_op(
            std::move(loc), static_cast<rawio::Queue*>(queue), limit,
            std::string(held_by), targets, token, cb, data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_location_drain(
    RawIOQueue* queue, const char* location, const char* from, int dead,
    const volatile int* cancel,
    void (*progress)(uint64_t done, uint64_t total, void* data),
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        if (from == nullptr || from[0] == '\0') {
            return -EINVAL;
        }
        const unsigned int parallel = rawstor_opts_reconfigure_parallel();
        const unsigned int attempts = rawstor_opts_reconfigure_attempts();
        std::function<bool()> cancelled;
        if (cancel != nullptr) {
            cancelled = [cancel] {
                return __atomic_load_n(cancel, __ATOMIC_RELAXED) != 0;
            };
        }
        std::function<void(uint64_t, uint64_t)> report;
        if (progress != nullptr) {
            report = [progress, data](uint64_t done, uint64_t total) {
                progress(done, total, data);
            };
        }
        rawstor::Location loc(rawstd::URI::uriv(location));
        launch_drain_op_coro(
            std::move(loc), static_cast<rawio::Queue*>(queue),
            std::string(from), dead != 0, parallel, attempts, cancelled, report,
            cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_location_topology(
    RawIOQueue* queue, const char* location, unsigned int limit,
    RawstorStringList** locations, RawstorPaginationToken* token,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Location loc(rawstd::URI::uriv(location));
        launch_topology_op_coro(
            std::move(loc), static_cast<rawio::Queue*>(queue), limit, locations,
            token, cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_location_info(
    RawIOQueue* queue, const char* location, RawstorLocationInfo* info,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Location loc(rawstd::URI::uriv(location));
        launch_info_op(
            std::move(loc), static_cast<rawio::Queue*>(queue), info, cb, data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_location_create(
    RawIOQueue* queue, const char* location, const char* uuid,
    const struct RawstorObjectSpec* spec, char* target, size_t size,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        int res;
        CreatePlan plan = plan_create(location, uuid, *spec);
        std::vector<rawstd::URI>& ret = plan.uris;

        res = snprintf(target, size, "%s", plan.target.c_str());
        if (res < 0) {
            return res;
        }

        if (static_cast<size_t>(res) >= size) {
            // Buffer too small -- nothing was queued (the target string is
            // fully known without any I/O), so this reports synchronously,
            // right here, rather than waiting for a rawio_wait() that will
            // never see this operation at all.
            int cbres = cb(res, data);
            if (cbres < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(-cbres);
            }
            return 0;
        }

        launch_create_op(
            rawstor::Target(ret), static_cast<rawio::Queue*>(queue), *spec, res,
            cb, data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_location_create_from_file(
    RawIOQueue* queue, const char* location, const char* uuid, const char* path,
    const struct RawstorObjectSpec* spec, char* target, size_t size,
    const volatile int* cancel, int (*cb)(ssize_t result, void* data),
    void* data
) noexcept {
    if (path == nullptr) {
        return -EINVAL;
    }
    return create_from_location(
        location, uuid, spec, target, size,
        [&](rawstor::Target destination, const RawstorObjectSpec& sp) {
            return rawstor::image_create_from_file(
                queue, std::move(destination), sp, path, cancel, cb, data
            );
        }
    );
}

int rawstor_location_create_from_target(
    RawIOQueue* queue, const char* location, const char* uuid,
    const char* source, const struct RawstorObjectSpec* spec, char* target,
    size_t size, const volatile int* cancel,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    if (source == nullptr) {
        return -EINVAL;
    }
    return create_from_location(
        location, uuid, spec, target, size,
        [&](rawstor::Target destination, const RawstorObjectSpec& sp) {
            return rawstor::image_create_from_target(
                queue, std::move(destination), sp,
                rawstor::Target(rawstd::URI::uriv(source)), cancel, cb, data
            );
        }
    );
}
