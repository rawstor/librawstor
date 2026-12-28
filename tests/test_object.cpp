// mds::Backend::create_version()/remove() (docs/mds.md, "Versions
// (stage 2)"), exercised against a real rawstor::mdsserver::Server +
// rawstor::ostserver::Server pair (object_env.hpp) -- the actual wire
// path a `mds://` target goes through, not a hand-scripted mock of it.
// The OST's only backend is file://, which has no native CoW. These tests
// therefore cover copy-based version/snapshot behavior (including successful
// create/remove flows) rather than native CoW semantics; native CoW paths
// need a backend with native snapshots (a live zfs pool or an LVM volume
// group) and aren't reachable from a portable test (see object_env.hpp's own
// doc comment).
#include "backend.hpp"
#include "location.hpp"
#include "object.hpp"
#include "object_env.hpp"
#include "owner.hpp"
#include "rawio_sync.hpp"
#include "register.hpp"
#include "slot.hpp"
#include "stderr_capture.hpp"
#include "target.hpp"
#include "tmp_dir.hpp"
#include "wire_backend.hpp"

#include <rawio/queue.hpp>

#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/list.h>
#include <rawstor/location.h>
#include <rawstor/target.h>

#include <cstring>

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <list>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <cerrno>

namespace {

// Drives one coroutine to completion on `q` (same helper as
// test_multichunk.cpp's own).
template <typename T>
T run(rawio::Queue& q, rawstd::Task<T> t) {
    while (!t.done()) {
        q.wait();
    }
    return t.get();
}

// A plain file:// target -- no MDS, no OST, nothing to connect to except
// the local filesystem -- for the tests below that verify Backend::
// resize()'s own ENOTSUP default is what a non-mds://
// target actually gets, not a scheme-specific rejection.
std::string file_target(const char* name, const char* uuid) {
    std::filesystem::path location_path =
        std::filesystem::temp_directory_path() / name;
    std::filesystem::create_directories(location_path);
    std::ostringstream oss;
    oss << "file://" << location_path.string();
    return rawstd::URI(rawstd::URI(oss.str()), uuid).str();
}

ssize_t target_create(
    rawio::Queue& queue, const std::string& target,
    const RawstorObjectSpec& spec
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_create(&queue, target.c_str(), &spec, cb, data);
    });
}

ssize_t target_spec(
    rawio::Queue& queue, const std::string& target, RawstorObjectSpec* spec
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_spec(&queue, target.c_str(), spec, cb, data);
    });
}

ssize_t location_create(
    rawio::Queue& queue, const std::string& location,
    const RawstorObjectSpec& spec, char* target, size_t size
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_location_create(
            &queue, location.c_str(), nullptr, &spec, target, size, cb, data
        );
    });
}

ssize_t target_remove(rawio::Queue& queue, const std::string& target) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_remove(&queue, target.c_str(), cb, data);
    });
}

// Appends `version_id` as a bound-version path segment to `target`
// (rawstor_target_version_id()'s own convention) -- the caller binds
// the version into the target string itself; rawstor_target_create()/
// _remove() take no separate version_id parameter.
std::string
bind_version_id(const std::string& target, const RawstdUUID& version_id) {
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&version_id, &uuid_string);
    return rawstd::URI(rawstd::URI(target), std::string(uuid_string)).str();
}

// `version_id`: NULL to have rawstor_target_create_version() itself pick
// the version id (`target`'s own bound one, or -- for a plain `target` --
// a freshly generated one), or an explicit UUID string. Either way, the
// resulting version target string is written into `out_version_target`,
// if given, before this returns -- same synchronous-before-any-I/O
// convention as rawstor_target_create_version()'s own `version_target`.
ssize_t object_create_version(
    rawio::Queue& queue, const std::string& target, const char* version_id,
    std::string* out_version_target = nullptr
) {
    char buf[65536];
    ssize_t res = rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_create_version(
            &queue, target.c_str(), version_id, buf, sizeof(buf), cb, data
        );
    });
    if (out_version_target != nullptr) {
        *out_version_target = buf;
    }
    return res;
}

ssize_t object_remove_version(
    rawio::Queue& queue, const std::string& target, const char* version_id
) {
    RawstdUUID id;
    EXPECT_EQ(rawstd_uuid_from_string(&id, version_id), 0);
    std::string bound_target = bind_version_id(target, id);
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_remove(&queue, bound_target.c_str(), cb, data);
    });
}

ssize_t object_resize(
    rawio::Queue& queue, const std::string& target, uint64_t new_size
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_resize(
            &queue, target.c_str(), new_size, cb, data
        );
    });
}

int resolve_chunk_target(
    rawio::Queue& queue, const std::string& target, uint64_t offset,
    std::string& selected
) {
    RawstorStringList* chunks = nullptr;
    ssize_t result = rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_chunks(&queue, target.c_str(), &chunks, cb, data);
    });
    if (result < 0) {
        return static_cast<int>(result);
    }
    for (const char** it = rawstor_string_list_iter(chunks); it;
         it = rawstor_string_list_next(it)) {
        uint64_t current;
        if (rawstor_target_offset(*it, &current) == 0 && current == offset) {
            selected = *it;
            break;
        }
    }
    rawstor_string_list_delete(chunks);
    return selected.empty() ? -ENOENT : 0;
}

ssize_t target_meta(
    rawio::Queue& queue, const std::string& target, uint64_t offset,
    RawstorObjectMeta* metas, size_t count
) {
    std::string selected = target;
    if (offset != 0) {
        selected.clear();
        int result = resolve_chunk_target(queue, target, offset, selected);
        if (result < 0) {
            return result;
        }
    }
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_meta(
            &queue, selected.c_str(), metas, count, cb, data
        );
    });
}

ssize_t target_set_member_sync_state(
    rawio::Queue& queue, const std::string& target, uint64_t offset,
    size_t member_index, const RawstorObjectConfig& sync_state
) {
    std::string selected;
    int result = resolve_chunk_target(queue, target, offset, selected);
    if (result < 0) {
        return result;
    }
    static uint64_t counter = 1000;
    RawstorObjectBallot ballot{++counter, 7};
    RawstorObjectBallot next{0, 0};
    RawstorObjectMeta meta{};
    ssize_t res = rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_sync_accept(
            &queue, selected.c_str(), member_index, &ballot, &next, &sync_state,
            &meta, cb, data
        );
    });
    return res < 0 ? res : (res == 1 ? 0 : -EAGAIN);
}

std::string
object_target(const rawstor::tests::ObjectEnv& env, const char* uuid) {
    rawstd::URI location_uri(env.location());
    return rawstd::URI(location_uri, uuid).str();
}

RawstorObjectSpec one_chunk_spec() {
    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 1;
    spec.chunk_size = spec.size;
    return spec;
}

} // namespace

// An object backed by a file:// chunk member gets a fake snapshot: the
// version attempt reaches the real OST, which copies the member's data.
// `version_id` is left NULL: the version id is generated by this very call
// (the single point every version id is generated at, by analogy with a
// fresh object id -- rawstor_location_create()), spliced onto `target`, and
// the resulting target string written into `version_target` synchronously,
// before any I/O.
TEST(ObjectVersionTest, version_on_file_backend_succeeds) {
    rawstor::tests::ObjectEnv env(8770, 8771);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000001");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    std::string generated_version_target;
    ssize_t res = object_create_version(
        *queue, target, nullptr, &generated_version_target
    );
    EXPECT_GT(res, 0);
    ASSERT_EQ(generated_version_target.rfind(target + "/", 0), 0u);
    EXPECT_EQ(generated_version_target.size(), target.size() + 1 + 36);

    EXPECT_EQ(target_remove(*queue, generated_version_target), 0);
    EXPECT_EQ(target_remove(*queue, target), 0);
}

// A version must leave the live object exactly as before -- spec() still
// answers normally.
TEST(ObjectVersionTest, version_leaves_object_intact) {
    rawstor::tests::ObjectEnv env(8772, 8773);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000002");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    std::string version_target;
    ASSERT_GT(
        object_create_version(*queue, target, nullptr, &version_target), 0
    );

    RawstorObjectSpec read_spec{};
    ASSERT_EQ(target_spec(*queue, target, &read_spec), 0);
    EXPECT_EQ(read_spec.size, spec.size);

    ASSERT_EQ(object_resize(*queue, target, 2 * spec.size), 0);
    ASSERT_EQ(target_spec(*queue, version_target, &read_spec), 0);
    EXPECT_EQ(read_spec.size, spec.size);

    EXPECT_EQ(target_remove(*queue, version_target), 0);
    EXPECT_EQ(target_remove(*queue, target), 0);
}

// Removing an object removes its versions with it: they are unregistered
// and destroyed, so neither a version nor the object resolves afterwards.
TEST(ObjectVersionTest, remove_removes_versions) {
    rawstor::tests::ObjectEnv env(18110, 18111);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-0000000000a1");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    std::string first_version_target;
    std::string second_version_target;
    ASSERT_GT(
        object_create_version(*queue, target, nullptr, &first_version_target), 0
    );
    ASSERT_GT(
        object_create_version(*queue, target, nullptr, &second_version_target),
        0
    );

    EXPECT_EQ(target_remove(*queue, target), 0);

    RawstorObjectSpec read_spec{};
    EXPECT_LT(target_spec(*queue, target, &read_spec), 0);
    EXPECT_LT(target_spec(*queue, first_version_target, &read_spec), 0);
    EXPECT_LT(target_spec(*queue, second_version_target, &read_spec), 0);
}

// remove_version() on an id nothing ever committed fails cleanly with
// -ENOENT (the MDS's own rejection), not a hang or a crash -- this is
// the same case a crash mid-fan-out (before OBJ_COMMIT_VERSION) leaves
// behind (docs/mds.md: reconciled by the reconstruct scan, never by
// remove_version()).
TEST(ObjectVersionTest, remove_version_uncommitted_returns_enoent) {
    rawstor::tests::ObjectEnv env(8774, 8775);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000003");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    EXPECT_EQ(
        object_remove_version(
            *queue, target, "018f4e2a-3000-7000-8000-0000000000ff"
        ),
        -ENOENT
    );

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// A removed version's id is not used again: a copy its removal did not reach
// would pass for the new version's.
TEST(ObjectVersionTest, a_removed_version_id_is_not_used_again) {
    rawstor::tests::ObjectEnv env(8776, 8777);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000004");
    const char* version_id = "018f4e2a-3000-7000-8000-0000000000fe";

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    ASSERT_GE(object_create_version(*queue, target, version_id), 0);
    ASSERT_EQ(object_remove_version(*queue, target, version_id), 0);
    EXPECT_EQ(object_create_version(*queue, target, version_id), -ECANCELED);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// LIST against the MDS: every object it knows, each as the same id-only
// mds:// target create() used, a page at a time.
TEST(ObjectListTest, lists_mds_objects) {
    rawstor::tests::ObjectEnv env(8804, 8805);
    std::vector<std::string> targets = {
        object_target(env, "018f4e2a-3000-7000-8000-000000000050"),
        object_target(env, "018f4e2a-3000-7000-8000-000000000051"),
    };

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    for (const std::string& target : targets) {
        ASSERT_EQ(target_create(*queue, target, spec), 0);
    }

    std::string location = env.location();
    std::vector<std::string> listed;
    RawstorPaginationToken token = {};
    size_t pages = 0;
    do {
        RawstorStringList* page = nullptr;
        ssize_t res =
            rawstor::tests::sync_run(queue.get(), [&](auto cb, void* data) {
                return rawstor_location_list(
                    queue.get(), location.c_str(), 1, &page, &token, cb, data
                );
            });
        ASSERT_EQ(res, 0);
        for (const char** it = rawstor_string_list_iter(page); it != nullptr;
             it = rawstor_string_list_next(it)) {
            listed.push_back(*it);
        }
        rawstor_string_list_delete(page);
        ++pages;
    } while (!rawstor_pagination_token_empty(&token) && pages < 10);

    EXPECT_EQ(listed, targets);
    EXPECT_GE(pages, 2u);

    for (const std::string& target : targets) {
        EXPECT_EQ(target_remove(*queue, target), 0);
    }
}

// The locations of an MDS's topology, a page at a time: the environment's OST
// and three more entries, in the order of their topology ids. A location that
// is not an MDS has no topology.
TEST(ObjectListTest, lists_the_locations_of_an_mds) {
    std::vector<rawstor::mdsserver::TopologyOST> extra;
    const std::pair<const char*, const char*> entries[] = {
        {"018f4e2a-0000-7000-8000-000000000004", "ost://127.0.0.1:9004"},
        {"018f4e2a-0000-7000-8000-000000000003", "ost://127.0.0.1:9003"},
        {"018f4e2a-0000-7000-8000-000000000002", "ost://127.0.0.1:9002"},
    };
    for (const auto& [id, location] : entries) {
        rawstor::mdsserver::TopologyOST ost{};
        ASSERT_EQ(rawstd_uuid_from_string(&ost.id, id), 0);
        ost.location = location;
        ost.weight = 100;
        ost.path[3] = "host2";
        extra.push_back(ost);
    }
    rawstor::tests::ObjectEnv env(8940, 8941, extra);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    // Every page of the topology of `where`, `limit` locations at a time.
    auto locations_of = [&](const std::string& where, unsigned int limit,
                            std::vector<std::string>* found,
                            size_t* pages) -> ssize_t {
        RawstorPaginationToken token = {};
        *pages = 0;
        do {
            RawstorStringList* page = nullptr;
            ssize_t res =
                rawstor::tests::sync_run(queue.get(), [&](auto cb, void* data) {
                    return rawstor_location_topology(
                        queue.get(), where.c_str(), limit, &page, &token, cb,
                        data
                    );
                });
            if (res != 0) {
                return res;
            }
            for (const char** it = rawstor_string_list_iter(page);
                 it != nullptr; it = rawstor_string_list_next(it)) {
                found->push_back(*it);
            }
            rawstor_string_list_delete(page);
            ++*pages;
        } while (!rawstor_pagination_token_empty(&token) && *pages < 10);
        return 0;
    };

    const std::vector<std::string> expected = {
        "ost://127.0.0.1:8941",
        "ost://127.0.0.1:9002",
        "ost://127.0.0.1:9003",
        "ost://127.0.0.1:9004",
    };
    for (unsigned int limit : {0u, 1u, 2u, 3u}) {
        std::vector<std::string> found;
        size_t pages = 0;
        ASSERT_EQ(locations_of(env.location(), limit, &found, &pages), 0);
        EXPECT_EQ(found, expected) << "limit " << limit;
        EXPECT_EQ(pages, limit == 0 ? 1u : (4 + limit - 1) / limit);
    }

    std::vector<std::string> found;
    size_t pages = 0;
    EXPECT_EQ(locations_of("file:///tmp", 0, &found, &pages), -ENOTSUP);

    // A client that does not go through Location, as the library does, is
    // told the same.
    std::shared_ptr<rawstor::Backend> backend =
        run(*queue,
            rawstor::Backend::create(*queue, rawstd::URI(env.location())));
    std::vector<std::string> raw;
    RawstdUUID token{};
    run(*queue, backend->list_locations(0, raw, token));
    EXPECT_EQ(raw, expected);
}

// A listing page that fails leaves the token where it was: Slot repeats a
// failed call with the same arguments, and a token cleared on the way would
// make the repeat list the first page again.
TEST(ObjectListTest, a_failed_page_keeps_its_token) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstdUUID token;
    memset(token.bytes, 0x11, sizeof(token.bytes));
    auto expect_untouched = [&](auto task) {
        try {
            run(*queue, std::move(task));
            ADD_FAILURE() << "no error";
        } catch (const std::system_error&) {
        }
        for (uint8_t byte : token.bytes) {
            EXPECT_EQ(byte, 0x11);
        }
    };

    // A location gone from under a local backend.
    std::shared_ptr<rawstor::Backend> local =
        run(*queue,
            rawstor::Backend::create(
                *queue, rawstd::URI("file:///nonexistent-rawstor-listing")
            ));
    std::vector<rawstor::ChunkGroup> chunks;
    expect_untouched(local->list_chunks({}, 0, chunks, token));

    // An MDS that is gone from under its connection.
    auto env = std::make_unique<rawstor::tests::ObjectEnv>(8942, 8943);
    std::shared_ptr<rawstor::Backend> mds =
        run(*queue,
            rawstor::Backend::create(*queue, rawstd::URI(env->location())));
    env.reset();
    expect_untouched(mds->list_chunks({}, 0, chunks, token));
    std::vector<std::string> locations;
    expect_untouched(mds->list_locations(0, locations, token));
}

// LIST against the MDS limited to the objects held by one location of its
// topology, through the same Backend as a plain LIST: every object here has its
// slot on the environment's one OST, and a location the topology does not have
// is ENOENT.
TEST(ObjectListTest, lists_mds_objects_held_by_a_location) {
    rawstor::tests::ObjectEnv env(8940, 8941);
    std::vector<std::string> uuids = {
        "018f4e2a-3000-7000-8000-000000000070",
        "018f4e2a-3000-7000-8000-000000000071",
    };

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    for (const std::string& uuid : uuids) {
        ASSERT_EQ(
            target_create(*queue, object_target(env, uuid.c_str()), spec), 0
        );
    }

    std::shared_ptr<rawstor::Backend> backend =
        run(*queue,
            rawstor::Backend::create(*queue, rawstd::URI(env.location())));

    const std::string held_by = "ost://127.0.0.1:8941";
    std::vector<rawstor::ChunkGroup> groups;
    RawstdUUID token{};
    run(*queue, backend->list_chunks({}, 0, groups, token, {}, {}, held_by));
    ASSERT_EQ(groups.size(), uuids.size());
    for (size_t i = 0; i < uuids.size(); ++i) {
        RawstdUUID id;
        ASSERT_EQ(rawstd_uuid_from_string(&id, uuids[i].c_str()), 0);
        EXPECT_EQ(rawstd_uuid_cmp(&groups[i].id, &id), 0);
        EXPECT_TRUE(groups[i].offsets.empty());
    }
    EXPECT_TRUE(rawstd_uuid_is_nil(&token));

    try {
        run(*queue, backend->list_chunks(
                        {}, 0, groups, token, {}, {}, "ost://127.0.0.1:1"
                    ));
        ADD_FAILURE() << "no error";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ENOENT);
    }

    // A location as long as a request can carry is a location the topology does
    // not have; one longer than that is refused before it is sent.
    try {
        run(*queue,
            backend->list_chunks(
                {}, 0, groups, token, {}, {}, std::string(UINT16_MAX, 'a')
            ));
        ADD_FAILURE() << "no error";
    } catch (const std::system_error& e) {
        EXPECT_TRUE(e.code().value() == ENOENT || e.code().value() == EINVAL)
            << e.code().value();
    }
    try {
        run(*queue,
            backend->list_chunks(
                {}, 0, groups, token, {}, {}, std::string(UINT16_MAX + 1, 'a')
            ));
        ADD_FAILURE() << "no error";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EINVAL);
    }

    // The same through the C API, which names the targets.
    auto list_held = [&](const std::string& where, const char* location,
                         std::vector<std::string>* targets) -> ssize_t {
        RawstorStringList* page = nullptr;
        RawstorPaginationToken page_token = {};
        ssize_t res =
            rawstor::tests::sync_run(queue.get(), [&](auto cb, void* data) {
                return rawstor_location_list_held(
                    queue.get(), where.c_str(), location, 0, &page, &page_token,
                    cb, data
                );
            });
        if (res == 0) {
            for (const char** it = rawstor_string_list_iter(page);
                 it != nullptr; it = rawstor_string_list_next(it)) {
                targets->push_back(*it);
            }
            rawstor_string_list_delete(page);
            EXPECT_TRUE(rawstor_pagination_token_empty(&page_token));
        }
        return res;
    };
    std::vector<std::string> listed;
    ASSERT_EQ(list_held(env.location(), held_by.c_str(), &listed), 0);
    EXPECT_EQ(listed.size(), uuids.size());
    // A trailing '/' does not make another location.
    listed.clear();
    ASSERT_EQ(list_held(env.location(), (held_by + "/").c_str(), &listed), 0);
    EXPECT_EQ(listed.size(), uuids.size());
    EXPECT_EQ(list_held(env.location(), "ost://127.0.0.1:1", &listed), -ENOENT);
    // No location, and a location that is not an MDS.
    EXPECT_EQ(list_held(env.location(), "", &listed), -EINVAL);
    EXPECT_EQ(list_held("file:///tmp", held_by.c_str(), &listed), -EINVAL);

    for (const std::string& uuid : uuids) {
        EXPECT_EQ(target_remove(*queue, object_target(env, uuid.c_str())), 0);
    }
}

// An mds:// Backend is a control-plane client only: every data-path call
// is a permanent ENOTSUP, which Slot never retries -- an object's I/O goes
// to the members its target string expands to.
TEST(ObjectCloseTest, mds_backend_has_no_data_path) {
    rawstor::tests::ObjectEnv env(8806, 8807);
    const char* uuid = "018f4e2a-3000-7000-8000-000000000060";
    std::string target = object_target(env, uuid);

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid_from_string(&id, uuid), 0);
    std::shared_ptr<rawstor::Backend> backend =
        run(*queue,
            rawstor::Backend::create(*queue, rawstd::URI(env.location())));

    auto expect_enotsup = [&](auto task) {
        try {
            run(*queue, std::move(task));
            ADD_FAILURE() << "no error";
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), ENOTSUP);
        }
    };
    char buf[4096] = {};
    expect_enotsup(backend->set_object({}, id, 0, 0));
    expect_enotsup(backend->flush(0));
    expect_enotsup(backend->pread(buf, sizeof(buf), 0, 0));
    expect_enotsup(backend->pwrite(buf, sizeof(buf), 0, false, 0));

    run(*queue, backend->close());
    EXPECT_EQ(target_remove(*queue, target), 0);
}

// LIST_VERSIONS against the MDS end to end: an object with no committed version
// lists none, and an object the MDS doesn't know is ENOENT.
TEST(ObjectVersionTest, list_versions_over_mds) {
    rawstor::tests::ObjectEnv env(8802, 8803);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000040");
    std::string unknown =
        object_target(env, "018f4e2a-3000-7000-8000-000000000041");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    auto list = [&](const std::string& t) {
        RawstorStringList* versions = nullptr;
        ssize_t res =
            rawstor::tests::sync_run(queue.get(), [&](auto cb, void* data) {
                return rawstor_target_versions(
                    queue.get(), t.c_str(), &versions, cb, data
                );
            });
        rawstor_string_list_delete(versions);
        return res;
    };
    EXPECT_EQ(list(target), 0);
    EXPECT_EQ(list(unknown), -ENOENT);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// A plain (non-"mds://") target has no MDS orchestration at all --
// create_version() runs the same already-bound dispatch for every
// target, mds:// included, always against a real, already-known id: a
// plain target's own backend (file::Backend here) copies its data, the
// same as version_on_file_backend_succeeds above, just one layer down
// (no MDS/chunk fan-out in between).
TEST(ObjectVersionTest, create_version_on_plain_target_succeeds) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    std::string target = file_target(
        "test_object_version_assign_enotsup",
        "018f4e2a-3000-7000-8000-000000000005"
    );

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    std::string version_target;
    EXPECT_GT(
        object_create_version(*queue, target, nullptr, &version_target), 0
    );

    EXPECT_EQ(target_remove(*queue, version_target), 0);
    EXPECT_EQ(target_remove(*queue, target), 0);
}

// create() is only ever for a fresh object -- creating a version of an
// existing one is create_version()'s own job (rawstor_target_create_
// version()), never create()'s.
TEST(ObjectVersionTest, create_on_already_bound_target_is_einval) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    std::string target = file_target(
        "test_object_create_on_bound_einval",
        "018f4e2a-3000-7000-8000-000000000014"
    );

    RawstdUUID version_id;
    ASSERT_EQ(
        rawstd_uuid_from_string(
            &version_id, "018f4e2a-3000-7000-8000-000000000015"
        ),
        0
    );
    std::string bound_target = bind_version_id(target, version_id);

    RawstorObjectSpec spec = one_chunk_spec();
    EXPECT_EQ(target_create(*queue, bound_target, spec), -EINVAL);
}

// These exercise rawstor_target_create_version()'s own version id
// resolution and resulting target string (all three modes -- see its own
// doc comment, target.h).
TEST(ObjectVersionTest, uses_id_already_bound_in_target) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    std::string target = file_target(
        "test_object_version_bound_id", "018f4e2a-3000-7000-8000-00000000000d"
    );

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    RawstdUUID bound_id;
    ASSERT_EQ(
        rawstd_uuid_from_string(
            &bound_id, "018f4e2a-3000-7000-8000-00000000000e"
        ),
        0
    );
    std::string bound_target = bind_version_id(target, bound_id);

    std::string used_target;
    EXPECT_GT(
        object_create_version(*queue, bound_target, nullptr, &used_target), 0
    );
    EXPECT_EQ(used_target, bound_target);

    EXPECT_EQ(target_remove(*queue, used_target), 0);
    EXPECT_EQ(target_remove(*queue, target), 0);
}

TEST(ObjectVersionTest, uses_explicit_id_for_plain_target) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    std::string target = file_target(
        "test_object_version_explicit_id",
        "018f4e2a-3000-7000-8000-00000000000f"
    );

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    RawstdUUID explicit_id;
    ASSERT_EQ(
        rawstd_uuid_from_string(
            &explicit_id, "018f4e2a-3000-7000-8000-000000000010"
        ),
        0
    );

    std::string used_target;
    EXPECT_GT(
        object_create_version(
            *queue, target, "018f4e2a-3000-7000-8000-000000000010", &used_target
        ),
        0
    );
    EXPECT_EQ(used_target, bind_version_id(target, explicit_id));

    EXPECT_EQ(target_remove(*queue, used_target), 0);
    EXPECT_EQ(target_remove(*queue, target), 0);
}

// Combining an already-bound target with an explicit version_id is
// ambiguous -- Target::create_version(queue, id)'s own guard.
TEST(ObjectVersionTest, explicit_id_on_already_bound_target_is_einval) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    std::string target = file_target(
        "test_object_version_conflict", "018f4e2a-3000-7000-8000-000000000011"
    );

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    RawstdUUID bound_id;
    ASSERT_EQ(
        rawstd_uuid_from_string(
            &bound_id, "018f4e2a-3000-7000-8000-000000000012"
        ),
        0
    );
    std::string bound_target = bind_version_id(target, bound_id);

    EXPECT_EQ(
        object_create_version(
            *queue, bound_target, "018f4e2a-3000-7000-8000-000000000013"
        ),
        -EINVAL
    );

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// rawstor_target_meta() resolves offset 0 to this object's own real
// (only) chunk and reports that chunk's own real member's real mirror
// state (mds::Backend::meta()'s own doc comment) -- a single-chunk,
// single-member object's own chunk 0 answers with exactly the values
// its own create() call established: `spec.size` the chunk's own
// physical size (the object's own logical size too, since there's only
// the one chunk), a freshly-created single member trusted CLEAN with no
// sync_id of its own yet (docs/mirroring.md, "legacy copy").
// rawstor_target_set_member_sync_state() below writes straight to that
// one real member's own Slot (Target::set_member_sync_state()'s own doc
// comment) instead of going through mds::Backend::set_sync_state()
// (which stays a whole-object-level no-op, mds_backend.cpp's own
// comment) -- so it persists for real even on an mds:: target.
TEST(ObjectMetaTest, meta_on_object_target_is_real) {
    rawstor::tests::ObjectEnv env(8786, 8787);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-00000000000b");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(*queue, target, 0, &meta, 1), 1);
    EXPECT_EQ(meta.spec.size, spec.size);
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(meta.config.epoch, 1u);
    EXPECT_NE(meta.config.sync_history[0], 0u);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// The placement policy lives only in the MDS map, not on any member --
// spec() and every answering meta() entry still report it.
TEST(ObjectSpecTest, reports_placement_policy) {
    rawstor::tests::ObjectEnv env(8808, 8809);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-00000000000d");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    spec.failure_domain = RAWSTOR_OBJ_DOMAIN_OST;
    spec.stripe_width = 1;
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    RawstorObjectSpec read_spec{};
    ASSERT_EQ(target_spec(*queue, target, &read_spec), 0);
    EXPECT_EQ(read_spec.failure_domain, (unsigned int)RAWSTOR_OBJ_DOMAIN_OST);
    EXPECT_EQ(read_spec.stripe_width, 1u);

    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(*queue, target, 0, &meta, 1), 1);
    EXPECT_EQ(meta.spec.failure_domain, (unsigned int)RAWSTOR_OBJ_DOMAIN_OST);
    EXPECT_EQ(meta.spec.stripe_width, 1u);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

TEST(ObjectMetaTest, set_member_sync_state_updates_only_requested_chunk) {
    rawstor::tests::ObjectEnv env(8788, 8789);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-00000000000c");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    spec.size = 2 * spec.chunk_size;
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    RawstorObjectConfig sync_state{};
    sync_state.epoch = 5;
    sync_state.sync_history[0] = 0x1122334455667788ull;
    EXPECT_EQ(
        target_set_member_sync_state(
            *queue, target, spec.chunk_size, 0, sync_state
        ),
        0
    );

    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(*queue, target, spec.chunk_size, &meta, 1), 1);
    EXPECT_EQ(meta.config.epoch, 5u);
    EXPECT_EQ(meta.config.sync_history[0], 0x1122334455667788ull);
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);

    RawstorObjectMeta first{};
    ASSERT_EQ(target_meta(*queue, target, 0, &first, 1), 1);
    EXPECT_EQ(first.config.epoch, 1u);
    EXPECT_NE(first.config.sync_history[0], sync_state.sync_history[0]);
    EXPECT_EQ(first.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(
        target_set_member_sync_state(*queue, target, spec.size, 0, sync_state),
        -ENOENT
    );

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// Growing a multi-chunk object reserves placement for the new chunks on
// the MDS and materializes exactly those on the OST -- spec() reflects
// the new size.
TEST(ObjectResizeTest, grows_and_creates_new_chunks) {
    rawstor::tests::ObjectEnv env(8778, 8779);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000006");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec{};
    spec.size = 512ull << 10; /* 512 KiB, one chunk */
    spec.width = 1;
    spec.chunk_size = 512ull << 10;
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    ASSERT_EQ(object_resize(*queue, target, 2ull << 20 /* 2 MiB */), 0);

    RawstorObjectSpec read_spec{};
    ASSERT_EQ(target_spec(*queue, target, &read_spec), 0);
    EXPECT_EQ(read_spec.size, 2ull << 20);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// A chunk_size of 0 is one chunk of any size on mds://: it is written and read
// back whole, a version of it is taken, and it cannot be resized.
TEST(ObjectSpecTest, a_one_chunk_mds_object_has_any_size) {
    rawstor::tests::ObjectEnv env(18242, 18243);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000007");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec{};
    spec.size = (5ull << 20) + 4096;
    spec.width = 1;
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    RawstorObjectSpec read_spec{};
    ASSERT_EQ(target_spec(*queue, target, &read_spec), 0);
    EXPECT_EQ(read_spec.size, spec.size);
    EXPECT_EQ(read_spec.chunk_size, 0u);

    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(*queue, target, 0, &meta, 1), 1);
    EXPECT_EQ(meta.spec.size, spec.size);
    EXPECT_EQ(meta.spec.chunk_size, 0u);

    std::string version_target;
    EXPECT_GT(
        object_create_version(*queue, target, nullptr, &version_target), 0
    );

    EXPECT_EQ(object_resize(*queue, target, 2 * spec.size), -EINVAL);

    EXPECT_EQ(target_remove(*queue, version_target), 0);
    EXPECT_EQ(target_remove(*queue, target), 0);
}

// Every chunk of an mds:// object starts its register at the chunk's
// membership record in the MDS (docs/migration.md, "Membership and local
// slot records"): a settled value naming the record's revision, whose
// summary counts the chunk's single member as its voter -- the chunks a
// grow adds as much as the ones create makes, each at its own revision.
TEST(ObjectResizeTest, every_chunk_starts_at_its_membership_record) {
    rawstor::tests::ObjectEnv env(8980, 8981);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-0000000000c1");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec{};
    spec.size = 512ull << 10;
    spec.width = 1;
    spec.chunk_size = 512ull << 10;
    ASSERT_EQ(target_create(*queue, target, spec), 0);
    ASSERT_EQ(object_resize(*queue, target, 3 * spec.chunk_size), 0);

    std::set<std::string> revisions;
    for (uint64_t i = 0; i < 3; ++i) {
        SCOPED_TRACE(i);
        RawstorObjectMeta meta{};
        ASSERT_EQ(
            target_meta(*queue, target, i * spec.chunk_size, &meta, 1), 1
        );
        const RawstorObjectConfig& c = meta.config;
        EXPECT_EQ(c.epoch, 1u);
        EXPECT_FALSE(rawstor_object_uuid_nil(c.revision));
        EXPECT_EQ(c.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
        // The added chunks name the resize that made them.
        EXPECT_EQ(rawstor_object_uuid_nil(c.plan_id) != 0, i == 0);
        EXPECT_EQ(memcmp(c.source.revision, c.revision, 16), 0);
        EXPECT_EQ(c.source.data, 1u);
        EXPECT_EQ(c.source.witnesses, 0u);
        EXPECT_EQ(c.source.member, 1u);
        EXPECT_TRUE(rawstor_object_uuid_nil(c.target.revision));
        revisions.emplace(reinterpret_cast<const char*>(c.revision), 16);
    }
    // Each chunk is at a record of its own.
    EXPECT_EQ(revisions.size(), 3u);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// The revision a member URI names is taken as the chunk's settled
// membership as it stands: opening does not ask the MDS about it.
TEST(ObjectResizeTest, open_does_not_ask_the_mds_about_a_named_revision) {
    rawstor::tests::ObjectEnv env(8982, 8983);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-0000000000c2");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec{};
    spec.size = 512ull << 10;
    spec.width = 1;
    spec.chunk_size = 512ull << 10;
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    rawstd::URI mds = rawstd::URI(target).parent();
    RawstdUUID id;
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "018f4e2a-3000-7000-8000-0000000000c2"), 0
    );
    auto backend = run(*queue, rawstor::Backend::create(*queue, mds));
    std::vector<rawstd::URI> members =
        run(*queue, backend->resolve_targets(id));
    run(*queue, backend->close());

    // A revision the MDS never published.
    for (rawstd::URI& uri : members) {
        uri = uri.with_param("rev", "018f4e2a-3000-7000-8000-0000000000ff");
    }
    rawstor::Target named_target(members, mds);
    std::unique_ptr<rawstor::Object> object =
        run(*queue, named_target.open(*queue, 0));
    run(*queue, object->close());

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// The chunks a grow adds belong to the owner of the object, whichever address
// the grow is asked through (docs/accounts.md).
TEST(ObjectResizeTest, new_chunks_belong_to_the_owner_of_the_object) {
    rawstor::tests::ObjectEnv env(8898, 8899);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    rawstd::URI mds(env.location());
    RawstdUUID owner;
    ASSERT_EQ(rawstd_uuid7_init(&owner), 0);

    const char* id = "018f4e2a-3000-7000-8000-000000000040";
    RawstorObjectSpec spec{};
    spec.size = 512ull << 10;
    spec.width = 1;
    spec.chunk_size = 512ull << 10;
    run(*queue, rawstor::Target(
                    {rawstd::URI(rawstor::tests::with_account(mds, owner), id)}
                )
                    .create(*queue, spec));

    // Grown through an address that names no account.
    run(*queue,
        rawstor::Target({rawstd::URI(mds, id)}).resize(*queue, 2ull << 20));

    for (uint64_t offset : {0ull, 512ull << 10, 1024ull << 10, 1536ull << 10}) {
        std::ostringstream hex;
        hex << std::hex << offset;
        rawstor::Target chunk({rawstd::URI(rawstd::URI(mds, id), hex.str())});
        auto metas = run(*queue, chunk.meta(*queue));
        ASSERT_FALSE(metas.empty());
        RawstdUUID got;
        memcpy(got.bytes, metas.front().account_id, sizeof(got.bytes));
        EXPECT_EQ(rawstd_uuid_cmp(&got, &owner), 0) << "offset " << offset;
    }

    run(*queue, rawstor::Target({rawstd::URI(mds, id)}).remove(*queue));
}

// A chunk copy with another owner that exists when a grow materializes its
// chunk, as one a given up grow left before a transfer, does not keep it: the
// chunk's copy ends up with the owner the MDS has.
TEST(ObjectResizeTest, an_existing_copy_takes_the_owner_the_mds_has) {
    rawstor::tests::ObjectEnv env(8932, 8933);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    rawstd::URI mds(env.location());
    RawstdUUID owner;
    ASSERT_EQ(rawstd_uuid7_init(&owner), 0);
    RawstdUUID former;
    ASSERT_EQ(rawstd_uuid7_init(&former), 0);

    const char* id = "018f4e2a-3000-7000-8000-000000000041";
    const uint64_t chunk_size = 512ull << 10;
    RawstorObjectSpec spec{};
    spec.size = chunk_size;
    spec.width = 1;
    spec.chunk_size = chunk_size;
    run(*queue, rawstor::Target(
                    {rawstd::URI(rawstor::tests::with_account(mds, owner), id)}
                )
                    .create(*queue, spec));

    // The copy of the chunk the grow adds, made beforehand under the former
    // owner.
    RawstdUUID object;
    ASSERT_EQ(rawstd_uuid_from_string(&object, id), 0);
    {
        auto slot = run(
            *queue,
            rawstor::Slot::create(*queue, rawstd::URI("ost://127.0.0.1:8933"))
        );
        run(*queue, slot->create(
                        object, chunk_size, spec, RAWSTOR_MEMBER_DATA, former
                    ));
        run(*queue, slot->close());
    }

    run(*queue,
        rawstor::Target({rawstd::URI(mds, id)}).resize(*queue, 2 * chunk_size));

    for (uint64_t offset : {uint64_t{0}, chunk_size}) {
        std::ostringstream hex;
        hex << std::hex << offset;
        rawstor::Target chunk({rawstd::URI(rawstd::URI(mds, id), hex.str())});
        auto metas = run(*queue, chunk.meta(*queue));
        ASSERT_FALSE(metas.empty());
        RawstdUUID got;
        memcpy(got.bytes, metas.front().account_id, sizeof(got.bytes));
        EXPECT_EQ(rawstd_uuid_cmp(&got, &owner), 0) << "offset " << offset;
    }

    run(*queue, rawstor::Target({rawstd::URI(mds, id)}).remove(*queue));
}

// A resize that cannot make a copy of a new chunk gives up: the object keeps
// its size and takes another resize.
TEST(ObjectResizeTest, a_resize_that_cannot_place_a_copy_is_abandoned) {
    rawstor::mdsserver::TopologyOST gone{};
    ASSERT_EQ(
        rawstd_uuid_from_string(
            &gone.id, "018f4e2a-0000-7000-8000-000000000009"
        ),
        0
    );
    gone.location = "ost://127.0.0.1:1";
    gone.weight = 100;
    gone.path[0] = "dc1";
    gone.path[1] = "row1";
    gone.path[2] = "rack1";
    gone.path[3] = "host2";
    rawstor::tests::ObjectEnv env(8992, 8993, {gone});
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec{};
    spec.size = 512ull << 10;
    spec.chunk_size = spec.size;
    spec.width = 1;
    spec.failure_domain = RAWSTOR_OBJ_DOMAIN_OST;
    // An object whose one copy is on the OST that is there.
    std::string target;
    ssize_t res = -ECONNREFUSED;
    for (int i = 0; i < 64 && res < 0; ++i) {
        RawstdUUID id;
        ASSERT_EQ(rawstd_uuid7_init(&id), 0);
        RawstdUUIDString uuid;
        rawstd_uuid_to_string(&id, &uuid);
        target = object_target(env, uuid);
        res = target_create(*queue, target, spec);
    }
    ASSERT_EQ(res, 0);

    // Enough chunks for one to be placed on the OST that is not.
    for (uint64_t chunks : {33, 32}) {
        const ssize_t grown =
            object_resize(*queue, target, chunks * spec.chunk_size);
        EXPECT_LT(grown, 0);
        EXPECT_NE(grown, -EBUSY);
    }

    RawstorObjectSpec read_spec{};
    ASSERT_EQ(target_spec(*queue, target, &read_spec), 0);
    EXPECT_EQ(read_spec.size, spec.size);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// A transfer through an MDS moves the object, in the MDS and in every chunk
// on the OSTs.
TEST(ObjectAccountTest, a_transfer_moves_the_object_and_its_chunks) {
    rawstor::tests::ObjectEnv env(8902, 8903);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    rawstd::URI mds(env.location());
    RawstdUUID acme;
    RawstdUUID other;
    ASSERT_EQ(rawstd_uuid7_init(&acme), 0);
    ASSERT_EQ(rawstd_uuid7_init(&other), 0);

    const char* id = "018f4e2a-3000-7000-8000-000000000041";
    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 1;
    spec.chunk_size = 512ull << 10;
    rawstor::Target target(
        {rawstd::URI(rawstor::tests::with_account(mds, acme), id)}
    );
    run(*queue, target.create(*queue, spec));

    run(*queue, target.transfer(*queue, other));

    for (uint64_t offset : {0ull, 512ull << 10}) {
        std::ostringstream hex;
        hex << std::hex << offset;
        rawstor::Target chunk({rawstd::URI(rawstd::URI(mds, id), hex.str())});
        auto metas = run(*queue, chunk.meta(*queue));
        ASSERT_FALSE(metas.empty());
        RawstdUUID got;
        memcpy(got.bytes, metas.front().account_id, sizeof(got.bytes));
        EXPECT_EQ(rawstd_uuid_cmp(&got, &other), 0) << "offset " << offset;
    }

    auto count_for = [&](const RawstdUUID& account) {
        std::list<rawstor::Target> targets;
        RawstorPaginationToken token = {};
        run(*queue,
            rawstor::Location({rawstor::tests::with_account(mds, account)})
                .list(*queue, 0, targets, token));
        return targets.size();
    };
    EXPECT_EQ(count_for(acme), 0u);
    EXPECT_EQ(count_for(other), 1u);

    run(*queue, rawstor::Target({rawstd::URI(mds, id)}).remove(*queue));
}

// Grow-only: the MDS itself rejects a smaller new_size.
// Removing an object answers for every copy: one that is gone already does not
// hide that another could not be removed.
TEST(ObjectRemoveTest, a_missing_copy_does_not_hide_a_later_failure) {
    rawstor::tests::TmpDir dir;
    rawstor::mdsserver::TopologyOST local{};
    ASSERT_EQ(
        rawstd_uuid_from_string(
            &local.id, "018f4e2a-0000-7000-8000-000000000009"
        ),
        0
    );
    local.location = dir.uri();
    local.weight = 100;
    local.path[0] = "dc1";
    local.path[1] = "row1";
    local.path[2] = "rack1";
    local.path[3] = "host2";
    rawstor::tests::ObjectEnv env(8994, 8995, {local});
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec{};
    spec.size = 2 * (512ull << 10);
    spec.chunk_size = 512ull << 10;
    spec.width = 1;
    spec.failure_domain = RAWSTOR_OBJ_DOMAIN_OST;
    // An object whose first chunk is on the OST and its second in `dir`.
    std::string target;
    std::string first;
    for (int i = 0; i < 64 && first.empty(); ++i) {
        RawstdUUID id;
        ASSERT_EQ(rawstd_uuid7_init(&id), 0);
        RawstdUUIDString uuid;
        rawstd_uuid_to_string(&id, &uuid);
        target = object_target(env, uuid);
        ASSERT_EQ(target_create(*queue, target, spec), 0);
        auto slot =
            run(*queue,
                rawstor::Slot::create(*queue, rawstd::URI(env.location())));
        const std::vector<rawstd::URI> copies =
            run(*queue, slot->resolve_targets(id));
        run(*queue, slot->close());
        ASSERT_EQ(copies.size(), 2u);
        if (copies[0].scheme() == "ost" && copies[1].scheme() == "file") {
            first = copies[0].str();
        } else {
            ASSERT_EQ(target_remove(*queue, target), 0);
        }
    }
    ASSERT_FALSE(first.empty());
    ASSERT_EQ(target_remove(*queue, first), 0);

    // No file of the second copy can be unlinked: a directory is in its place.
    std::vector<std::filesystem::path> files;
    for (const auto& entry :
         std::filesystem::recursive_directory_iterator(dir.path())) {
        if (entry.is_regular_file()) {
            files.push_back(entry.path());
        }
    }
    ASSERT_FALSE(files.empty());
    for (const std::filesystem::path& file : files) {
        std::filesystem::remove(file);
        std::filesystem::create_directory(file);
    }

    const ssize_t removed = target_remove(*queue, target);
    EXPECT_LT(removed, 0);
    EXPECT_NE(removed, -ENOENT);
}

TEST(ObjectResizeTest, shrink_is_einval) {
    rawstor::tests::ObjectEnv env(8780, 8781);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000007");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    spec.chunk_size = spec.size / 2;
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    EXPECT_EQ(object_resize(*queue, target, spec.size / 2), -EINVAL);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// new_size 0 is rejected client-side before any round trip.
TEST(ObjectResizeTest, zero_is_einval) {
    rawstor::tests::ObjectEnv env(8782, 8783);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000008");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    EXPECT_EQ(object_resize(*queue, target, 0), -EINVAL);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// Growth only ever adds whole chunks: a new size that isn't a multiple of
// the object's own chunk_size is rejected before the MDS is asked.
TEST(ObjectResizeTest, not_chunk_multiple_is_einval) {
    rawstor::tests::ObjectEnv env(8796, 8797);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000020");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    EXPECT_EQ(
        object_resize(*queue, target, spec.size + spec.size / 2), -EINVAL
    );

    RawstorObjectSpec read_spec{};
    ASSERT_EQ(target_spec(*queue, target, &read_spec), 0);
    EXPECT_EQ(read_spec.size, spec.size);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// The wire carries log2(chunk_size), where 0 is one chunk that spans the
// object, so a chunk_size of 1 is rejected.
TEST(ObjectCreateTest, mds_chunk_size_of_one_is_einval) {
    rawstor::tests::ObjectEnv env(8798, 8799);
    std::string target =
        object_target(env, "018f4e2a-3000-7000-8000-000000000021");

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    spec.chunk_size = 1;
    EXPECT_EQ(target_create(*queue, target, spec), -EINVAL);
}

// Every chunk is exactly chunk_size, so the object's own size must be a
// whole number of them -- checked for any target, not just mds://.
TEST(ObjectCreateTest, size_not_chunk_multiple_is_einval) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    std::string target = file_target(
        "test_object_create_not_multiple",
        "018f4e2a-3000-7000-8000-000000000022"
    );

    RawstorObjectSpec spec = one_chunk_spec();
    spec.chunk_size = spec.size / 4;
    spec.size += spec.chunk_size / 2;
    EXPECT_EQ(target_create(*queue, target, spec), -EINVAL);
}

// A resize whose client went away after the MDS had placed the new chunks is
// finished by any later one of the same size: it joins the operation and makes
// the copies. The interrupted one is an OBJ_OPERATION_START sent through the
// wire transport and left at that. A copy a given up resize left under a new
// chunk's name, with another plan in its record, is made anew.
TEST(ObjectResizeTest, an_interrupted_resize_is_finished_by_a_repeat) {
    rawstor::tests::ObjectEnv env(8800, 8801);
    const char* uuid = "018f4e2a-3000-7000-8000-000000000030";
    std::string target = object_target(env, uuid);

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec = one_chunk_spec();
    spec.chunk_size = spec.size / 2;
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid_from_string(&id, uuid), 0);
    uint64_t new_size = 2 * spec.size;

    RawstdUUID operation_id;
    ASSERT_EQ(rawstd_uuid7_init(&operation_id), 0);
    {
        auto backend =
            run(*queue,
                rawstor::Backend::create(*queue, rawstd::URI(env.location())));
        auto transport =
            std::dynamic_pointer_cast<rawstor::wire::Backend>(backend);
        ASSERT_NE(transport, nullptr);
        RawstorFrameObjOperation request{
            .head =
                {.magic = RAWSTOR_MAGIC,
                 .cmd = RAWSTOR_CMD_OBJ_OPERATION_START,
                 .cid = 0},
            .payload = {},
        };
        memcpy(request.payload.id, id.bytes, sizeof(request.payload.id));
        memcpy(
            request.payload.idempotency_key, operation_id.bytes,
            sizeof(request.payload.idempotency_key)
        );
        memcpy(
            request.payload.operation_id, operation_id.bytes,
            sizeof(request.payload.operation_id)
        );
        request.payload.type = RAWSTOR_OBJ_OPERATION_RESIZE;
        request.payload.size = new_size;
        auto response =
            run(*queue,
                transport->exchange(
                    &request, sizeof(request), RAWSTOR_CMD_OBJ_OPERATION_START,
                    sizeof(RawstorFrameObjOperationPayload)
                ));
        ASSERT_EQ(response.size(), sizeof(RawstorFrameObjOperationPayload));
        run(*queue, backend->close());
    }

    // Not grown yet: the new chunks have no copies.
    RawstorObjectSpec read_spec{};
    ASSERT_EQ(target_spec(*queue, target, &read_spec), 0);
    EXPECT_EQ(read_spec.size, spec.size);

    {
        auto slot = run(
            *queue,
            rawstor::Slot::create(*queue, rawstd::URI("ost://127.0.0.1:8801"))
        );
        RawstorObjectSpec copy = spec;
        copy.size = spec.chunk_size;
        run(*queue, slot->create(
                        id, spec.size, copy, RAWSTOR_MEMBER_DATA,
                        rawstor::tests::default_owner()
                    ));
        RawstdUUID other;
        ASSERT_EQ(rawstd_uuid7_init(&other), 0);
        rawstor::tests::Configuration config{};
        config.config.epoch = 1;
        memcpy(config.config.revision, other.bytes, 16);
        memcpy(config.config.source.revision, other.bytes, 16);
        config.config.source.data = 1;
        config.config.source.member = 1;
        memcpy(config.config.plan_id, other.bytes, 16);
        config.roles = {RAWSTOR_OBJECT_MEMBER_IN_SYNC};
        run(*queue,
            rawstor::tests::force_config(*slot, id, spec.size, 0, config));
        run(*queue, slot->close());
    }

    ASSERT_EQ(object_resize(*queue, target, new_size), 0);
    // Once more after it is done: nothing to add.
    ASSERT_EQ(object_resize(*queue, target, new_size), 0);

    ASSERT_EQ(target_spec(*queue, target, &read_spec), 0);
    EXPECT_EQ(read_spec.size, new_size);

    // Every chunk the resize added has its copy on the OST.
    for (uint64_t offset = spec.size; offset < new_size;
         offset += spec.chunk_size) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(*queue, target, offset, &meta, 1), 1) << offset;
        EXPECT_EQ(meta.spec.size, spec.chunk_size) << offset;
        EXPECT_EQ(memcmp(meta.config.plan_id, operation_id.bytes, 16), 0)
            << offset;
    }

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// resize() makes no sense against a plain (non-"mds://") target -- no
// MDS to reserve placement with. Unified dispatch (target.cpp) does not
// reject this client-side by scheme: it reaches the target's own
// backend (file::Backend here) and gets Backend::resize()'s own ENOTSUP
// default, the same real-backend-error shape as
// create_version_on_plain_target_returns_enotsup above.
TEST(ObjectResizeTest, non_mds_target_returns_enotsup) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    rawstd::URI location(dir.uri());
    std::string target =
        rawstd::URI(location, "018f4e2a-3000-7000-8000-000000000009").str();

    RawstorObjectSpec spec = one_chunk_spec();
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    EXPECT_EQ(object_resize(*queue, target, 1ull << 20), -ENOTSUP);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// mds::Backend::create() ignores its own chunk_offset parameter and does
// its own placement-driven chunking internally, off spec.size/chunk_size
// directly, given exactly one whole-object call -- rawstor_location_
// create() must not also split an mds:// location's own URI into several
// offset-stamped copies the way it does for a plain (file/lvm/zfs)
// location (src/location.cpp's build_create_uris()), or Target::create()'s
// own per-group fan-out would call it more than once, each time with only
// that one group's own reduced share of size. The target this returns
// names the whole object with a single, bare mds:// URI -- not a
// comma-joined, offset-stamped one -- and its own reported size is the
// real, undivided total.
TEST(ObjectCreateTest, location_create_with_chunk_size_creates_one_object) {
    rawstor::tests::ObjectEnv env(8790, 8791);

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec{};
    spec.size = 2ull << 20; /* 2 MiB */
    spec.width = 1;
    spec.chunk_size = 512ull << 10; /* 512 KiB -- 4 real chunks */

    char target[65536];
    ssize_t res =
        location_create(*queue, env.location(), spec, target, sizeof(target));
    ASSERT_GT(res, 0);
    ASSERT_LT((size_t)res, sizeof(target));

    std::string target_str(target, static_cast<size_t>(res));
    // A single, bare mds:// URI -- no comma (one URI, not several) and no
    // manufactured offset segment.
    EXPECT_EQ(target_str.find(','), std::string::npos);
    rawstd::URI location_uri(env.location());
    EXPECT_TRUE(target_str.rfind(location_uri.str(), 0) == 0);

    RawstorObjectSpec read_spec{};
    ASSERT_EQ(target_spec(*queue, target_str, &read_spec), 0);
    EXPECT_EQ(read_spec.size, spec.size);

    EXPECT_EQ(target_remove(*queue, target_str), 0);
}

// An mds:// chunk_size that is not a power of two has no chunk_shift on the
// wire. rawstor_location_create() hands an mds:// object to its backend as
// one URI, so the check for multi-chunk targets does not apply to it.
TEST(ObjectCreateTest, mds_location_create_chunk_size_not_power_of_two) {
    rawstor::tests::ObjectEnv env(8790, 8791);

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstorObjectSpec spec{};
    spec.size = 1280ull << 10; /* 5 * 256 KiB */
    spec.width = 1;
    spec.chunk_size = spec.size;

    char target[65536];
    EXPECT_EQ(
        location_create(*queue, env.location(), spec, target, sizeof(target)),
        -EINVAL
    );
}

TEST(ObjectLocationInfoTest, mds_returns_cached_database_statistics) {
    rawstor::tests::ObjectEnv env(18100, 18101);
    auto queue = rawio::Queue::create(4);
    RawstorLocationInfo info{};
    ssize_t res =
        rawstor::tests::sync_run(queue.get(), [&](auto cb, void* data) {
            return rawstor_location_info(
                queue.get(), env.location().c_str(), &info, cb, data
            );
        });
    ASSERT_EQ(res, 0);
    EXPECT_EQ(info.used, 123u);
    EXPECT_EQ(info.total, 456u);
}

TEST(ObjectTest, mds_io_beyond_first_chunk) {
    rawstor::tests::ObjectEnv env(8896, 8897);
    auto queue = rawio::Queue::create(16);
    const uint64_t chunk_size = 64 * 1024;
    RawstorObjectSpec spec{};
    spec.size = 4 * chunk_size;
    spec.chunk_size = chunk_size;
    spec.width = 1;
    char created[4096]{};
    ASSERT_GT(
        location_create(*queue, env.location(), spec, created, sizeof(created)),
        0
    );
    rawstor::Target target(rawstd::URI::uriv(created));
    auto object = run(*queue, target.open(*queue, 0));
    for (uint64_t offset :
         {chunk_size - 8, 2 * chunk_size + 8, spec.size - 16}) {
        std::string data(16, 'x');
        EXPECT_EQ(
            run(*queue, object->pwrite(data.data(), data.size(), offset, true)),
            data.size()
        );
        std::string read(data.size(), '\0');
        EXPECT_EQ(
            run(*queue, object->pread(read.data(), read.size(), offset)),
            data.size()
        );
        EXPECT_EQ(read, data);
    }
    EXPECT_THROW(
        run(*queue, object->pwrite("x", 1, spec.size, false)), std::system_error
    );
    EXPECT_THROW(
        run(*queue, object->pread(created, 1, spec.size)), std::system_error
    );
    run(*queue, object->close());
    run(*queue, target.remove(*queue));
}

// The user data of an object is decided in the register of its first chunk and
// handed on to every other chunk before the call returns, so that the epoch of
// every chunk has moved past what the writer holding the previous value knew.
TEST(ObjectTest, mds_user_data_is_set_on_every_chunk) {
    rawstor::tests::ObjectEnv env(8810, 8811);
    auto queue = rawio::Queue::create(16);
    const uint64_t chunk_size = 64 * 1024;
    RawstorObjectSpec spec{};
    spec.size = 4 * chunk_size;
    spec.chunk_size = chunk_size;
    spec.width = 1;
    char created[4096]{};
    ASSERT_GT(
        location_create(*queue, env.location(), spec, created, sizeof(created)),
        0
    );
    rawstor::Target target(rawstd::URI::uriv(created));
    auto object = run(*queue, target.open(*queue, 0));
    const std::string created_target(created);

    auto chunk_meta = [&](uint64_t offset) {
        RawstorObjectMeta meta{};
        EXPECT_EQ(target_meta(*queue, created_target, offset, &meta, 1), 1);
        return meta;
    };
    auto holds = [&](const RawstorObjectMeta& meta, const uint8_t* value) {
        return memcmp(
                   meta.config.user_data, value, RAWSTOR_OBJECT_USER_DATA_SIZE
               ) == 0;
    };
    const uint64_t offsets[] = {0, chunk_size, 2 * chunk_size, 3 * chunk_size};
    uint64_t epochs[4];
    for (size_t i = 0; i < 4; ++i) {
        epochs[i] = chunk_meta(offsets[i]).config.epoch;
    }

    uint8_t zero[RAWSTOR_OBJECT_USER_DATA_SIZE] = {};
    uint8_t first[RAWSTOR_OBJECT_USER_DATA_SIZE];
    memset(first, 0x5a, sizeof(first));
    uint8_t second[RAWSTOR_OBJECT_USER_DATA_SIZE];
    memset(second, 0xa5, sizeof(second));
    uint8_t current[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint64_t epoch = 0;

    EXPECT_TRUE(
        run(*queue, object->user_data_cas(zero, first, current, &epoch))
    );
    EXPECT_EQ(memcmp(current, first, sizeof(first)), 0);
    for (size_t i = 0; i < 4; ++i) {
        RawstorObjectMeta meta = chunk_meta(offsets[i]);
        EXPECT_TRUE(holds(meta, first)) << i;
        EXPECT_GT(meta.config.epoch, epochs[i]) << i;
        epochs[i] = meta.config.epoch;
    }

    // Confirming the value held moves nothing, on any chunk.
    EXPECT_TRUE(
        run(*queue, object->user_data_cas(first, first, current, &epoch))
    );
    for (size_t i = 0; i < 4; ++i) {
        EXPECT_EQ(chunk_meta(offsets[i]).config.epoch, epochs[i]) << i;
    }

    // So does the same swap made again, as after one that failed halfway.
    EXPECT_TRUE(
        run(*queue, object->user_data_cas(zero, first, current, &epoch))
    );
    for (size_t i = 0; i < 4; ++i) {
        EXPECT_EQ(chunk_meta(offsets[i]).config.epoch, epochs[i]) << i;
    }

    EXPECT_TRUE(
        run(*queue, object->user_data_cas(first, second, current, &epoch))
    );
    for (size_t i = 0; i < 4; ++i) {
        RawstorObjectMeta meta = chunk_meta(offsets[i]);
        EXPECT_TRUE(holds(meta, second)) << i;
        EXPECT_GT(meta.config.epoch, epochs[i]) << i;
    }

    // A swap that does not match hands nothing on.
    EXPECT_FALSE(
        run(*queue, object->user_data_cas(first, zero, current, &epoch))
    );
    EXPECT_EQ(memcmp(current, second, sizeof(second)), 0);
    EXPECT_TRUE(holds(chunk_meta(3 * chunk_size), second));

    run(*queue, object->close());
    run(*queue, target.remove(*queue));
}

namespace {

// An mds:// object of four chunks of one member each, and the bytes its user
// data calls work with.
struct UserDataObject {
    static constexpr uint64_t chunk_size = 64 * 1024;
    static constexpr size_t chunks = 4;

    rawstor::tests::ObjectEnv env;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);
    std::string target_string;
    std::unique_ptr<rawstor::Target> target;
    std::unique_ptr<rawstor::Object> object;
    uint8_t zero[RAWSTOR_OBJECT_USER_DATA_SIZE] = {};
    uint8_t first[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint8_t foreign[RAWSTOR_OBJECT_USER_DATA_SIZE];

    UserDataObject(int port, int monitor_port) : env(port, monitor_port) {
        memset(first, 0x5a, sizeof(first));
        memset(foreign, 0x77, sizeof(foreign));
        RawstorObjectSpec spec{};
        spec.size = chunks * chunk_size;
        spec.chunk_size = chunk_size;
        spec.width = 1;
        char created[4096]{};
        EXPECT_GT(
            location_create(
                *queue, env.location(), spec, created, sizeof(created)
            ),
            0
        );
        target_string = created;
        target = std::make_unique<rawstor::Target>(rawstd::URI::uriv(created));
        object = run(*queue, target->open(*queue, 0));
    }

    ~UserDataObject() {
        run(*queue, object->close());
        run(*queue, target->remove(*queue));
    }

    RawstorObjectMeta meta(size_t chunk) {
        RawstorObjectMeta meta{};
        EXPECT_EQ(
            target_meta(*queue, target_string, chunk * chunk_size, &meta, 1), 1
        );
        return meta;
    }

    // Another writer's decision on one chunk: `value`, a higher epoch.
    void decide(size_t chunk, const uint8_t* value) {
        RawstorObjectConfig config = meta(chunk).config;
        config.epoch += 5;
        memcpy(config.user_data, value, RAWSTOR_OBJECT_USER_DATA_SIZE);
        ASSERT_EQ(
            target_set_member_sync_state(
                *queue, target_string, chunk * chunk_size, 0, config
            ),
            0
        );
    }
};

} // namespace

// What the other chunks hold does not matter to a swap that the first chunk
// allows: it sets its value on all of them.
TEST(ObjectTest, mds_user_data_swap_replaces_what_a_follower_chunk_holds) {
    UserDataObject o(8812, 8813);
    o.decide(2, o.foreign);
    const uint64_t foreign_epoch = o.meta(2).config.epoch;

    uint8_t current[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint64_t epoch = 0;
    EXPECT_TRUE(
        run(*o.queue, o.object->user_data_cas(o.zero, o.first, current, &epoch))
    );
    for (size_t i = 0; i < UserDataObject::chunks; ++i) {
        EXPECT_EQ(
            memcmp(o.meta(i).config.user_data, o.first, sizeof(o.first)), 0
        ) << i;
    }
    EXPECT_GT(o.meta(2).config.epoch, foreign_epoch);
}

// A change another writer made on the first chunk comes back as the answer,
// and nothing is set on any chunk.
TEST(ObjectTest, mds_user_data_swap_refused_by_the_first_chunk_sets_nothing) {
    UserDataObject o(8814, 8815);
    o.decide(0, o.foreign);
    const uint64_t decided_epoch = o.meta(0).config.epoch;
    uint64_t epochs[UserDataObject::chunks];
    for (size_t i = 1; i < UserDataObject::chunks; ++i) {
        epochs[i] = o.meta(i).config.epoch;
    }

    uint8_t current[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint64_t epoch = 0;
    EXPECT_FALSE(
        run(*o.queue, o.object->user_data_cas(o.zero, o.first, current, &epoch))
    );
    EXPECT_EQ(memcmp(current, o.foreign, sizeof(o.foreign)), 0);
    EXPECT_EQ(epoch, decided_epoch);
    for (size_t i = 1; i < UserDataObject::chunks; ++i) {
        RawstorObjectMeta meta = o.meta(i);
        EXPECT_EQ(memcmp(meta.config.user_data, o.zero, sizeof(o.zero)), 0)
            << i;
        EXPECT_EQ(meta.config.epoch, epochs[i]) << i;
    }
}

// A process that confirms a value it never set is not held to it on the other
// chunks by the first one alone: the confirmation sets it there too, so that
// the writer that replaces it later is not unfenced on a chunk.
TEST(ObjectTest, mds_user_data_confirmed_by_a_process_that_did_not_set_it) {
    UserDataObject o(8816, 8817);
    // The value is on every chunk already, set by another process.
    for (size_t i = 0; i < UserDataObject::chunks; ++i) {
        o.decide(i, o.first);
    }

    uint8_t current[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint64_t epoch = 0;
    EXPECT_TRUE(run(
        *o.queue, o.object->user_data_cas(o.first, o.first, current, &epoch)
    ));

    // Another writer replaces it everywhere.
    for (size_t i = 0; i < UserDataObject::chunks; ++i) {
        o.decide(i, o.foreign);
    }

    // The process that confirmed it is refused on the last chunk too.
    const std::string data(16, 'x');
    const uint64_t offset = 3 * UserDataObject::chunk_size;
    try {
        run(*o.queue,
            o.object->pwrite(data.data(), data.size(), offset, false));
        ADD_FAILURE() << "the write was not refused";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ESTALE);
    }
}

// What it holds on every chunk, a process confirms with the first chunk alone.
TEST(ObjectTest, mds_user_data_confirmed_by_a_holder_asks_the_first_chunk) {
    UserDataObject o(8818, 8819);
    uint8_t current[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint64_t epoch = 0;
    ASSERT_TRUE(
        run(*o.queue, o.object->user_data_cas(o.zero, o.first, current, &epoch))
    );
    uint64_t epochs[UserDataObject::chunks];
    for (size_t i = 0; i < UserDataObject::chunks; ++i) {
        epochs[i] = o.meta(i).config.epoch;
    }

    EXPECT_TRUE(run(
        *o.queue, o.object->user_data_cas(o.first, o.first, current, &epoch)
    ));
    for (size_t i = 0; i < UserDataObject::chunks; ++i) {
        EXPECT_EQ(o.meta(i).config.epoch, epochs[i]) << i;
    }

    // And finds out it lost it when another writer replaced it.
    o.decide(0, o.foreign);
    EXPECT_FALSE(run(
        *o.queue, o.object->user_data_cas(o.first, o.first, current, &epoch)
    ));
    EXPECT_EQ(memcmp(current, o.foreign, sizeof(o.foreign)), 0);
}

// A holder that learns from one chunk that its value was replaced is refused on
// every chunk, those the other writer has not reached yet included.
TEST(ObjectTest, mds_user_data_lost_on_one_chunk_is_lost_on_all) {
    UserDataObject o(8820, 8821);
    uint8_t current[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint64_t epoch = 0;
    ASSERT_TRUE(
        run(*o.queue, o.object->user_data_cas(o.zero, o.first, current, &epoch))
    );
    o.decide(0, o.foreign);
    run(*o.queue, o.object->user_data(current, &epoch));
    ASSERT_EQ(memcmp(current, o.foreign, sizeof(o.foreign)), 0);

    const std::string data(16, 'x');
    const uint64_t offset = 3 * UserDataObject::chunk_size;
    try {
        run(*o.queue,
            o.object->pwrite(data.data(), data.size(), offset, false));
        ADD_FAILURE() << "the write was not refused";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ESTALE);
    }
}

// A value set through one chunk alone is not taken for the whole object's: a
// confirmation through the object still sets it on the other chunks.
TEST(ObjectTest, mds_user_data_set_on_one_chunk_is_not_held_on_all) {
    UserDataObject o(8822, 8823);
    std::string chunk_target;
    ASSERT_EQ(
        resolve_chunk_target(*o.queue, o.target_string, 0, chunk_target), 0
    );
    rawstor::Target single(rawstd::URI::uriv(chunk_target.c_str()));
    auto chunk = run(*o.queue, single.open(*o.queue, 0));
    uint8_t current[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint64_t epoch = 0;
    ASSERT_TRUE(
        run(*o.queue, chunk->user_data_cas(o.zero, o.first, current, &epoch))
    );

    EXPECT_TRUE(run(
        *o.queue, o.object->user_data_cas(o.first, o.first, current, &epoch)
    ));
    for (size_t i = 0; i < UserDataObject::chunks; ++i) {
        EXPECT_EQ(
            memcmp(o.meta(i).config.user_data, o.first, sizeof(o.first)), 0
        ) << i;
    }
    run(*o.queue, chunk->close());
}

// A chunk that has not had the value yet, as one a resize adds, takes nothing
// from the holder; the next confirmation sets the value there too.
TEST(ObjectTest, mds_user_data_holder_writes_a_chunk_added_by_a_resize) {
    UserDataObject o(8824, 8825);
    uint8_t current[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint64_t epoch = 0;
    ASSERT_TRUE(
        run(*o.queue, o.object->user_data_cas(o.zero, o.first, current, &epoch))
    );
    const uint64_t added = UserDataObject::chunks * UserDataObject::chunk_size;
    ASSERT_EQ(
        object_resize(
            *o.queue, o.target_string, added + UserDataObject::chunk_size
        ),
        0
    );
    auto grown = run(*o.queue, o.target->open(*o.queue, 0));

    const std::string data(16, 'x');
    EXPECT_EQ(
        run(*o.queue, grown->pwrite(data.data(), data.size(), added, false)),
        data.size()
    );
    EXPECT_TRUE(
        run(*o.queue, grown->user_data_cas(o.first, o.first, current, &epoch))
    );
    EXPECT_EQ(
        memcmp(
            o.meta(UserDataObject::chunks).config.user_data, o.first,
            sizeof(o.first)
        ),
        0
    );
    run(*o.queue, grown->close());
}

// A holder is refused on a chunk a resize added once another writer has set a
// value there, though it never set its own on that chunk.
TEST(ObjectTest, mds_user_data_replaced_holder_is_refused_on_an_added_chunk) {
    UserDataObject o(8890, 8891);
    uint8_t current[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint64_t epoch = 0;
    ASSERT_TRUE(
        run(*o.queue, o.object->user_data_cas(o.zero, o.first, current, &epoch))
    );
    const uint64_t added = UserDataObject::chunks * UserDataObject::chunk_size;
    ASSERT_EQ(
        object_resize(
            *o.queue, o.target_string, added + UserDataObject::chunk_size
        ),
        0
    );
    // Another writer sets a value on the added chunk, which the holder has not
    // set its value on: it shows nothing to compare an epoch with.
    o.decide(UserDataObject::chunks, o.foreign);

    auto grown = run(*o.queue, o.target->open(*o.queue, 0));

    const std::string data(16, 'x');
    try {
        run(*o.queue, grown->pwrite(data.data(), data.size(), added, false));
        ADD_FAILURE() << "the write was not refused";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ESTALE);
    }
    run(*o.queue, grown->close());
}

// A holder's own writes go on while it changes the value it holds.
TEST(ObjectTest, mds_user_data_holder_writes_while_it_changes_the_value) {
    UserDataObject o(8826, 8827);
    uint8_t current[RAWSTOR_OBJECT_USER_DATA_SIZE];
    uint64_t epoch = 0;
    ASSERT_TRUE(
        run(*o.queue, o.object->user_data_cas(o.zero, o.first, current, &epoch))
    );
    const std::string data(16, 'x');
    const uint8_t* held = o.first;
    const uint8_t* next = o.foreign;
    for (size_t round = 0; round < 8; ++round) {
        bool swapped = false;
        std::vector<size_t> written(UserDataObject::chunks * 4);
        run(*o.queue, [&]() -> rawstd::Task<void> {
            co_await rawstd::gather(
                written.size() + 1, [&](size_t i) -> rawstd::Task<void> {
                    if (i == 0) {
                        swapped = co_await o.object->user_data_cas(
                            held, next, current, &epoch
                        );
                        co_return;
                    }
                    const size_t n = i - 1;
                    written[n] = co_await o.object->pwrite(
                        data.data(), data.size(),
                        (n % UserDataObject::chunks) *
                            UserDataObject::chunk_size,
                        false
                    );
                }
            );
        }());
        EXPECT_TRUE(swapped) << round;
        for (size_t n : written) {
            EXPECT_EQ(n, data.size()) << round;
        }
        std::swap(held, next);
    }
}

// The answer may come back in the buffer the expected value was passed in.
TEST(ObjectTest, mds_user_data_swap_answers_into_its_own_arguments) {
    UserDataObject o(8828, 8829);
    uint8_t buffer[RAWSTOR_OBJECT_USER_DATA_SIZE] = {};
    uint64_t epoch = 0;
    EXPECT_TRUE(
        run(*o.queue, o.object->user_data_cas(buffer, o.first, buffer, &epoch))
    );
    EXPECT_EQ(memcmp(buffer, o.first, sizeof(o.first)), 0);
}

TEST(ObjectMetaTest, chunk_uris_do_not_probe_for_witness_records) {
    rawstor::tests::ObjectEnv env(8796, 8797);
    std::string uri =
        object_target(env, "018f4e2a-3000-7000-8000-000000000099");
    auto queue = rawio::Queue::create(8);
    RawstorObjectSpec spec = one_chunk_spec();
    spec.size = 2 * spec.chunk_size;
    ASSERT_EQ(target_create(*queue, uri, spec), 0);
    rawstor::Target object(rawstd::URI::uriv(uri.c_str()));
    rawstor::tests::ScopedStderrCapture capture;
    auto chunks = run(*queue, object.chunks(*queue));
    ASSERT_EQ(chunks.size(), 2u);
    for (size_t index = 0; index < chunks.size(); ++index) {
        const auto& chunk = chunks[index];
        EXPECT_EQ(chunk.uris().size(), 1u);
        EXPECT_EQ(chunk.uris().front().scheme(), "mds");
        auto path =
            rawstor::parse_target_path(chunk.uris().front().path().str());
        EXPECT_TRUE(path.explicit_offset);
        EXPECT_EQ(path.offset, index * spec.chunk_size);
        auto metadata = run(*queue, chunk.meta(*queue));
        EXPECT_EQ(metadata.size(), 1u);
        run(*queue, rawstor::tests::force_config(
                        *queue, chunk, 0, metadata.front().config
                    ));
    }
    auto log = capture.take();
    EXPECT_EQ(
        log.find("Server error: No such file or directory"), std::string::npos
    );
    EXPECT_EQ(target_remove(*queue, uri), 0);
}

TEST(ObjectMetaTest, logical_chunk_uri_resolves_and_opens_only_its_chunk) {
    rawstor::tests::ObjectEnv env(8798, 8799);
    std::string uri =
        object_target(env, "018f4e2a-3000-7000-8000-000000000098");
    auto queue = rawio::Queue::create(8);
    RawstorObjectSpec spec = one_chunk_spec();
    spec.size = 2 * spec.chunk_size;
    ASSERT_EQ(target_create(*queue, uri, spec), 0);
    std::ostringstream suffix;
    suffix << "/" << std::hex << spec.chunk_size;
    rawstor::Target chunk(rawstd::URI::uriv((uri + suffix.str()).c_str()));
    auto targets = run(*queue, chunk.chunks(*queue));
    ASSERT_EQ(targets.size(), 1u);
    EXPECT_EQ(targets.front().uris().front().str(), chunk.uris().front().str());
    auto slots = run(*queue, chunk.slots(*queue));
    ASSERT_EQ(slots.size(), 1u);
    EXPECT_EQ(slots.front().uris().front().scheme(), "ost");
    EXPECT_EQ(run(*queue, chunk.spec(*queue)).size, spec.chunk_size);
    EXPECT_EQ(run(*queue, chunk.meta(*queue)).size(), 1u);
    uint64_t offset = 0;
    EXPECT_EQ(rawstor_target_offset((uri + suffix.str()).c_str(), &offset), 0);
    EXPECT_EQ(offset, spec.chunk_size);
    auto object = run(*queue, chunk.open(*queue, 0));
    std::string value = "logical chunk";
    EXPECT_EQ(
        run(*queue, object->pwrite(value.data(), value.size(), 0, false)),
        value.size()
    );
    run(*queue, object->close(true));
    auto whole =
        run(*queue, rawstor::Target(rawstd::URI::uriv(uri.c_str()))
                        .open(*queue, RAWSTOR_READONLY));
    std::string actual(value.size(), '\0');
    EXPECT_EQ(
        run(*queue,
            whole->pread(actual.data(), actual.size(), spec.chunk_size)),
        actual.size()
    );
    EXPECT_EQ(actual, value);
    run(*queue, whole->close(true));
    EXPECT_THROW(run(*queue, chunk.remove(*queue)), std::system_error);
    EXPECT_THROW(
        run(*queue, chunk.resize(*queue, spec.size)), std::system_error
    );
    EXPECT_EQ(target_remove(*queue, uri), 0);
}

TEST(ObjectIOTest, logical_object_writes_preserve_physical_chunk_epochs) {
    rawstor::tests::ObjectEnv env(8800, 8801);
    std::string uri =
        object_target(env, "018f4e2a-3000-7000-8000-000000000097");
    auto queue = rawio::Queue::create(16);
    RawstorObjectSpec spec = one_chunk_spec();
    spec.size = 2 * spec.chunk_size;
    ASSERT_EQ(target_create(*queue, uri, spec), 0);
    rawstor::Target target(rawstd::URI::uriv(uri.c_str()));
    auto chunks = run(*queue, target.chunks(*queue));
    ASSERT_EQ(chunks.size(), 2u);
    for (size_t i = 0; i < chunks.size(); ++i) {
        RawstorObjectConfig config =
            run(*queue, chunks[i].meta(*queue)).front().config;
        config.epoch = 5 + i;
        run(*queue, rawstor::tests::force_config(*queue, chunks[i], 0, config));
    }
    auto object = run(*queue, target.open(*queue, 0));
    std::string value(4096, 'x');
    for (uint64_t offset : {uint64_t(0), spec.chunk_size}) {
        EXPECT_EQ(
            run(*queue,
                object->pwrite(value.data(), value.size(), offset, true)),
            value.size()
        );
        iovec vector{.iov_base = value.data(), .iov_len = value.size()};
        EXPECT_EQ(
            run(*queue,
                object->pwritev(&vector, 1, value.size(), offset + 4096, true)),
            value.size()
        );
        EXPECT_EQ(
            run(*queue, object->write_zeroes(4096, offset + 8192, false, true)),
            4096u
        );
        EXPECT_EQ(run(*queue, object->discard(4096, offset + 12288)), 4096u);
    }
    run(*queue, object->flush());
    std::string actual(value.size(), '\0');
    EXPECT_EQ(
        run(*queue,
            object->pread(actual.data(), actual.size(), spec.chunk_size)),
        actual.size()
    );
    EXPECT_EQ(actual, value);
    run(*queue, object->close(true));
    for (size_t i = 0; i < chunks.size(); ++i) {
        EXPECT_EQ(
            run(*queue, chunks[i].meta(*queue)).front().config.epoch, 5 + i
        );
    }
    EXPECT_EQ(target_remove(*queue, uri), 0);
}

TEST(
    TargetSlotsTest, resolves_mds_objects_and_logical_chunks_through_public_api
) {
    rawstor::tests::ObjectEnv env(8802, 8803);
    const std::string uri =
        object_target(env, "018f4e2a-3000-7000-8000-000000000096");
    auto queue = rawio::Queue::create(16);
    auto spec = one_chunk_spec();
    spec.size = 2 * spec.chunk_size;
    ASSERT_EQ(target_create(*queue, uri, spec), 0);
    auto enumerate = [&](const std::string& input) {
        RawstorStringList* list = nullptr;
        auto count =
            rawstor::tests::sync_run(&*queue, [&](auto cb, void* data) {
                return rawstor_target_slots(
                    &*queue, input.c_str(), &list, cb, data
                );
            });
        EXPECT_GE(count, 0);
        std::vector<std::string> targets;
        if (count >= 0) {
            for (const char** it = rawstor_string_list_iter(list); it;
                 it = rawstor_string_list_next(it)) {
                targets.emplace_back(*it);
            }
            EXPECT_EQ(targets.size(), static_cast<size_t>(count));
        }
        rawstor_string_list_delete(list);
        return targets;
    };
    auto slots = enumerate(uri);
    ASSERT_EQ(slots.size(), 2u);
    for (size_t i = 0; i < slots.size(); ++i) {
        rawstor::Target slot(rawstd::URI::uriv(slots[i].c_str()));
        ASSERT_EQ(slot.uris().size(), 1u);
        EXPECT_EQ(slot.uris().front().scheme(), "ost");
        EXPECT_EQ(
            rawstor::parse_target_path(slot.uris().front().path().str()).offset,
            i * spec.chunk_size
        );
        EXPECT_EQ(run(*queue, slot.meta(*queue)).size(), 1u);
    }
    std::ostringstream chunk;
    chunk << uri << "/" << std::hex << spec.chunk_size;
    EXPECT_EQ(enumerate(chunk.str()), std::vector<std::string>{slots.back()});
    EXPECT_EQ(enumerate(slots.back()), std::vector<std::string>{slots.back()});
    EXPECT_EQ(target_remove(*queue, uri), 0);
}

TEST(
    TargetSlotsTest,
    physical_slots_preserve_member_order_versions_and_unreachable_addresses
) {
    auto queue = rawio::Queue::create(16);
    const std::string id = "018f4e2a-3000-7000-8000-000000000095";
    const std::string version = "018f4e2a-3000-7000-8000-000000000094";
    const std::vector<rawstd::URI> uris{
        rawstd::URI("ost://127.0.0.1:1/" + id + "/0/" + version),
        rawstd::URI("ost://127.0.0.1:2/" + id + "/0/" + version),
        rawstd::URI("ost://127.0.0.1:1/" + id + "/1000/" + version),
        rawstd::URI("ost://127.0.0.1:2/" + id + "/1000/" + version)
    };
    const rawstor::Target target(uris);
    const auto slots = run(*queue, target.slots(*queue));
    ASSERT_EQ(slots.size(), uris.size());
    for (size_t i = 0; i < slots.size(); ++i) {
        ASSERT_EQ(slots[i].uris().size(), 1u);
        EXPECT_EQ(slots[i].uris().front().str(), uris[i].str());
    }
}

namespace {
rawstor::mdsserver::TopologyOST automatic_witness_backend(
    const char* id, const std::string& location, const char* host,
    std::set<rawstor::mdsserver::Role> roles = {
        rawstor::mdsserver::Role::Data, rawstor::mdsserver::Role::Witness
    }
) {
    rawstor::mdsserver::TopologyOST backend{};
    if (rawstd_uuid_from_string(&backend.id, id) < 0) {
        throw std::runtime_error("bad test backend UUID");
    }
    backend.location = location;
    backend.roles = std::move(roles);
    backend.weight = 100;
    backend.path[0] = "dc1";
    backend.path[1] = "row1";
    backend.path[2] = "rack1";
    backend.path[3] = host;
    return backend;
}
std::vector<rawstor::mdsserver::TopologyOST>
automatic_witness_backends(unsigned mds_port, unsigned other_ost_port) {
    return {
        automatic_witness_backend(
            "018f4e2a-0000-7000-8000-000000000002",
            "ost://127.0.0.1:" + std::to_string(other_ost_port), "host2"
        ),
        automatic_witness_backend(
            "018f4e2a-0000-7000-8000-000000000003",
            "ost://127.0.0.1:" + std::to_string(mds_port), "host3",
            {rawstor::mdsserver::Role::Witness}
        )
    };
}
} // namespace

TEST(AutomaticWitnessTest, mds_witness_is_created_grown_listed_and_deleted) {
    rawstor::tests::ObjectEnv other(8822, 8823);
    rawstor::tests::ObjectEnv env(
        8820, 8821, automatic_witness_backends(8820, 8823)
    );
    const std::string uri =
        object_target(env, "018f4e2a-3000-7000-8000-000000000093");
    auto queue = rawio::Queue::create(64);
    auto spec = one_chunk_spec();
    spec.width = 2;
    spec.failure_domain = RAWSTOR_OBJ_DOMAIN_SERVER;
    ASSERT_EQ(target_create(*queue, uri, spec), 0);
    rawstor::Target target(rawstd::URI::uriv(uri.c_str()));
    EXPECT_EQ(run(*queue, target.spec(*queue)).width, 2u);
    auto slots = run(*queue, target.slots(*queue));
    ASSERT_EQ(slots.size(), 3u);
    EXPECT_TRUE(
        slots[2].uris().front().str().starts_with("ost://127.0.0.1:8820/")
    );
    auto metadata = run(*queue, target.meta(*queue));
    ASSERT_EQ(metadata.size(), 3u);
    EXPECT_EQ(metadata[0].member_role, RAWSTOR_MEMBER_DATA);
    EXPECT_EQ(metadata[1].member_role, RAWSTOR_MEMBER_DATA);
    EXPECT_EQ(metadata[2].member_role, RAWSTOR_MEMBER_WITNESS);

    EXPECT_EQ(metadata[2].config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    rawstor::Location logical({rawstd::URI(env.location())});
    std::list<rawstor::Target> listed;
    RawstorPaginationToken token{};
    run(*queue, logical.list(*queue, 0, listed, token));
    ASSERT_EQ(listed.size(), 1u);
    EXPECT_EQ(listed.front().uris().front().str(), uri);
    rawstor::Location native({rawstd::URI("ost://127.0.0.1:8820")});
    run(*queue, native.list(*queue, 0, listed, token));
    ASSERT_EQ(listed.size(), 1u);
    EXPECT_EQ(
        listed.front().uris().front().str(), slots[2].uris().front().str()
    );
    std::string version_uri;
    EXPECT_GT(object_create_version(*queue, uri, nullptr, &version_uri), 0);
    EXPECT_EQ(target_remove(*queue, version_uri), 0);
    EXPECT_EQ(object_resize(*queue, uri, 2 * spec.chunk_size), 0);
    auto chunks = run(*queue, target.chunks(*queue));
    ASSERT_EQ(chunks.size(), 2u);
    for (const auto& chunk : chunks) {
        auto records = run(*queue, chunk.meta(*queue));
        ASSERT_EQ(records.size(), 3u);
        EXPECT_EQ(records.back().member_role, RAWSTOR_MEMBER_WITNESS);
    }
    auto object = run(*queue, target.open(*queue, 0));
    std::string value(4096, 'w');
    EXPECT_EQ(
        run(*queue,
            object->pwrite(value.data(), value.size(), spec.chunk_size, true)),
        value.size()
    );
    run(*queue, object->close(true));
    EXPECT_EQ(target_remove(*queue, uri), 0);
    listed.clear();
    run(*queue, native.list(*queue, 0, listed, token));
    EXPECT_TRUE(listed.empty());
}

TEST(
    AutomaticWitnessTest, mds_vote_keeps_one_data_member_writable_after_failure
) {
    auto other = std::make_unique<rawstor::tests::ObjectEnv>(8826, 8827);
    rawstor::tests::ObjectEnv env(
        8824, 8825, automatic_witness_backends(8824, 8827)
    );
    const std::string uri =
        object_target(env, "018f4e2a-3000-7000-8000-000000000092");
    auto queue = rawio::Queue::create(64);
    auto spec = one_chunk_spec();
    spec.width = 2;
    spec.failure_domain = RAWSTOR_OBJ_DOMAIN_SERVER;
    ASSERT_EQ(target_create(*queue, uri, spec), 0);
    rawstor::Target target(rawstd::URI::uriv(uri.c_str()));
    auto object = run(*queue, target.open(*queue, 0));
    std::string value(4096, 'a');
    EXPECT_EQ(
        run(*queue, object->pwrite(value.data(), value.size(), 0, true)),
        value.size()
    );
    other.reset();
    value.assign(value.size(), 'b');
    EXPECT_EQ(
        run(*queue, object->pwrite(value.data(), value.size(), 0, true)),
        value.size()
    );
    std::string read(value.size(), '\0');
    EXPECT_EQ(
        run(*queue, object->pread(read.data(), read.size(), 0)), read.size()
    );
    EXPECT_EQ(read, value);
    run(*queue, object->close(true));
}

TEST(AutomaticWitnessTest, ost_can_host_the_automatic_witness) {
    rawstor::tests::ObjectEnv second(8830, 8831);
    rawstor::tests::ObjectEnv third(8832, 8833);
    auto extras = automatic_witness_backends(8828, 8831);
    extras[1].location = "ost://127.0.0.1:8833";
    rawstor::tests::ObjectEnv env(8828, 8829, extras);
    const std::string uri =
        object_target(env, "018f4e2a-3000-7000-8000-000000000091");
    auto queue = rawio::Queue::create(64);
    auto spec = one_chunk_spec();
    spec.width = 2;
    spec.failure_domain = RAWSTOR_OBJ_DOMAIN_SERVER;
    ASSERT_EQ(target_create(*queue, uri, spec), 0);
    rawstor::Target target(rawstd::URI::uriv(uri.c_str()));
    auto metadata = run(*queue, target.meta(*queue));
    ASSERT_EQ(metadata.size(), 3u);
    EXPECT_EQ(metadata.back().member_role, RAWSTOR_MEMBER_WITNESS);
    auto slots = run(*queue, target.slots(*queue));
    EXPECT_FALSE(
        slots.back().uris().front().str().starts_with("ost://127.0.0.1:8828/")
    );
    EXPECT_EQ(target_remove(*queue, uri), 0);
}

namespace {
// Three servers, each a DATA and witness candidate, placed by server: a
// mirrored chunk takes two of them for its data copies and the third for its
// witness. host1 is the environment's own OST; host2 has `host2_weight`.
class ZeroWeightEnv {
private:
    std::string _host2;
    rawstor::tests::ObjectEnv _host2_env;
    rawstor::tests::ObjectEnv _host3_env;
    rawstor::tests::ObjectEnv _env;

public:
    ZeroWeightEnv(unsigned int base, uint64_t host2_weight) :
        _host2("ost://127.0.0.1:" + std::to_string(base + 3)),
        _host2_env(base + 2, base + 3),
        _host3_env(base + 4, base + 5),
        _env(base, base + 1, backends(base, host2_weight)) {}

    std::string target(const char* uuid) const {
        return object_target(_env, uuid);
    }

    const std::string& host2() const { return _host2; }

private:
    static std::vector<rawstor::mdsserver::TopologyOST>
    backends(unsigned int base, uint64_t host2_weight) {
        auto host2 = automatic_witness_backend(
            "018f4e2a-0000-7000-8000-000000000002",
            "ost://127.0.0.1:" + std::to_string(base + 3), "host2"
        );
        host2.weight = host2_weight;
        auto host3 = automatic_witness_backend(
            "018f4e2a-0000-7000-8000-000000000003",
            "ost://127.0.0.1:" + std::to_string(base + 5), "host3"
        );
        return {host2, host3};
    }
};

// How many slots of all the chunks of `uri` live on `location`.
size_t slots_on(
    rawio::Queue& queue, const std::string& uri, const std::string& location
) {
    rawstor::Target target(rawstd::URI::uriv(uri.c_str()));
    size_t count = 0;
    for (const auto& slot : run(queue, target.slots(queue))) {
        for (const auto& slot_uri : slot.uris()) {
            if (slot_uri.str().starts_with(location + "/")) {
                ++count;
            }
        }
    }
    return count;
}

// How many copies the store at `location` holds, whatever object they are of.
size_t copies_on(rawio::Queue& queue, const std::string& location) {
    rawstor::Location native({rawstd::URI(location)});
    std::list<rawstor::Target> listed;
    RawstorPaginationToken token{};
    run(queue, native.list(queue, 0, listed, token));
    return listed.size();
}
} // namespace

// The same topology with host2 weighted: a mirrored chunk uses all three
// servers, so what the zero-weight case below refuses is down to the weight.
TEST(ZeroWeightTest, a_weighted_location_takes_new_slots) {
    ZeroWeightEnv env(8960, 100);
    const std::string uri = env.target("018f4e2a-3000-7000-8000-0000000000a0");
    auto queue = rawio::Queue::create(64);
    auto spec = one_chunk_spec();
    spec.width = 2;
    spec.failure_domain = RAWSTOR_OBJ_DOMAIN_SERVER;
    ASSERT_EQ(target_create(*queue, uri, spec), 0);
    EXPECT_EQ(slots_on(*queue, uri, env.host2()), 1u);
    EXPECT_EQ(target_remove(*queue, uri), 0);
}

// docs/migration.md, "Weight 0 and draining": a location of weight 0 takes no
// new slot, data or witness, at create or at resize; a create the weighted
// locations cannot satisfy fails instead of falling back onto it.
TEST(ZeroWeightTest, a_zero_weight_location_takes_no_new_slot) {
    ZeroWeightEnv env(8970, 0);
    auto queue = rawio::Queue::create(64);

    auto mirrored = one_chunk_spec();
    mirrored.width = 2;
    mirrored.failure_domain = RAWSTOR_OBJ_DOMAIN_SERVER;
    EXPECT_EQ(
        target_create(
            *queue, env.target("018f4e2a-3000-7000-8000-0000000000a1"), mirrored
        ),
        -EINVAL
    );

    const std::string uri = env.target("018f4e2a-3000-7000-8000-0000000000a2");
    RawstorObjectSpec spread{};
    spread.chunk_size = 1ull << 20;
    spread.size = 8 * spread.chunk_size;
    spread.width = 1;
    ASSERT_EQ(target_create(*queue, uri, spread), 0);
    EXPECT_EQ(slots_on(*queue, uri, env.host2()), 0u);
    ASSERT_EQ(object_resize(*queue, uri, 2 * spread.size), 0);
    rawstor::Target target(rawstd::URI::uriv(uri.c_str()));
    EXPECT_EQ(run(*queue, target.chunks(*queue)).size(), 16u);
    EXPECT_EQ(slots_on(*queue, uri, env.host2()), 0u);

    EXPECT_EQ(copies_on(*queue, env.host2()), 0u);
    EXPECT_EQ(target_remove(*queue, uri), 0);
}
