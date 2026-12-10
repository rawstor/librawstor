#include <gtest/gtest.h>

#include "backend.hpp"
#include "location.hpp"
#include "opts.h"
#include "owner.hpp"
#include "rawio_sync.hpp"
#include "slot.hpp"
#include "target.hpp"
#include "tmp_dir.hpp"

#include <rawstor/location.h>
#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <rawio/queue.hpp>

#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <cstring>
#include <list>
#include <memory>
#include <string>
#include <system_error>
#include <vector>

namespace {

RawstdUUID uuid(const char* text) {
    RawstdUUID id;
    EXPECT_EQ(rawstd_uuid_from_string(&id, text), 0);
    return id;
}

const char* const acme = "0197e0a2-7c3b-7d4e-8f10-3a5b6c7d8e9f";

template <typename T>
T run(rawio::Queue& q, rawstd::Task<T> t) {
    while (!t.done()) {
        q.wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    return t.get();
}

RawstorObjectSpec small_spec() {
    return RawstorObjectSpec{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
}

RawstdUUID new_id() {
    RawstdUUID id;
    EXPECT_EQ(rawstd_uuid7_init(&id), 0);
    return id;
}

size_t listed(rawio::Queue& queue, const rawstd::URI& location) {
    rawstor::Location loc({location});
    std::list<rawstor::Target> targets;
    RawstorPaginationToken token = {};
    run(queue, loc.list(queue, 0, targets, token));
    return targets.size();
}

} // namespace

namespace {

// The owner the address of an object stands for.
RawstdUUID owner_of_address(const std::string& address) {
    return rawstor::Target({rawstd::URI(
                               rawstd::URI(address),
                               "0197e0a2-7c3b-7d4e-8f10-000000000001"
                           )})
        .owner();
}

} // namespace

// An address without an account stands for the default account.
TEST(Account, an_address_without_a_account_names_the_default) {
    RawstdUUID id = owner_of_address("ost://10.0.0.1:7777");
    RawstdUUID expected = rawstor::tests::default_owner();
    EXPECT_EQ(rawstd_uuid_cmp(&id, &expected), 0);
}

TEST(Account, address_with_account) {
    RawstdUUID id =
        owner_of_address(std::string("ost://") + acme + "@10.0.0.1:7777");
    RawstdUUID expected = uuid(acme);
    EXPECT_EQ(rawstd_uuid_cmp(&id, &expected), 0);
}

// The nil UUID is an account like any other, not the default one.
TEST(Account, address_with_the_nil_account) {
    RawstdUUID id = owner_of_address(
        "ost://00000000-0000-0000-0000-000000000000@10.0.0.1:7777"
    );
    EXPECT_TRUE(rawstd_uuid_is_nil(&id));
}

TEST(Account, address_with_bad_account) {
    for (const char* address :
         {"ost://acme@10.0.0.1:7777", "ost://*@10.0.0.1:7777"}) {
        try {
            owner_of_address(address);
            FAIL() << address << " names an account";
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), EINVAL) << address;
        }
    }
}

// The URIs of a target agree on the owner.
TEST(Account, a_target_names_one_account) {
    rawstd::URI first(
        rawstd::URI("ost://10.0.0.1:7777"),
        "0197e0a2-7c3b-7d4e-8f10-000000000001"
    );
    rawstd::URI second(
        rawstd::URI("ost://10.0.0.2:7777"),
        "0197e0a2-7c3b-7d4e-8f10-000000000001"
    );
    RawstdUUID owner = uuid(acme);

    EXPECT_NO_THROW(
        rawstor::Target({rawstor::tests::with_account(first, owner),
                         rawstor::tests::with_account(second, owner)})
            .owner()
    );
    try {
        rawstor::Target({rawstor::tests::with_account(first, owner), second})
            .owner();
        FAIL() << "a target names two accounts";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EINVAL);
    }
}

TEST(Account, account_follows_a_child_uri) {
    rawstd::URI named = rawstor::tests::with_account(
        rawstd::URI("mds://10.0.0.2:7776"), uuid(acme)
    );
    rawstd::URI child(named, "0197e0a2-7c3b-7d4e-8f10-000000000001");
    RawstdUUID id = rawstor::Target({child}).owner();
    RawstdUUID expected = uuid(acme);
    EXPECT_EQ(rawstd_uuid_cmp(&id, &expected), 0);
}

// ---- over a real store (docs/accounts.md) ----

// A backend records the owner it is asked to create an object for, and the
// object's own metadata says so; none is recorded when none is given. Which
// owner a location stands for is decided above it (Location, Target).
TEST(AccountTest, an_object_records_the_owner_it_is_created_for) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    RawstdUUID owner = new_id();

    auto backend =
        run(*queue, rawstor::Backend::create(*queue, rawstd::URI(dir.uri())));
    RawstdUUID id = new_id();
    run(*queue,
        backend->create(
            RawstdUUID{}, id, 0, small_spec(), RAWSTOR_MEMBER_DATA, owner
        ));
    auto metas = run(*queue, backend->meta(id, 0));
    ASSERT_EQ(metas.size(), 1u);
    EXPECT_EQ(
        memcmp(metas[0].account_id, owner.bytes, sizeof(metas[0].account_id)), 0
    );

    RawstdUUID other_id = new_id();
    run(*queue, backend->create(
                    RawstdUUID{}, other_id, 0, small_spec(),
                    RAWSTOR_MEMBER_DATA, RawstdUUID{}
                ));
    auto other_metas = run(*queue, backend->meta(other_id, 0));
    ASSERT_EQ(other_metas.size(), 1u);
    RawstdUUID none{};
    EXPECT_EQ(
        memcmp(
            other_metas[0].account_id, none.bytes,
            sizeof(other_metas[0].account_id)
        ),
        0
    );
    run(*queue, backend->close());
}

// The account a location names owns what is created through it, and none
// names the default account: the owner is decided from the address of the
// object, not by the backend.
TEST(AccountTest, a_target_is_created_for_the_account_it_names) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    RawstdUUID owner = new_id();
    rawstd::URI plain(dir.uri());

    rawstor::Target named =
        run(*queue,
            rawstor::Location({rawstor::tests::with_account(plain, owner)})
                .create(*queue, small_spec()));
    rawstor::Target unnamed =
        run(*queue, rawstor::Location({plain}).create(*queue, small_spec()));

    auto account_of_copy = [&](const rawstor::Target& target) {
        auto metas = run(*queue, target.meta(*queue));
        EXPECT_EQ(metas.size(), 1u);
        RawstdUUID account;
        memcpy(account.bytes, metas.front().account_id, sizeof(account.bytes));
        return account;
    };
    RawstdUUID got = account_of_copy(named);
    EXPECT_EQ(rawstd_uuid_cmp(&got, &owner), 0);
    RawstdUUID fallback = rawstor::tests::default_owner();
    got = account_of_copy(unnamed);
    EXPECT_EQ(rawstd_uuid_cmp(&got, &fallback), 0);

    // An account named for the object by a caller overrides the address.
    RawstdUUID other = new_id();
    rawstd::URI address(plain, "0197e0a2-7c3b-7d4e-8f10-000000000002");
    rawstor::Target explicit_owner(std::vector<rawstd::URI>{address});
    run(*queue, explicit_owner.create(*queue, small_spec(), other));
    got = account_of_copy(explicit_owner);
    EXPECT_EQ(rawstd_uuid_cmp(&got, &other), 0);
}

// A listing shows the objects an account owns; a location without an account,
// the administrator's, shows every object.
TEST(AccountTest, listing_shows_the_objects_a_account_owns) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    rawstd::URI plain(dir.uri());
    rawstd::URI in_acme = rawstor::tests::with_account(plain, new_id());
    rawstd::URI in_other = rawstor::tests::with_account(plain, new_id());

    run(*queue,
        rawstor::Location({in_acme}).create(*queue, new_id(), small_spec()));
    run(*queue,
        rawstor::Location({in_acme}).create(*queue, new_id(), small_spec()));
    run(*queue,
        rawstor::Location({in_other}).create(*queue, new_id(), small_spec()));
    run(*queue,
        rawstor::Location({plain}).create(*queue, new_id(), small_spec()));

    EXPECT_EQ(listed(*queue, in_acme), 2u);
    EXPECT_EQ(listed(*queue, in_other), 1u);
    EXPECT_EQ(listed(*queue, plain), 4u);
    EXPECT_EQ(
        listed(*queue, rawstor::tests::with_account(plain, new_id())), 0u
    );
}

// A listing's targets name the owner of each object, also for the
// administrator, and none for the default account.
TEST(AccountTest, listed_targets_name_their_owner) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    rawstd::URI plain(dir.uri());
    RawstdUUID acme = new_id();
    RawstdUUID in_acme = new_id();
    RawstdUUID in_none = new_id();

    run(*queue, rawstor::Location({rawstor::tests::with_account(plain, acme)})
                    .create(*queue, in_acme, small_spec()));
    run(*queue,
        rawstor::Location({plain}).create(*queue, in_none, small_spec()));

    std::list<rawstor::Target> targets;
    RawstorPaginationToken token = {};
    run(*queue, rawstor::Location({rawstor::tests::with_account(plain, acme)})
                    .list(*queue, 0, targets, token));
    ASSERT_EQ(targets.size(), 1u);
    for (const rawstd::URI& uri : targets.front().uris()) {
        RawstdUUID named = rawstor::tests::named_owner(uri);
        EXPECT_EQ(rawstd_uuid_cmp(&named, &acme), 0);
    }

    // The administrator's listing: acme's object names acme, the other one
    // the default account by naming none.
    targets.clear();
    token = {};
    run(*queue, rawstor::Location({plain}).list(*queue, 0, targets, token));
    ASSERT_EQ(targets.size(), 2u);
    size_t named_acme = 0;
    for (const rawstor::Target& target : targets) {
        for (const rawstd::URI& uri : target.uris()) {
            RawstdUUID named = rawstor::tests::named_owner(uri);
            if (rawstd_uuid_is_nil(&named)) {
                RawstdUUID owner = rawstor::Target({uri}).owner();
                RawstdUUID fallback = rawstor::tests::default_owner();
                EXPECT_EQ(rawstd_uuid_cmp(&owner, &fallback), 0);
            } else {
                EXPECT_EQ(rawstd_uuid_cmp(&named, &acme), 0);
                ++named_acme;
            }
        }
    }
    EXPECT_EQ(named_acme, 1u);
}

// The filter comes before the page: a page of an account's objects is full even
// when objects of other accounts sort between them.
TEST(AccountTest, a_page_is_filled_with_the_objects_of_the_account) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    rawstd::URI plain(dir.uri());
    rawstd::URI acme = rawstor::tests::with_account(plain, new_id());
    rawstd::URI other = rawstor::tests::with_account(plain, new_id());

    // Ids sort in creation order.
    for (int i = 0; i < 3; ++i) {
        run(*queue,
            rawstor::Location({other}).create(*queue, new_id(), small_spec()));
    }
    for (int i = 0; i < 3; ++i) {
        run(*queue,
            rawstor::Location({acme}).create(*queue, new_id(), small_spec()));
    }

    rawstor::Location location({acme});
    std::list<rawstor::Target> targets;
    RawstorPaginationToken token = {};
    run(*queue, location.list(*queue, 2, targets, token));
    EXPECT_EQ(targets.size(), 2u);
    EXPECT_FALSE(rawstor_pagination_token_empty(&token));
    run(*queue, location.list(*queue, 2, targets, token));
    EXPECT_EQ(targets.size(), 1u);
}

// The account a location names owns what is created through it and limits what
// is listed through it, and the targets name their owners.
TEST(AccountTest, a_location_names_the_account_through_the_c_api) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    rawstd::URI plain(dir.uri());
    RawstdUUID acme = new_id();
    RawstdUUID other = new_id();
    RawstdUUIDString acme_text;
    rawstd_uuid_to_string(&acme, &acme_text);

    // An administrator creates an object for acme by naming it.
    char target[512];
    RawstorObjectSpec spec = small_spec();
    rawstd::URI as_acme = rawstor::tests::with_account(plain, acme);
    ssize_t res =
        rawstor::tests::sync_run(queue.get(), [&](auto cb, void* data) {
            return rawstor_location_create(
                queue.get(), as_acme.str().c_str(), nullptr, &spec, target,
                sizeof(target), cb, data
            );
        });
    ASSERT_GT(res, 0);
    EXPECT_NE(std::string(target).find(acme_text), std::string::npos);
    char owner[64];
    ASSERT_GT(rawstor_target_account(target, owner, sizeof(owner)), 0);
    EXPECT_STREQ(owner, acme_text);

    auto list_as = [&](const rawstd::URI& location) {
        RawstorStringList* targets = nullptr;
        RawstorPaginationToken token = {};
        ssize_t lres =
            rawstor::tests::sync_run(queue.get(), [&](auto cb, void* data) {
                return rawstor_location_list(
                    queue.get(), location.str().c_str(), 0, &targets, &token,
                    cb, data
                );
            });
        EXPECT_EQ(lres, 0);
        size_t count = rawstor_string_list_size(targets);
        if (count == 1) {
            char listed[64];
            EXPECT_GT(
                rawstor_target_account(
                    *rawstor_string_list_iter(targets), listed, sizeof(listed)
                ),
                0
            );
            EXPECT_STREQ(listed, acme_text);
        }
        rawstor_string_list_delete(targets);
        return count;
    };
    EXPECT_EQ(list_as(as_acme), 1u);
    EXPECT_EQ(list_as(rawstor::tests::with_account(plain, other)), 0u);
    EXPECT_EQ(list_as(plain), 1u);
}

// The account of a target string: the one it names, the default account when it
// names none, and an error for a string that names two.
TEST(AccountTest, the_account_of_a_target) {
    std::string object = "0197e0a2-7c3b-7d4e-8f10-000000000001";
    char buf[64];

    std::string named =
        std::string("ost://") + acme + "@10.0.0.1:7777/" + object;
    ASSERT_GT(rawstor_target_account(named.c_str(), buf, sizeof(buf)), 0);
    EXPECT_STREQ(buf, acme);

    std::string plain = "ost://10.0.0.1:7777/" + object;
    ASSERT_GT(rawstor_target_account(plain.c_str(), buf, sizeof(buf)), 0);
    EXPECT_STREQ(buf, RAWSTOR_DEFAULT_ACCOUNT);

    // Mirrors of one object name one account.
    std::string mirrors = named + ",ost://" + acme + "@10.0.0.2:7777/" + object;
    ASSERT_GT(rawstor_target_account(mirrors.c_str(), buf, sizeof(buf)), 0);
    EXPECT_STREQ(buf, acme);
    std::string split = named + "," + plain;
    EXPECT_EQ(rawstor_target_account(split.c_str(), buf, sizeof(buf)), -EINVAL);

    // The length alone, as snprintf() does.
    EXPECT_EQ(rawstor_target_account(named.c_str(), nullptr, 0), 36);
}

// An object id is unique on its own: another account cannot create it again.
TEST(AccountTest, an_object_id_is_unique_across_accounts) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    rawstd::URI plain(dir.uri());
    RawstdUUID id = new_id();

    run(*queue,
        rawstor::Location({rawstor::tests::with_account(plain, new_id())})
            .create(*queue, id, small_spec()));
    EXPECT_THROW(
        run(*queue,
            rawstor::Location({rawstor::tests::with_account(plain, new_id())})
                .create(*queue, id, small_spec())),
        std::system_error
    );
}

// A transfer records the new owner with every copy of the object, wherever the
// copy is, and listings follow; doing it again changes nothing.
TEST(AccountTest, a_transfer_makes_another_account_the_owner_of_every_copy) {
    rawstor::tests::TmpDir first;
    rawstor::tests::TmpDir second;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    RawstdUUID acme_id = new_id();
    RawstdUUID other_id = new_id();
    rawstd::URI first_uri(first.uri());
    rawstd::URI second_uri(second.uri());

    RawstorObjectSpec spec = small_spec();
    spec.width = 2;
    rawstor::Target target = run(
        *queue,
        rawstor::Location({rawstor::tests::with_account(first_uri, acme_id),
                           rawstor::tests::with_account(second_uri, acme_id)})
            .create(*queue, spec)
    );

    auto owners = [&] {
        std::vector<RawstdUUID> ret;
        for (const auto& meta : run(*queue, target.meta(*queue))) {
            RawstdUUID owner;
            memcpy(owner.bytes, meta.account_id, sizeof(owner.bytes));
            ret.push_back(owner);
        }
        return ret;
    };
    auto listed_for = [&](const RawstdUUID& account) {
        return listed(
                   *queue, rawstor::tests::with_account(first_uri, account)
               ) +
               listed(
                   *queue, rawstor::tests::with_account(second_uri, account)
               );
    };

    EXPECT_EQ(listed_for(acme_id), 2u);
    EXPECT_EQ(listed_for(other_id), 0u);

    for (int attempt = 0; attempt < 2; ++attempt) {
        run(*queue, target.transfer(*queue, other_id));
        std::vector<RawstdUUID> got = owners();
        ASSERT_EQ(got.size(), 2u);
        for (const RawstdUUID& owner : got) {
            EXPECT_EQ(rawstd_uuid_cmp(&owner, &other_id), 0);
        }
    }
    EXPECT_EQ(listed_for(acme_id), 0u);
    EXPECT_EQ(listed_for(other_id), 2u);

    // The state of the copy is untouched.
    for (const auto& meta : run(*queue, target.meta(*queue))) {
        EXPECT_EQ(meta.spec.size, spec.size);
        EXPECT_EQ(meta.member_role, RAWSTOR_MEMBER_DATA);
    }
}

// The nil account owns objects like any other: what it owns is listed for it,
// and an address that names no account still lists every object.
TEST(AccountTest, the_nil_account_owns_an_object) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    rawstd::URI uri(dir.uri());
    const RawstdUUID nil{};

    rawstor::Target target =
        run(*queue, rawstor::Location({rawstor::tests::with_account(uri, nil)})
                        .create(*queue, small_spec()));

    RawstdUUID owner = target.owner();
    EXPECT_TRUE(rawstd_uuid_is_nil(&owner));
    for (const auto& meta : run(*queue, target.meta(*queue))) {
        RawstdUUID got;
        memcpy(got.bytes, meta.account_id, sizeof(got.bytes));
        EXPECT_TRUE(rawstd_uuid_is_nil(&got));
    }
    EXPECT_EQ(listed(*queue, rawstor::tests::with_account(uri, nil)), 1u);
    EXPECT_EQ(listed(*queue, rawstor::tests::with_account(uri, new_id())), 0u);
    EXPECT_EQ(
        listed(
            *queue,
            rawstor::tests::with_account(uri, rawstor::tests::default_owner())
        ),
        0u
    );
    EXPECT_EQ(listed(*queue, uri), 1u);
}

// A copy is created for the nil account, a data one and a witness alike.
TEST(AccountTest, a_copy_is_created_for_the_nil_account) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    std::unique_ptr<rawstor::Slot> slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(dir.uri())));

    for (RawstorMemberRole role :
         {RAWSTOR_MEMBER_DATA, RAWSTOR_MEMBER_WITNESS}) {
        RawstdUUID id = new_id();
        run(*queue, slot->create(id, 0, small_spec(), role, RawstdUUID{}));
        auto metas = run(*queue, slot->meta(id, 0));
        ASSERT_EQ(metas.size(), 1u);
        RawstdUUID owner;
        memcpy(owner.bytes, metas.front().account_id, sizeof(owner.bytes));
        EXPECT_TRUE(rawstd_uuid_is_nil(&owner));
    }
}

// An object is transferred to the nil account and back.
TEST(AccountTest, a_transfer_to_the_nil_account) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    rawstd::URI uri(dir.uri());
    rawstor::Target target =
        run(*queue, rawstor::Location({uri}).create(*queue, small_spec()));
    const RawstdUUID nil{};
    const RawstdUUID fallback = rawstor::tests::default_owner();

    run(*queue, target.transfer(*queue, nil));
    for (const auto& meta : run(*queue, target.meta(*queue))) {
        RawstdUUID owner;
        memcpy(owner.bytes, meta.account_id, sizeof(owner.bytes));
        EXPECT_TRUE(rawstd_uuid_is_nil(&owner));
    }
    EXPECT_EQ(listed(*queue, rawstor::tests::with_account(uri, nil)), 1u);
    EXPECT_EQ(listed(*queue, rawstor::tests::with_account(uri, fallback)), 0u);

    run(*queue, target.transfer(*queue, fallback));
    EXPECT_EQ(listed(*queue, rawstor::tests::with_account(uri, nil)), 0u);
    EXPECT_EQ(listed(*queue, rawstor::tests::with_account(uri, fallback)), 1u);

    // The C API refuses what is not an account before it starts anything.
    std::string address = rawstd::URI::uris(target.uris());
    EXPECT_EQ(
        rawstor_target_transfer(
            queue.get(), address.c_str(), "nonsense",
            [](ssize_t, void*) { return 0; }, nullptr
        ),
        -EINVAL
    );
}
