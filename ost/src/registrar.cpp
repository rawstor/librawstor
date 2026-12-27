#include <ost/registrar.hpp>

#include "meta_cache.hpp"
#include "opts.h"
#include "slot.hpp"

#include <rawio/awaitable.hpp>

#include <rawstd/logging.hpp>

#include <rawstor/protocol.h>

#include <algorithm>
#include <exception>
#include <system_error>
#include <utility>
#include <vector>

#include <unistd.h>

#include <cerrno>
#include <climits>

namespace rawstor {
namespace ostserver {

namespace {

// Until the MDS says otherwise: its own defaults (mds/include/mds/opts.hpp).
constexpr OstRegistered default_asked{
    .heartbeat_interval = 10000,
    .info_interval = 300000,
    .info_refresh_delay = 5000,
};

// How long a stopping OST waits for the MDS to take note that it leaves.
constexpr unsigned int leave_timeout_ms = 2000;

// How often the releases look for the first registration.
constexpr unsigned int unregistered_wait_ms = 100;

bool cancelled(const std::exception& e) {
    auto* error = dynamic_cast<const std::system_error*>(&e);
    return error != nullptr && error->code().value() == ECANCELED;
}

} // namespace

Registrar::Registrar(
    Config config, rawstd::URI store, std::shared_ptr<MetaCache> meta_cache
) :
    _config(std::move(config)),
    _mds_location(_config.mds),
    _store(std::move(store)),
    _meta_cache(std::move(meta_cache)),
    _wake(rawstd::Pipe::Mode::NonBlocking),
    _queue(rawio::Queue::create(64)),
    _asked(default_asked) {
}

Registrar::~Registrar() = default;

void Registrar::_wake_up() noexcept {
    // A full pipe already holds a pending wake-up, so a failed write loses
    // nothing: the request itself is in the flags.
    char byte = 0;
    ssize_t ignored = write(_wake.write_fd(), &byte, 1);
    (void)ignored;
}

void Registrar::members_changed() noexcept {
    _changed = true;
    _wake_up();
}

void Registrar::stop() noexcept {
    _stop_requested = true;
    _wake_up();
}

rawstd::Task<void> Registrar::_sample() {
    try {
        std::unique_ptr<Slot> slot =
            co_await Slot::create(*_queue, _store, _meta_cache);
        RawstorLocationInfo info{};
        MemberDigest members;
        std::exception_ptr error;
        try {
            info = co_await slot->info();
            RawstdUUID token{};
            do {
                std::vector<ChunkGroup> groups;
                co_await slot->list_chunks(
                    RawstdUUID{}, rawstor_opts_list_limit(), groups, token
                );
                for (const ChunkGroup& group : groups) {
                    for (uint64_t offset : group.offsets) {
                        members.add(group.id, offset);
                    }
                }
            } while (!rawstd_uuid_is_nil(&token));
        } catch (...) {
            error = std::current_exception();
        }
        co_await slot->close();
        if (error) {
            std::rethrow_exception(error);
        }
        _info = info;
        _members = members;
        _sampled = true;
    } catch (const std::exception& e) {
        if (!cancelled(e)) {
            rawstd_warning(
                "Sampling %s failed: %s\n", _store.str().c_str(), e.what()
            );
        }
    }
    _sample_due =
        Clock::now() + std::chrono::milliseconds(_asked.info_interval);
}

rawstd::Task<void> Registrar::_register(bool leaving) {
    OstRegistration registration;
    registration.id = _config.id;
    registration.location = _config.location;
    registration.weight = _config.weight;
    registration.domain = _config.domain;
    registration.sampled = _sampled;
    registration.info = _info;
    registration.members = _members;
    registration.leaving = leaving;
    bool failed = false;
    try {
        if (!_mds) {
            _mds = co_await Slot::create(*_queue, _mds_location);
        }
        OstRegistered asked = co_await _mds->register_ost(registration);
        if (asked.heartbeat_interval != 0) {
            _asked.heartbeat_interval = asked.heartbeat_interval;
        }
        if (asked.info_interval != 0) {
            _asked.info_interval = asked.info_interval;
        }
        _asked.info_refresh_delay = asked.info_refresh_delay;
        if (!_registered && !leaving) {
            rawstd_info(
                "Registered with %s at %s in %s\n",
                printable_location(_config.mds).c_str(),
                printable_location(_config.location).c_str(),
                _config.domain.c_str()
            );
        }
        _registered = true;
        _failing = false;
    } catch (const std::exception& e) {
        // Cut short by stop(): says nothing about the MDS, and the OST is
        // still registered as far as it knows. Cut short by its deadline, it
        // is a failure like any other.
        if (!cancelled(e) || !_stop_requested) {
            if (!_failing) {
                rawstd_warning(
                    "Registration with %s failed: %s\n",
                    printable_location(_config.mds).c_str(),
                    cancelled(e) ? "no answer within a heartbeat interval"
                                 : e.what()
                );
            }
            _registered = false;
            _failing = true;
            failed = true;
        }
    }
    // The next attempt starts over on a connection of its own, not inside
    // the retries of this one.
    if (failed && _mds) {
        try {
            co_await _mds->close();
        } catch (const std::exception&) {
        }
        _mds.reset();
    }
}

rawstd::Task<void> Registrar::_sleep_until(Clock::time_point due) {
    auto now = Clock::now();
    if (due <= now) {
        co_return;
    }
    auto usec = std::min<int64_t>(
        std::chrono::ceil<std::chrono::microseconds>(due - now).count(),
        UINT_MAX
    );
    try {
        co_await _queue->timeout(static_cast<unsigned int>(usec));
    } catch (const std::system_error& e) {
        if (e.code().value() != ECANCELED) {
            throw;
        }
    }
}

rawstd::Task<void>
Registrar::_cancel_after(rawstd::Task<void>& task, unsigned int ms) {
    try {
        co_await _queue->timeout(ms * 1000);
    } catch (const std::system_error& e) {
        if (e.code().value() == ECANCELED) {
            co_return;
        }
        throw;
    }
    task.cancel_sticky();
}

rawstd::Task<void> Registrar::_wake_reader() {
    char wake_ups[64];
    while (true) {
        size_t n = 0;
        try {
            n = co_await _queue->read(
                _wake.read_fd(), wake_ups, sizeof(wake_ups)
            );
        } catch (const std::system_error& e) {
            if (e.code().value() == ECANCELED) {
                co_return;
            }
            throw;
        }
        if (n == 0) {
            co_return;
        }
        if (_stop_requested) {
            // Whatever the step: a sample of a large store takes long.
            for (std::optional<rawstd::Task<void>>* work :
                 {&_heartbeat_work, &_sample_work, &_release_sleep}) {
                if (*work && !(*work)->done()) {
                    (*work)->cancel_sticky();
                }
            }
            if (_release_request != nullptr && !_release_request->done()) {
                _release_request->cancel_sticky();
            }
            co_return;
        }
        if (_changed.exchange(false)) {
            // A burst of changes is sampled once, after the last of them.
            _refresh_due = Clock::now() +
                           std::chrono::milliseconds(_asked.info_refresh_delay);
            if (_sample_sleeping && _sample_work && !_sample_work->done()) {
                _sample_work->cancel();
            }
        }
    }
}

/*
 * Every heartbeat interval, whatever the sampler is doing: a sample of a
 * large store can take longer than the lease the registration keeps. Each
 * registration is given one interval, so that one stuck in the retries of an
 * MDS that is down gives way to the next, and the OST is back at most two
 * intervals after the MDS is.
 */
rawstd::Task<void> Registrar::_heartbeats() {
    while (!_stop_requested) {
        _heartbeat_work.emplace(_register(false));
        rawstd::Task<void>& registration = *_heartbeat_work;
        rawstd::Task<void> deadline =
            _cancel_after(registration, _asked.heartbeat_interval);
        co_await registration;
        deadline.cancel();
        co_await deadline;
        if (_stop_requested) {
            break;
        }
        _heartbeat_sleeping = true;
        _heartbeat_work.emplace(_sleep_until(
            Clock::now() + std::chrono::milliseconds(_asked.heartbeat_interval)
        ));
        rawstd::Task<void>& sleep = *_heartbeat_work;
        co_await sleep;
        _heartbeat_sleeping = false;
    }
    _heartbeat_work.reset();
}

// Every info interval, and one info refresh delay after a change; a new
// sample is registered at once rather than with the next heartbeat.
rawstd::Task<void> Registrar::_samples() {
    _sample_due = Clock::now();
    while (!_stop_requested) {
        auto due = _sample_due;
        if (_refresh_due) {
            due = std::min(due, *_refresh_due);
        }
        if (Clock::now() < due) {
            _sample_sleeping = true;
            _sample_work.emplace(_sleep_until(due));
            rawstd::Task<void>& sleep = *_sample_work;
            co_await sleep;
            _sample_sleeping = false;
            continue;
        }
        _refresh_due.reset();
        _sample_work.emplace(_sample());
        rawstd::Task<void>& sample = *_sample_work;
        co_await sample;
        if (_heartbeat_sleeping && _heartbeat_work &&
            !_heartbeat_work->done()) {
            _heartbeat_work->cancel();
        }
    }
    _sample_work.reset();
}

// A request of the releases, given a heartbeat interval like a registration:
// a copy's record is locked while one of them is waited for.
rawstd::Task<void> Registrar::_within_interval(rawstd::Task<void> request) {
    rawstd::Task<void> deadline =
        _cancel_after(request, _asked.heartbeat_interval);
    _release_request = &request;
    if (_stop_requested) {
        request.cancel_sticky();
    }
    std::exception_ptr error;
    try {
        co_await request;
    } catch (...) {
        error = std::current_exception();
    }
    _release_request = nullptr;
    deadline.cancel();
    co_await deadline;
    if (error) {
        std::rethrow_exception(error);
    }
}

rawstd::Task<void> Registrar::_ask_releases(
    const RawstdUUID& plan_id, bool one, std::vector<OstRelease>& out
) {
    if (!_releases_mds) {
        _releases_mds = co_await Slot::create(*_queue, _mds_location);
    }
    out = co_await _releases_mds->ost_releases(_config.id, plan_id, one);
}

rawstd::Task<void> Registrar::_report_released(const RawstdUUID& plan_id) {
    co_await _releases_mds->ost_released(_config.id, plan_id);
}

rawstd::Task<void> Registrar::_ask_ballots(std::vector<OstBallot>& out) {
    if (!_releases_mds) {
        _releases_mds = co_await Slot::create(*_queue, _mds_location);
    }
    out = co_await _releases_mds->ost_ballots(_config.id);
}

rawstd::Task<void> Registrar::_send_vote(const OstVote& vote) {
    co_await _releases_mds->ost_vote(_config.id, vote);
}

rawstd::Task<void> Registrar::_ballot_pass(std::unique_ptr<Slot>& slot) {
    std::vector<OstBallot> page;
    do {
        co_await _within_interval(_ask_ballots(page));
        if (!page.empty() && !slot) {
            slot = co_await Slot::create(*_queue, _store, _meta_cache);
        }
        for (const OstBallot& ballot : page) {
            if (_stop_requested) {
                break;
            }
            OstVote vote;
            vote.request = ballot.request;
            // Given an interval like the requests to the MDS: a copy that
            // does not answer holds neither the votes after it nor the
            // releases, and a stop reaches it.
            auto take = [&]() -> rawstd::Task<void> {
                if (ballot.cmd == RAWSTOR_CMD_SYNC_PREPARE) {
                    vote.ok = co_await slot->sync_prepare(
                        ballot.id, ballot.offset, ballot.ballot, vote.meta
                    );
                } else if (ballot.cmd == RAWSTOR_CMD_SYNC_ACCEPT &&
                           memcmp(
                               ballot.config.plan_id, ballot.plan_id.bytes,
                               sizeof(ballot.config.plan_id)
                           ) == 0) {
                    vote.ok = co_await slot->sync_accept(
                        ballot.id, ballot.offset, 0, ballot.ballot, ballot.next,
                        ballot.config, vote.meta
                    );
                } else {
                    // Only a value of the plan the MDS ends is taken.
                    vote.error = EINVAL;
                }
            };
            try {
                co_await _within_interval(take());
            } catch (const std::system_error& e) {
                // The interval is over: the vote is refused, and the MDS
                // asks again. A stop ends the pass.
                if (e.code().value() == ECANCELED && _stop_requested) {
                    throw;
                }
                vote.ok = false;
                vote.error = e.code().value() == ECANCELED ? ETIMEDOUT
                                                           : e.code().value();
            }
            co_await _within_interval(_send_vote(vote));
        }
    } while (!page.empty() && !_stop_requested);
}

/*
 * The copies ended plans left in the store, a page after another. The MDS
 * places no copy of a chunk on an OST that still has one of it to release, so
 * a debt it names while the copy's record is locked is about the copy that is
 * there, and not about one a newer plan made under the same name.
 */
rawstd::Task<void> Registrar::_release_pass() {
    std::exception_ptr error;
    std::unique_ptr<Slot> slot;
    try {
        // First: a plan ended here leaves copies to release.
        co_await _ballot_pass(slot);
        RawstdUUID after{};
        std::vector<OstRelease> page;
        do {
            co_await _within_interval(_ask_releases(after, false, page));
            if (!page.empty() && !slot) {
                slot = co_await Slot::create(*_queue, _store, _meta_cache);
            }
            for (const OstRelease& release : page) {
                if (_stop_requested) {
                    break;
                }
                after = release.plan_id;
                RawstdUUIDString name;
                rawstd_uuid_to_string(&release.id, &name);
                try {
                    const bool released = co_await slot->remove_owed(
                        release.id, release.offset,
                        [&]() -> rawstd::Task<bool> {
                            std::vector<OstRelease> still;
                            co_await _within_interval(
                                _ask_releases(release.plan_id, true, still)
                            );
                            co_return !still.empty();
                        }
                    );
                    if (released) {
                        co_await _within_interval(
                            _report_released(release.plan_id)
                        );
                        rawstd_info(
                            "Released %s/%llx, left by an ended plan\n", name,
                            (unsigned long long)release.offset
                        );
                        members_changed();
                    }
                } catch (const std::system_error& e) {
                    // The next pass comes back to it.
                    if (e.code().value() == ECANCELED) {
                        throw;
                    }
                    rawstd_warning(
                        "Release of %s/%llx failed: %s\n", name,
                        (unsigned long long)release.offset, e.what()
                    );
                }
            }
        } while (page.size() == RAWSTOR_OST_RELEASE_PAGE && !_stop_requested);
        _release_failing = false;
    } catch (...) {
        error = std::current_exception();
    }
    if (slot) {
        try {
            co_await slot->close();
        } catch (const std::exception& e) {
            if (!cancelled(e)) {
                rawstd_warning("Closing the store: %s\n", e.what());
            }
        }
    }
    if (!error) {
        co_return;
    }
    try {
        std::rethrow_exception(error);
    } catch (const std::exception& e) {
        if (!_stop_requested && !_release_failing) {
            rawstd_warning(
                "Releasing what ended plans left: %s\n",
                cancelled(e) ? "no answer within a heartbeat interval"
                             : e.what()
            );
            _release_failing = true;
        }
    }
    // Like a registration that failed: on a new connection next time.
    if (_releases_mds) {
        try {
            co_await _releases_mds->close();
        } catch (const std::exception&) {
        }
        _releases_mds.reset();
    }
}

rawstd::Task<void> Registrar::_releases() {
    while (!_stop_requested) {
        if (_registered) {
            co_await _release_pass();
        }
        if (_stop_requested) {
            break;
        }
        // Short until the first registration is through.
        const unsigned int ms =
            _registered
                ? _asked.heartbeat_interval
                : std::min(_asked.heartbeat_interval, unregistered_wait_ms);
        _release_sleep.emplace(
            _sleep_until(Clock::now() + std::chrono::milliseconds(ms))
        );
        rawstd::Task<void>& sleep = *_release_sleep;
        co_await sleep;
    }
    _release_sleep.reset();
    if (_releases_mds) {
        try {
            co_await _releases_mds->close();
        } catch (const std::exception&) {
        }
        _releases_mds.reset();
    }
}

rawstd::Task<void> Registrar::_control() {
    rawstd::Task<void> samples = _samples();
    rawstd::Task<void> heartbeats = _heartbeats();
    rawstd::Task<void> releases = _releases();
    co_await heartbeats;
    co_await samples;
    co_await releases;

    if (_registered) {
        rawstd::Task<void> leave = _register(true);
        rawstd::Task<void> deadline = _cancel_after(leave, leave_timeout_ms);
        co_await leave;
        deadline.cancel();
        co_await deadline;
        if (_registered) {
            rawstd_info("Left %s\n", printable_location(_config.mds).c_str());
        }
    }
    if (_mds) {
        try {
            co_await _mds->close();
        } catch (const std::exception& e) {
            rawstd_warning(
                "Closing %s: %s\n", printable_location(_config.mds).c_str(),
                e.what()
            );
        }
        _mds.reset();
    }
}

void Registrar::loop() {
    rawstd::Task<void> reader = _wake_reader();
    rawstd::Task<void> control = _control();
    auto pump = [this](const rawstd::Task<void>& task) {
        while (!task.done()) {
            try {
                _queue->wait();
            } catch (const std::system_error& e) {
                if (e.code().value() != EINTR) {
                    throw;
                }
            }
        }
    };
    pump(control);
    // The reader is still waiting for a byte unless it took the stop.
    reader.cancel();
    pump(reader);
    reader.get();
    control.get();
}

} // namespace ostserver
} // namespace rawstor
