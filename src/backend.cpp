#include "backend.hpp"

#include "config.h"
#include "file_backend.hpp"
#include "lvm_backend.hpp"
#include "mds_backend.hpp"
#include "ost_backend.hpp"
#if defined(RAWSTOR_WITH_LIBXXHASH)
#include "raw_backend.hpp"
#endif
#include "zfs_backend.hpp"

#include <rawstd/logging.h>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>

#include <unistd.h>

#include <cstring>

namespace rawstor {

Backend::Backend(Private, rawio::Queue& queue, const rawstd::URI& location) :
    _location(location),
    _fd(-1),
    _queue(queue) {
}

Backend::~Backend() {
    if (_fd != -1) {
        rawstd_debug("fd %d: Close\n", _fd);
        if (::close(_fd) == -1) {
            int error = errno;
            errno = 0;
            rawstd_error(
                "Backend::~Backend(): Close failed: %s\n", strerror(error)
            );
        }
    }
}

rawstd::Task<std::shared_ptr<Backend>> Backend::create(
    rawio::Queue& queue, const rawstd::URI& location, bool try_rdma
) {
    std::shared_ptr<Backend> backend;
    if (location.scheme() == "missing") {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
    }
    if (location.scheme() == "ost") {
        backend = std::make_shared<rawstor::ost::Backend>(
            Private(), queue, location, try_rdma
        );
    } else if (location.scheme() == "file") {
        backend = std::make_shared<rawstor::file::Backend>(
            Private(), queue, location
        );
    } else if (location.scheme() == "lvm") {
        backend =
            std::make_shared<rawstor::lvm::Backend>(Private(), queue, location);
    } else if (location.scheme() == "zfs") {
        backend =
            std::make_shared<rawstor::zfs::Backend>(Private(), queue, location);
    } else if (location.scheme() == "mds") {
        backend =
            std::make_shared<rawstor::mds::Backend>(Private(), queue, location);
#if defined(RAWSTOR_WITH_LIBXXHASH)
    } else if (location.scheme() == "raw") {
        backend =
            std::make_shared<rawstor::raw::Backend>(Private(), queue, location);
#endif
    } else {
        rawstd_error("Unexpected URI scheme: %s\n", location.str().c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    rawstd_debug("Connecting to %s...\n", location.str().c_str());
    co_await backend->_connect();
    rawstd_debug("%s: Connected\n", backend->str().c_str());

    co_return backend;
}

rawstd::Task<std::vector<rawstd::URI>>
Backend::resolve_targets(const RawstdUUID&, const RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::WireShape>
Backend::resolve_shape(const RawstdUUID&, const RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::WireChunkMembership>
Backend::resolve_membership(const RawstdUUID&, uint64_t, const RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::Operation> Backend::operation_start_migrate(
    const RawstdUUID&, const RawstdUUID&, const std::string&, const std::string&
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::Operation> Backend::operation_start_mirrors(
    const RawstdUUID&, const RawstdUUID&, uint8_t
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::Operation> Backend::operation_start_resize(
    const RawstdUUID&, const RawstdUUID&, uint64_t
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::OperationState>
Backend::operation_abort(const RawstdUUID&, const RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::OperationState>
Backend::operation_finish(const RawstdUUID&, const RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::Plan> Backend::plan_create(
    const RawstdUUID&, uint64_t, const RawstdUUID&, const RawstdUUID&
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::PlanState>
Backend::plan_publish(const RawstdUUID&, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::PlanState> Backend::plan_close(const RawstdUUID&, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::PlanState> Backend::plan_abort(const RawstdUUID&, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<mds::OperationState>
Backend::plan_renew(const RawstdUUID&, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<std::vector<mds::WireRelease>>
Backend::plan_releases(const RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void>
Backend::plan_released(const RawstdUUID&, const RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void>
Backend::list_locations(unsigned int, std::vector<std::string>&, RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<OstRegistered> Backend::register_ost(const OstRegistration&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<std::vector<OstRelease>>
Backend::ost_releases(const RawstdUUID&, const RawstdUUID&, bool) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<std::vector<OstBallot>> Backend::ost_ballots(const RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void> Backend::ost_vote(const RawstdUUID&, const OstVote&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void> Backend::ost_released(const RawstdUUID&, const RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void> Backend::set_version(
    const RawstdUUID&, const RawstdUUID&, uint64_t, const RawstdUUID&
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void> Backend::release(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& plan_id
) {
    const std::vector<RawstorObjectMeta> records =
        co_await meta(id, offset, RawstdUUID{});
    if (records.size() != 1) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    const RawstorObjectConfig& config = records.front().config;
    if (config.epoch != 0 &&
        memcmp(config.plan_id, plan_id.bytes, sizeof(plan_id.bytes)) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    co_await remove(idempotency_key, id, offset);
}

rawstd::Task<void> Backend::remove_version(
    const RawstdUUID&, const RawstdUUID&, uint64_t, const RawstdUUID&
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void> Backend::create_version(
    const RawstdUUID&, const RawstdUUID&, uint64_t, const RawstdUUID&
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void> Backend::commit_version(
    const RawstdUUID&, uint64_t, const RawstdUUID&, uint64_t
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void>
Backend::freeze(const RawstdUUID&, uint64_t, const RawstdUUID&, uint64_t) {
    co_return;
}

rawstd::Task<void>
Backend::thaw(const RawstdUUID&, uint64_t, const RawstdUUID&) {
    co_return;
}

rawstd::Task<std::vector<RawstdUUID>>
Backend::list_versions(const RawstdUUID&, uint64_t) {
    co_return std::vector<RawstdUUID>{};
}

rawstd::Task<size_t> Backend::ec_write(
    const void*, size_t, uint64_t, uint32_t, uint64_t, uint32_t, uint64_t,
    uint64_t, bool, bool, void*
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<size_t> Backend::ec_writev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
    uint32_t epoch, uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
    uint64_t boot_id, bool sync, bool zero_data
) {
    if (zero_data || size == 0) {
        co_return co_await ec_write(
            nullptr, size, offset, epoch, seq, write_set, trimmed_seq, boot_id,
            sync, zero_data, nullptr
        );
    }
    if (niov == 1 && iov[0].iov_len >= size) {
        co_return co_await ec_write(
            iov[0].iov_base, size, offset, epoch, seq, write_set, trimmed_seq,
            boot_id, sync, false, nullptr
        );
    }
    std::vector<uint8_t> tmp(size);
    size_t done = 0;
    for (unsigned int i = 0; i < niov && done < size; ++i) {
        const size_t n = std::min(iov[i].iov_len, size - done);
        if (n > 0) {
            memcpy(tmp.data() + done, iov[i].iov_base, n);
            done += n;
        }
    }
    co_return co_await ec_write(
        tmp.data(), size, offset, epoch, seq, write_set, trimmed_seq, boot_id,
        sync, false, nullptr
    );
}

rawstd::Task<size_t> Backend::ec_write_xor(
    const void*, size_t, uint64_t, uint32_t, uint64_t, uint32_t, uint64_t,
    uint64_t, bool
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<EcUndoReport> Backend::ec_undo_query(uint32_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void> Backend::ec_rollback(uint32_t, uint64_t, uint64_t, bool) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void>
Backend::resize(const RawstdUUID&, const RawstdUUID&, uint64_t, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

std::string Backend::str() const {
    // Only ost::Backend ever calls set_fd() -- file/lvm/zfs backends have
    // no socket of their own, so _fd stays at its constructor default of
    // -1 forever. Printing "fd -1" there reads as a failure ("no valid
    // fd") even on the success path (e.g. "fd -1: Connected"), so those
    // backends identify themselves by location instead.
    if (_fd == -1) {
        return _location.str();
    }
    std::ostringstream oss;
    oss << _location.str() << " (fd " << _fd << ")";
    return oss.str();
}

} // namespace rawstor
