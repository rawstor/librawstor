#include "client.hpp"

#include <rawstor/location.h>
#include <rawstor/target.h>

#include <rawstd/gpp.hpp>
#include <rawstd/hash.h>

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <unistd.h>

#include <stdexcept>
#include <vector>

#include <cstring>

namespace {

void send_all(int fd, const void* buf, size_t size) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < size) {
        ssize_t res = ::send(fd, p + sent, size - sent, 0);
        if (res == -1 && errno == EINTR) {
            continue;
        }
        if (res == -1) {
            RAWSTD_THROW_ERRNO();
        }
        sent += static_cast<size_t>(res);
    }
}

void recv_all(int fd, void* buf, size_t size) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < size) {
        ssize_t res = ::recv(fd, p + got, size - got, 0);
        if (res == -1 && errno == EINTR) {
            continue;
        }
        if (res == -1) {
            RAWSTD_THROW_ERRNO();
        }
        if (res == 0) {
            throw std::runtime_error("Client: peer closed the connection");
        }
        got += static_cast<size_t>(res);
    }
}

} // namespace

namespace rawstor {
namespace ostserver {
namespace tests {

Client::Client(int fd) : _fd(fd), _next_cid(0), _account{} {
    // A response that never comes fails the test instead of blocking the
    // whole binary: the pump loops that wait for one give up after their
    // own budget but do not always stop the test.
    timeval timeout{30, 0};
    if (::setsockopt(_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ==
        -1) {
        RAWSTD_THROW_ERRNO();
    }
}

void Client::set_account(const RawstdUUID& account) {
    _account = account;
}

Client::~Client() {
    if (_fd != -1) {
        ::close(_fd);
    }
}

uint16_t Client::send_allocate_for(
    const RawstdUUID& owner, const RawstdUUID& id, uint64_t size,
    unsigned int width
) {
    uint16_t cid = _next_cid++;
    RawstorFrameAllocate frame = {
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_ALLOCATE,
                .cid = cid,
            },
        .payload = {
            .account_id = {},
            .object_id = {},
            .chunk_offset = 0,
            .size = size,
            .stripe_width = 0,
            .chunk_shift = 0,
            .failure_domain = 0,
            .width = static_cast<uint8_t>(width),
            .member_role = RAWSTOR_MEMBER_DATA,
        },
    };
    std::memcpy(
        frame.payload.account_id, owner.bytes, sizeof(frame.payload.account_id)
    );
    std::memcpy(frame.payload.object_id, id.bytes, sizeof(id.bytes));
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

RawstdUUID Client::default_owner() {
    RawstdUUID id;
    rawstd_uuid_from_string(&id, RAWSTOR_DEFAULT_ACCOUNT);
    return id;
}

uint16_t
Client::send_allocate(const RawstdUUID& id, uint64_t size, unsigned int width) {
    return send_allocate_for(
        rawstd_uuid_is_nil(&_account) ? default_owner() : _account, id, size,
        width
    );
}

uint16_t Client::send_set_object(
    const RawstdUUID& id, uint64_t chunk_offset, const RawstdUUID& session_id
) {
    uint16_t cid = _next_cid++;
    RawstorFrameSetObject frame = {
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_SET_OBJECT,
                .cid = cid,
            },
        .payload = {
            .session_id = {},
            .object_id = {},
            .offset = chunk_offset,
            .version_id = {},
            .val = 0,
        },
    };
    std::memcpy(frame.payload.object_id, id.bytes, sizeof(id.bytes));
    std::memcpy(
        frame.payload.session_id, session_id.bytes, sizeof(session_id.bytes)
    );
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t Client::send_meta(const RawstdUUID& id, uint64_t chunk_offset) {
    uint16_t cid = _next_cid++;
    RawstorFrameBasic frame{};
    frame.head = {.magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_META, .cid = cid};
    std::memcpy(frame.payload.object_id, id.bytes, sizeof(id.bytes));
    frame.payload.offset = chunk_offset;
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t Client::send_freeze_thaw(
    RawstorCommandType cmd, const RawstdUUID& id, uint64_t chunk_offset,
    const RawstdUUID& token, uint64_t lease_ms
) {
    uint16_t cid = _next_cid++;
    RawstorFrameBasic frame{};
    frame.head = {.magic = RAWSTOR_MAGIC, .cmd = cmd, .cid = cid};
    std::memcpy(frame.payload.object_id, id.bytes, sizeof(id.bytes));
    frame.payload.offset = chunk_offset;
    std::memcpy(frame.payload.version_id, token.bytes, sizeof(token.bytes));
    frame.payload.val = lease_ms;
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t Client::send_sync(RawstorFrameSyncPropose frame) {
    uint16_t cid = _next_cid++;
    frame.head.magic = RAWSTOR_MAGIC;
    frame.head.cid = cid;
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t Client::send_write_at_epoch(
    uint64_t offset, const void* buf, size_t size, uint64_t epoch, uint8_t flags
) {
    uint16_t cid = _next_cid++;
    RawstorFrameIO frame{};
    frame.head = {.magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_WRITE, .cid = cid};
    frame.payload.offset = offset;
    frame.payload.hash = rawstd_hash_scalar(buf, size);
    frame.payload.len = static_cast<uint32_t>(size);
    frame.payload.flags = flags;
    frame.payload.epoch = epoch;
    send_all(_fd, &frame, sizeof(frame));
    send_all(_fd, buf, size);
    return cid;
}

uint16_t Client::send_flush_at_epoch(uint64_t epoch) {
    uint16_t cid = _next_cid++;
    RawstorFrameBasic frame{};
    frame.head = {.magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_FLUSH, .cid = cid};
    frame.payload.val = epoch;
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t Client::send_leave() {
    uint16_t cid = _next_cid++;
    RawstorFrameBasic frame{};
    frame.head = {.magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_LEAVE, .cid = cid};
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t
Client::send_write(uint64_t offset, const void* buf, size_t size, bool sync) {
    uint16_t cid = _next_cid++;
    RawstorFrameIO frame = {
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_WRITE,
                .cid = cid,
            },
        .payload = {
            .offset = offset,
            .hash = rawstd_hash_scalar(buf, size),
            .epoch = 0,
            .len = static_cast<uint32_t>(size),
            .flags = static_cast<uint8_t>(sync ? RAWSTOR_FLAG_SYNC : 0),
        },
    };
    send_all(_fd, &frame, sizeof(frame));
    send_all(_fd, buf, size);
    return cid;
}

uint16_t Client::send_read(uint64_t offset, uint32_t size, uint64_t epoch) {
    uint16_t cid = _next_cid++;
    RawstorFrameIO frame = {
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_READ,
                .cid = cid,
            },
        .payload = {
            .offset = offset, .hash = 0, .epoch = epoch, .len = size, .flags = 0
        },
    };
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t Client::send_discard(uint64_t offset, uint32_t size) {
    uint16_t cid = _next_cid++;
    RawstorFrameIO frame = {
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_DISCARD,
                .cid = cid,
            },
        .payload = {
            .offset = offset, .hash = 0, .epoch = 0, .len = size, .flags = 0
        },
    };
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t Client::send_write_zeroes(
    uint64_t offset, uint32_t size, bool unmap, bool sync, uint8_t flags,
    uint64_t epoch
) {
    uint16_t cid = _next_cid++;
    flags |= static_cast<uint8_t>(
        (unmap ? RAWSTOR_FLAG_UNMAP : 0) | (sync ? RAWSTOR_FLAG_SYNC : 0)
    );
    RawstorFrameIO frame = {
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_WRITE_ZEROES,
                .cid = cid,
            },
        .payload = {
            .offset = offset,
            .hash = 0,
            .epoch = epoch,
            .len = size,
            .flags = flags,
        },
    };
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t Client::send_list(
    const RawstdUUID& token, uint32_t limit, const std::string& held_by,
    std::optional<uint8_t> scope
) {
    uint16_t cid = _next_cid++;
    RawstorFrameList frame = {
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_LIST,
                .cid = cid,
            },
        .payload = {
            .account_id = {},
            .token_id = {},
            .limit = limit,
            .held_by_len = static_cast<uint16_t>(held_by.size()),
            .scope = scope.value_or(
                static_cast<uint8_t>(
                    rawstd_uuid_is_nil(&_account) ? RAWSTOR_LIST_SCOPE_ALL
                                                  : RAWSTOR_LIST_SCOPE_ACCOUNT
                )
            ),
            .reserved = 0,
        },
    };
    std::memcpy(
        frame.payload.account_id, _account.bytes,
        sizeof(frame.payload.account_id)
    );
    std::memcpy(frame.payload.token_id, token.bytes, sizeof(token.bytes));
    std::vector<unsigned char> request(sizeof(frame) + held_by.size());
    std::memcpy(request.data(), &frame, sizeof(frame));
    std::memcpy(request.data() + sizeof(frame), held_by.data(), held_by.size());
    send_all(_fd, request.data(), request.size());
    return cid;
}

uint16_t Client::send_handshake(uint64_t features) {
    uint16_t cid = _next_cid++;
    RawstorFrameHandshake frame = {
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_HANDSHAKE,
                .cid = cid,
            },
        .payload = {.features = features},
    };
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t Client::send_list_locations() {
    uint16_t cid = _next_cid++;
    RawstorFrameListLocations frame{};
    frame.head = {
        .magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_LIST_LOCATIONS, .cid = cid
    };
    send_all(_fd, &frame, sizeof(frame));
    return cid;
}

uint16_t Client::send_unknown_command() {
    uint16_t cid = _next_cid++;
    RawstorFrameHead head = {
        .magic = RAWSTOR_MAGIC,
        .cmd = 9999,
        .cid = cid,
    };
    send_all(_fd, &head, sizeof(head));
    return cid;
}

RawstorFrameResponse Client::recv_response(void* payload, size_t payload_size) {
    RawstorFrameResponse response;
    recv_all(_fd, &response, sizeof(response));
    if (payload_size > 0) {
        recv_all(_fd, payload, payload_size);
    }
    return response;
}

void Client::recv_payload(void* payload, size_t size) {
    recv_all(_fd, payload, size);
}

size_t Client::bytes_available() const {
    int n = 0;
    if (::ioctl(_fd, FIONREAD, &n) == -1) {
        RAWSTD_THROW_ERRNO();
    }
    return static_cast<size_t>(n);
}

} // namespace tests
} // namespace ostserver
} // namespace rawstor
