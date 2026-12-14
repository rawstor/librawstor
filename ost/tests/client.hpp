#ifndef RAWSTOR_OSTSERVER_TESTS_CLIENT_HPP
#define RAWSTOR_OSTSERVER_TESTS_CLIENT_HPP

#include <rawstor/protocol.h>

#include <rawstd/uuid.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace rawstor {
namespace ostserver {
namespace tests {

// A minimal, synchronous OST-protocol client wrapping one end of an
// already-connected stream socket (see test_client.cpp: a socketpair(),
// the other end handed directly to ostserver::Client::create() -- no real
// Server, no TCP) -- deliberately not librawstor's own async client, so a
// test controls exactly what bytes go out and when, independent of
// Slot/Backend's own pipelining and retry behavior.
class Client final {
private:
    int _fd;
    uint16_t _next_cid;
    RawstdUUID _account;

public:
    // Takes ownership of fd (closed by the destructor).
    explicit Client(int fd);
    Client(const Client&) = delete;
    Client(Client&&) = delete;
    ~Client();

    Client& operator=(const Client&) = delete;
    Client& operator=(Client&&) = delete;

    // The account of the following ALLOCATE (its owner) and LIST (its filter);
    // none until set. An ALLOCATE while none is set creates for the default
    // account, which every object needs an owner of.
    void set_account(const RawstdUUID& account);

    // The account an object belongs to when none is named.
    static RawstdUUID default_owner();

    // ALLOCATE for exactly `owner`, nil included.
    uint16_t send_allocate_for(
        const RawstdUUID& owner, const RawstdUUID& id, uint64_t size,
        unsigned int width
    );

    // Each send_*() returns the cid it used, for matching against the
    // eventual recv_response().
    uint16_t
    send_allocate(const RawstdUUID& id, uint64_t size, unsigned int width);
    uint16_t send_set_object(
        const RawstdUUID& id, uint64_t chunk_offset = 0,
        const RawstdUUID& session_id = {}
    );
    uint16_t send_list_locations();
    // HANDSHAKE offering `features`; its answer is a payload of 8 bytes.
    uint16_t send_handshake(uint64_t features);
    uint16_t send_meta(const RawstdUUID& id, uint64_t chunk_offset);
    uint16_t send_leave();
    // SYNC_PREPARE/SYNC_ACCEPT (`frame.head.cmd`); the cid is filled in.
    uint16_t send_freeze_thaw(
        RawstorCommandType cmd, const RawstdUUID& id, uint64_t chunk_offset,
        const RawstdUUID& token, uint64_t lease_ms = 0
    );
    uint16_t send_sync(RawstorFrameSyncPropose frame);
    // WRITE/FLUSH stamped with the writer's configuration epoch, WRITE
    // with RAWSTOR_FLAG_* `flags`.
    uint16_t send_write_at_epoch(
        uint64_t offset, const void* buf, size_t size, uint64_t epoch,
        uint8_t flags = 0
    );
    uint16_t send_flush_at_epoch(uint64_t epoch);
    uint16_t
    send_write(uint64_t offset, const void* buf, size_t size, bool sync);
    uint16_t send_read(uint64_t offset, uint32_t size, uint64_t epoch = 0);
    uint16_t send_discard(uint64_t offset, uint32_t size);
    uint16_t send_write_zeroes(
        uint64_t offset, uint32_t size, bool unmap, bool sync,
        uint8_t flags = 0, uint64_t epoch = 0
    );
    // The scope is ALL for the nil account and ACCOUNT otherwise, unless
    // `scope` says what to send.
    uint16_t send_list(
        const RawstdUUID& token, uint32_t limit,
        const std::string& held_by = {},
        std::optional<uint8_t> scope = std::nullopt
    );
    // Sends just a `RawstorFrameHead` with a command code none of the
    // send_*() above use -- the server's own default: case answers this
    // without ever trying to read a payload for it (it can't know the
    // shape of a command it doesn't recognize), so there's nothing to
    // follow the head with here either.
    uint16_t send_unknown_command();

    // Blocking: reads exactly one response frame, then -- if payload_size
    // is nonzero (a READ response) -- that many bytes of payload after
    // it.
    RawstorFrameResponse
    recv_response(void* payload = nullptr, size_t payload_size = 0);

    // Reads `size` more bytes of a response payload that recv_response()
    // was not given a buffer for (a response whose size is only known from
    // its head).
    void recv_payload(void* payload, size_t size);

    // Bytes currently queued to read on this socket (SIOCINQ) without
    // blocking -- lets a pump loop know when a response has actually
    // arrived instead of guessing.
    size_t bytes_available() const;
};

} // namespace tests
} // namespace ostserver
} // namespace rawstor

#endif // RAWSTOR_OSTSERVER_TESTS_CLIENT_HPP
