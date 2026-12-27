#ifndef RAWIO_LIBC_STREAM_HPP
#define RAWIO_LIBC_STREAM_HPP

#include <rawio/queue.hpp>
#include <rawio/stream.hpp>

#include <sys/types.h>
#include <sys/uio.h>

#include <coroutine>
#include <deque>
#include <memory>
#include <vector>

#include <cstddef>

namespace rawio {
namespace libc {

/**
 * Pull side of poll_multishot(), accept_multishot() and timeout_multishot():
 * holds the one completion nobody has asked for yet. A second one ends the
 * stream with ENOBUFS.
 *
 * With `owns_fd` the delivered values are descriptors: one that can not reach
 * the consumer is closed.
 */
template <typename Base, bool owns_fd>
class SlotStream final : public Base {
private:
    rawio::Queue& _q;

    std::coroutine_handle<> _waiter;
    int* _waiter_out;
    int* _waiter_error;

    bool _has_pending;
    int _pending_value;
    int _pending_error;
    bool _overflow;

    bool _closed;
    bool _terminated;
    int _terminal_error;

    rawio::Event* _event;

    void _discard(int value, int error) noexcept;

    void _cancel_operation() noexcept;

public:
    explicit SlotStream(rawio::Queue& q) noexcept;
    ~SlotStream() override;

    inline void set_event(rawio::Event* event) noexcept { _event = event; }

    bool try_produce(int& out, int& error) noexcept override;
    void set_waiter(
        std::coroutine_handle<> h, int* out, int* error
    ) noexcept override;
    void close() noexcept override;
    rawio::Event* event() const noexcept override { return _event; }

    // Not noexcept: resumes the consumer.
    void on_completion(int value, int error);
};

using PollSlotStream = SlotStream<rawio::PollStream::Backend, false>;
using AcceptSlotStream = SlotStream<rawio::AcceptStream::Backend, true>;
using TimeoutSlotStream = SlotStream<rawio::TimeoutStream::Backend, false>;

/**
 * Pull side of recv_multishot(): there are up to `entries` buffers of
 * `entry_size`, each in use until the stream has handed out all of it and
 * every Item pointing into it is gone. With no buffer to receive into, the
 * rest stays in the socket.
 */
class RecvBuffers final : public rawio::RecvStream::Backend {
private:
    struct Buffer {
        std::vector<char> data;
        // [begin, end) is received and not handed out.
        size_t begin;
        size_t end;
        // How many buffers of the stream exist: shared, as an Item may
        // outlive the stream.
        std::shared_ptr<unsigned int> count;

        Buffer(size_t size, std::shared_ptr<unsigned int> count) :
            data(size),
            begin(0),
            end(0),
            count(std::move(count)) {
            ++*this->count;
        }
        Buffer(const Buffer&) = delete;
        Buffer& operator=(const Buffer&) = delete;
        ~Buffer() { --*count; }
    };

    rawio::Queue& _q;
    size_t _entry_size;
    unsigned int _entries;
    // Whether a buffer takes more than one recv(): only the bytes of a stream
    // socket can be put next to each other, a message needs a buffer of its
    // own.
    bool _pack;
    std::shared_ptr<unsigned int> _buffer_count;

    // An Item shares the buffers it points into, so one stays alive after it
    // left this list.
    std::deque<std::shared_ptr<Buffer>> _buffers;
    size_t _pending;

    std::coroutine_handle<> _waiter;
    size_t _waiter_want;
    bool _waiter_exact;
    rawio::RecvStream::Item* _waiter_item;
    int* _waiter_error;

    bool _has_terminal;
    int _terminal_error;
    bool _closed;

    rawio::Event* _event;

    void _extract(size_t want, rawio::RecvStream::Item& out);

    void _cancel_operation() noexcept;

    inline bool _has_room() const noexcept {
        return _pack && !_buffers.empty() && _buffers.back()->end < _entry_size;
    }

public:
    RecvBuffers(
        rawio::Queue& q, size_t entry_size, unsigned int entries, bool pack
    );

    inline void set_event(rawio::Event* event) noexcept { _event = event; }

    // True while there is room to receive into.
    inline bool wants_data() const noexcept {
        return !_closed && !_has_terminal &&
               (*_buffer_count < _entries || _has_room());
    }

    // Takes off the socket whatever there is room for. Returns -EAGAIN if
    // there is nothing to tell the consumer, 0 after receiving something,
    // and -errno (-EPIPE at the end of the stream) once the socket has
    // nothing more to give.
    ssize_t fill(int fd, unsigned int flags);

    // Delivers to a waiting consumer what fill() got. Not noexcept: resumes
    // it.
    void on_completion(int error);

    bool try_produce(
        size_t want, rawio::RecvStream::Item& out, int& error, bool exact = true
    ) noexcept override;
    void set_waiter(
        std::coroutine_handle<> h, size_t want, rawio::RecvStream::Item* out,
        int* error, bool exact = true
    ) noexcept override;
    void close() noexcept override;
    void cancel() noexcept override;
    rawio::Event* event() const noexcept override { return _event; }
};

} // namespace libc
} // namespace rawio

#endif // RAWIO_LIBC_STREAM_HPP
