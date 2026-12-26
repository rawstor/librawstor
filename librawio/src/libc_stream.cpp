#include "libc_stream.hpp"

#include "libc_op.hpp"

#include <rawio/awaitable.hpp>

#include <sys/socket.h>

#include <unistd.h>

#include <algorithm>
#include <utility>

#include <cerrno>

namespace rawio {
namespace libc {

template <typename Base, bool owns_fd>
SlotStream<Base, owns_fd>::SlotStream(rawio::Queue& q) noexcept :
    _q(q),
    _waiter(),
    _waiter_out(nullptr),
    _waiter_error(nullptr),
    _has_pending(false),
    _pending_value(0),
    _pending_error(0),
    _overflow(false),
    _closed(false),
    _terminated(false),
    _terminal_error(0),
    _event(nullptr) {
}

template <typename Base, bool owns_fd>
SlotStream<Base, owns_fd>::~SlotStream() {
    if (_has_pending) {
        _discard(_pending_value, _pending_error);
    }
}

template <typename Base, bool owns_fd>
void SlotStream<Base, owns_fd>::_discard(int value, int error) noexcept {
    if constexpr (owns_fd) {
        if (!error) {
            ::close(value);
        }
    } else {
        (void)value;
        (void)error;
    }
}

template <typename Base, bool owns_fd>
void SlotStream<Base, owns_fd>::_cancel_operation() noexcept {
    if (_event != nullptr) {
        try {
            _q.cancel(_event);
        } catch (...) {
        }
    }
}

template <typename Base, bool owns_fd>
bool SlotStream<Base, owns_fd>::try_produce(int& out, int& error) noexcept {
    if (_has_pending) {
        out = _pending_value;
        error = _pending_error;
        _has_pending = false;
        if (_overflow && !error) {
            _terminated = true;
            _terminal_error = ENOBUFS;
        }
        return true;
    }
    if (_terminated) {
        error = _terminal_error;
        return true;
    }
    return false;
}

template <typename Base, bool owns_fd>
void SlotStream<Base, owns_fd>::set_waiter(
    std::coroutine_handle<> h, int* out, int* error
) noexcept {
    _waiter = h;
    _waiter_out = out;
    _waiter_error = error;
}

template <typename Base, bool owns_fd>
void SlotStream<Base, owns_fd>::close() noexcept {
    _closed = true;
    // An overflow has cancelled the operation already.
    if (!_terminated && !_overflow) {
        _cancel_operation();
    }
}

template <typename Base, bool owns_fd>
void SlotStream<Base, owns_fd>::on_completion(int value, int error) {
    // After an overflow the stream takes nothing more, not even the end of
    // its cancelled operation: it ends with ENOBUFS.
    if (_closed || _overflow) {
        _discard(value, error);
        return;
    }

    if (_waiter) {
        std::coroutine_handle<> h = std::exchange(_waiter, nullptr);
        *_waiter_out = value;
        *_waiter_error = error;
        if (error) {
            _terminated = true;
            _terminal_error = error;
        }
        h.resume();
        return;
    }

    if (error) {
        // What still waits for the consumer comes first, then the error.
        _terminated = true;
        _terminal_error = error;
        return;
    }

    if (_has_pending) {
        _overflow = true;
        _discard(value, error);
        _cancel_operation();
        return;
    }

    _has_pending = true;
    _pending_value = value;
    _pending_error = 0;
}

template class SlotStream<rawio::PollStream::Backend, false>;
template class SlotStream<rawio::AcceptStream::Backend, true>;
template class SlotStream<rawio::TimeoutStream::Backend, false>;

RecvBuffers::RecvBuffers(
    rawio::Queue& q, size_t entry_size, unsigned int entries, bool pack
) :
    _q(q),
    _entry_size(entry_size),
    _entries(entries),
    _pack(pack),
    _buffer_count(std::make_shared<unsigned int>(0)),
    _pending(0),
    _waiter(),
    _waiter_want(0),
    _waiter_exact(true),
    _waiter_item(nullptr),
    _waiter_error(nullptr),
    _has_terminal(false),
    _terminal_error(0),
    _closed(false),
    _event(nullptr) {
}

ssize_t RecvBuffers::fill(int fd, unsigned int flags) {
    ssize_t ret = -EAGAIN;

    while (wants_data()) {
        std::shared_ptr<Buffer> buffer;
        if (_has_room()) {
            buffer = _buffers.back();
        } else {
            buffer = std::make_shared<Buffer>(_entry_size, _buffer_count);
        }

        size_t room = _entry_size - buffer->end;
        ssize_t res = syscall_result(
            ::recv(
                fd, buffer->data.data() + buffer->end, room,
                flags | MSG_DONTWAIT
            )
        );
        if (res == -EAGAIN || res == -EWOULDBLOCK || res == -EINTR) {
            break;
        }
        if (res == 0) {
            return -EPIPE;
        }
        if (res < 0) {
            return res;
        }

        if (_buffers.empty() || _buffers.back() != buffer) {
            _buffers.push_back(buffer);
        }
        // With MSG_TRUNC recv() tells the length of the message, not what of
        // it is in the buffer.
        size_t stored = std::min(static_cast<size_t>(res), room);
        buffer->end += stored;
        _pending += stored;
        ret = 0;
    }

    return ret;
}

void RecvBuffers::_extract(size_t want, rawio::RecvStream::Item& out) {
    auto owner = std::make_shared<std::vector<std::shared_ptr<Buffer>>>();
    std::vector<iovec> iov;
    size_t size = 0;

    while (size < want && !_buffers.empty()) {
        std::shared_ptr<Buffer>& buffer = _buffers.front();
        size_t chunk = std::min(buffer->end - buffer->begin, want - size);
        iov.push_back(
            {.iov_base = buffer->data.data() + buffer->begin, .iov_len = chunk}
        );
        owner->push_back(buffer);
        buffer->begin += chunk;
        size += chunk;
        _pending -= chunk;
        if (buffer->begin == buffer->end) {
            _buffers.pop_front();
        }
    }

    out = rawio::RecvStream::Item(std::move(iov), size, std::move(owner));
}

void RecvBuffers::_cancel_operation() noexcept {
    if (_event != nullptr) {
        try {
            _q.cancel(_event);
        } catch (...) {
        }
    }
}

bool RecvBuffers::try_produce(
    size_t want, rawio::RecvStream::Item& out, int& error, bool exact
) noexcept {
    if (want > 0 && (exact ? _pending >= want : _pending > 0)) {
        _extract(std::min(_pending, want), out);
        error = 0;
        return true;
    }
    // Every buffer is full or partly handed out and still the stream's own,
    // and that is not enough for `want`: nothing can make room.
    if (exact && want > _pending && !_has_terminal && !_closed &&
        _buffers.size() == _entries && !wants_data()) {
        _has_terminal = true;
        _terminal_error = ENOBUFS;
        _cancel_operation();
    }
    if (_has_terminal) {
        // What arrived goes first; a paused consumer (want == 0) takes none
        // of it.
        size_t drain = std::min(_pending, want);
        if (drain > 0) {
            _extract(drain, out);
            error = 0;
            return true;
        }
        error = _terminal_error;
        return true;
    }
    return false;
}

void RecvBuffers::set_waiter(
    std::coroutine_handle<> h, size_t want, rawio::RecvStream::Item* out,
    int* error, bool exact
) noexcept {
    _waiter = h;
    _waiter_want = want;
    _waiter_exact = exact;
    _waiter_item = out;
    _waiter_error = error;
}

void RecvBuffers::on_completion(int error) {
    if (_closed) {
        return;
    }

    if (error && !_has_terminal) {
        _has_terminal = true;
        _terminal_error = error;
    }

    if (_waiter) {
        rawio::RecvStream::Item out;
        int out_error = 0;
        if (try_produce(_waiter_want, out, out_error, _waiter_exact)) {
            std::coroutine_handle<> h = std::exchange(_waiter, nullptr);
            if (!out_error) {
                *_waiter_item = std::move(out);
            }
            *_waiter_error = out_error;
            h.resume();
        }
    }
}

void RecvBuffers::close() noexcept {
    _closed = true;
    if (!_has_terminal) {
        _cancel_operation();
    }
}

void RecvBuffers::cancel() noexcept {
    if (!_has_terminal && !_closed) {
        _cancel_operation();
    }
}

} // namespace libc
} // namespace rawio
