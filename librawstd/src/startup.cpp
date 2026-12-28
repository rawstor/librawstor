#include <rawstd/startup.hpp>

#include <stdexcept>
#include <utility>

namespace rawstd {

Startup::Startup(unsigned int participants, std::function<void()> complete) :
    _remaining(participants),
    _complete(std::move(complete)) {
    if (participants == 0 || !_complete) {
        throw std::invalid_argument(
            "startup needs participants and a callback"
        );
    }
}

void Startup::ready() {
    std::lock_guard lock(_mutex);
    if (_finished) {
        return;
    }
    if (--_remaining == 0) {
        _finished = true;
        _complete();
    }
}

void Startup::fail() {
    std::lock_guard lock(_mutex);
    _finished = true;
}

} // namespace rawstd
