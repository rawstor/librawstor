#ifndef RAWSTD_STARTUP_HPP
#define RAWSTD_STARTUP_HPP

#include <functional>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace rawstd {

// One startup shared by several participants. Each participant calls ready()
// once; any participant or background task may call fail(). The final ready()
// runs the completion callback once, unless fail() won first. The callback
// runs under the same lock as fail(), so failure cannot slip between the last
// report and completion. It must not call back into this object.
//
// Callback exceptions propagate to the final ready() caller and leave startup
// failed. Calls after completion or failure do nothing. This object must
// outlive all reporters; it neither waits for nor owns their threads.
class Startup final {
    std::mutex _mutex;
    unsigned int _remaining;
    bool _finished = false;
    std::function<void()> _complete;

public:
    Startup(unsigned int participants, std::function<void()> complete) :
        _remaining(participants),
        _complete(std::move(complete)) {
        if (participants == 0 || !_complete) {
            throw std::invalid_argument(
                "startup needs participants and a callback"
            );
        }
    }

    void ready() {
        std::lock_guard lock(_mutex);
        if (_finished) {
            return;
        }
        if (--_remaining == 0) {
            _finished = true;
            _complete();
        }
    }

    void fail() {
        std::lock_guard lock(_mutex);
        _finished = true;
    }
};

} // namespace rawstd

#endif // RAWSTD_STARTUP_HPP
