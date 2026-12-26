#include <rawstor/rawstor.h>

#include "opts.h"
#include "telemetry.hpp"
#include "tls.hpp"

#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/logging.h>
#include <rawstd/uri.hpp>

#include <sys/types.h>
#include <sys/uio.h>

#include <memory>
#include <stdexcept>
#include <system_error>

#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

int rawstor_pagination_token_empty(
    const RawstorPaginationToken* token
) noexcept {
    for (unsigned int i = 0; i < sizeof(token->bytes); ++i) {
        if (token->bytes[i] != 0) {
            return 0;
        }
    }
    return 1;
}

int rawstor_initialize(const RawstorOpts* opts) noexcept {
    try {
        int res = 0;

        // Not an argument of the log call: choosing the engine logs too, and
        // the arguments are evaluated under the logging lock.
        const std::string& engine = rawio::Queue::engine_name();
        rawstd_info("Rawstor IO queue engine: %s\n", engine.c_str());

        res = rawstor_opts_initialize(opts);
        if (res) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }

        try {
            rawstor::tls::initialize();
        } catch (...) {
            rawstor_opts_terminate();
            throw;
        }

        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

void rawstor_tls_request_reload() noexcept {
    rawstor::tls::request_reload();
}

void rawstor_terminate() noexcept {
    rawstor::telemetry::dump();
    rawstor::tls::terminate();
    rawstor_opts_terminate();
}
