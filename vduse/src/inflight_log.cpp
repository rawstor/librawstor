#include <vduse/inflight_log.hpp>

#include <rawstd/gpp.hpp>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <limits>
#include <stdexcept>

namespace rawstor {
namespace vduse {

InflightLock::InflightLock(
    const std::string& directory, const std::string& name
) {
    if (name.empty() || name == "." || name == ".." ||
        name.find('/') != std::string::npos) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    int dir = open(
        directory.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    );
    if (dir < 0) {
        RAWSTD_THROW_ERRNO();
    }
    try {
        struct stat st;
        if (fstat(dir, &st)) {
            RAWSTD_THROW_ERRNO();
        }
        if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EACCES);
        }
        _fd = openat(
            dir, name.c_str(),
            O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600
        );
        if (_fd < 0 || fstat(_fd, &st)) {
            RAWSTD_THROW_ERRNO();
        }
        if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
            (st.st_mode & 077) != 0 || st.st_nlink != 1) {
            RAWSTD_THROW_SYSTEM_ERROR(EACCES);
        }
        if (flock(_fd, LOCK_EX | LOCK_NB)) {
            RAWSTD_THROW_ERRNO();
        }
    } catch (...) {
        close(dir);
        if (_fd >= 0) {
            close(_fd);
        }
        throw;
    }
    close(dir);
}

InflightLock::~InflightLock() {
    close(_fd);
}

InflightLog::InflightLog(
    const std::string& directory, const std::string& name, unsigned int queues,
    uint16_t queue_size, bool recover
) :
    _queue_size(queue_size),
    _name(name) {
    if (name.empty() || name == "." || name == ".." ||
        name.find('/') != std::string::npos || queues == 0 || queue_size == 0 ||
        queues > std::numeric_limits<size_t>::max() /
                     inflight_region_size(queue_size)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    _size = queues * inflight_region_size(queue_size);
    try {
        _directory = open(
            directory.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        );
        if (_directory < 0) {
            RAWSTD_THROW_ERRNO();
        }
        struct stat st;
        if (fstat(_directory, &st)) {
            RAWSTD_THROW_ERRNO();
        }
        if (st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EACCES);
        }
        _fd = openat(
            _directory, _name.c_str(),
            O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK |
                (recover ? 0 : O_CREAT),
            0600
        );
        if (_fd < 0) {
            RAWSTD_THROW_ERRNO();
        }
        if (fstat(_fd, &st)) {
            RAWSTD_THROW_ERRNO();
        }
        if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
            (st.st_mode & 077) != 0 || st.st_nlink != 1) {
            RAWSTD_THROW_SYSTEM_ERROR(EACCES);
        }
        if (flock(_fd, LOCK_EX | LOCK_NB)) {
            RAWSTD_THROW_ERRNO();
        }
        if (recover) {
            if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) != _size) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            // Validate before mapping: a rejected log must not be modified.
            for (unsigned int i = 0; i < queues; ++i) {
                InflightRegion header = {};
                ssize_t n = pread(
                    _fd, &header, sizeof(header),
                    i * inflight_region_size(queue_size)
                );
                if (n < 0) {
                    RAWSTD_THROW_ERRNO();
                }
                if (n != sizeof(header) || header.desc_num != queue_size ||
                    (header.version != 0 &&
                     header.version != inflight_version)) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
            }
        } else if (ftruncate(_fd, 0) || ftruncate(_fd, _size)) {
            RAWSTD_THROW_ERRNO();
        }
        _address =
            mmap(nullptr, _size, PROT_READ | PROT_WRITE, MAP_SHARED, _fd, 0);
        if (_address == MAP_FAILED) {
            _address = nullptr;
            RAWSTD_THROW_ERRNO();
        }
        if (!recover) {
            for (unsigned int i = 0; i < queues; ++i) {
                region(i)->desc_num = queue_size;
            }
            if (msync(_address, _size, MS_SYNC)) {
                RAWSTD_THROW_ERRNO();
            }
        }
    } catch (...) {
        if (_address != nullptr) {
            munmap(_address, _size);
        }
        if (_fd >= 0) {
            close(_fd);
        }
        if (_directory >= 0) {
            close(_directory);
        }
        throw;
    }
}

InflightLog::~InflightLog() {
    munmap(_address, _size);
    close(_fd);
    close(_directory);
}

InflightRegion* InflightLog::region(size_t index) const noexcept {
    return reinterpret_cast<InflightRegion*>(
        static_cast<char*>(_address) + index * inflight_region_size(_queue_size)
    );
}

void InflightLog::remove() {
    if (unlinkat(_directory, _name.c_str(), 0) && errno != ENOENT) {
        RAWSTD_THROW_ERRNO();
    }
}

} // namespace vduse
} // namespace rawstor
