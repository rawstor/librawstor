#include <rawstd/notify.h>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int rawstd_notify_ready(void) {
    const char* path = getenv("NOTIFY_SOCKET");
    if (path == NULL || *path == '\0') {
        return 0;
    }

    struct sockaddr_un addr = {0};
    size_t size = strlen(path);
    if ((path[0] != '/' && path[0] != '@') || size >= sizeof(addr.sun_path)) {
        return -EINVAL;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, size + 1);
    socklen_t len = offsetof(struct sockaddr_un, sun_path) + size + 1;
    if (path[0] == '@') {
        addr.sun_path[0] = '\0';
        len--;
    }

    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -errno;
    }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        int error = errno;
        close(fd);
        return -error;
    }
    const char message[] = "READY=1";
    ssize_t sent;
    do {
        sent = sendto(
            fd, message, sizeof(message) - 1, 0, (const struct sockaddr*)&addr,
            len
        );
    } while (sent < 0 && errno == EINTR);
    int result = sent < 0 ? -errno : 1;
    close(fd);
    return result;
}
