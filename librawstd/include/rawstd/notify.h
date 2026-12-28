#ifndef RAWSTD_NOTIFY_H
#define RAWSTD_NOTIFY_H

#ifdef __cplusplus
extern "C" {
#endif

// Tell the service manager that startup succeeded. Without NOTIFY_SOCKET this
// does nothing and returns 0; a sent READY=1 returns 1. Failures return -errno.
int rawstd_notify_ready(void);

#ifdef __cplusplus
}
#endif

#endif // RAWSTD_NOTIFY_H
