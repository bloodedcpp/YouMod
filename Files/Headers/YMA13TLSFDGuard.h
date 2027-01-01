#ifndef YM_A13_TLS_FD_GUARD_H
#define YM_A13_TLS_FD_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/event.h>
#include <time.h>
#include <unistd.h>

/*
 * A private, disabled kqueue registration follows one descriptor lifetime.
 * XNU removes fd knotes during close/dup2 even when a different image performs
 * the close. A no-ADD change cannot recreate a registration after fd reuse.
 *
 * Initialize once before installing hooks. The caller must serialize every
 * Register/Validate/Release operation with its pending-record state table.
 * Only this helper may use this private kqueue. This guards descriptor reuse;
 * it does not make concurrent TLS writes or writes through dup aliases safe.
 * No socket is retained and no readiness events are drained or delivered.
 *
 * Apple sources: xnu/bsd/man/man2/kqueue.2 (EV_RECEIPT, EV_DELETE, ENOENT),
 * bsd/kern/kern_event.c (knote_fdclose), and the kern_descrip.c close path.
 */
static int ymA13TLSFDGuardQueue = -1;

static inline bool YMA13TLSFDGuardInitialize(void) {
    int entryErrno = errno;
    if (ymA13TLSFDGuardQueue >= 0) return true;
    int queue = kqueue();
    if (queue < 0) {
        errno = entryErrno;
        return false;
    }
    if (fcntl(queue, F_SETFD, FD_CLOEXEC) == -1) {
        close(queue);
        errno = entryErrno;
        return false;
    }
    ymA13TLSFDGuardQueue = queue;
    errno = entryErrno;
    return true;
}

/* Return the EV_RECEIPT result, or a nonzero error for any malformed response. */
static inline int YMA13TLSFDGuardChange(int fd, uint16_t flags) {
    int entryErrno = errno;
    if (ymA13TLSFDGuardQueue < 0 || fd < 0) return EINVAL;
    struct kevent change;
    struct kevent receipt = {0};
    const struct timespec immediate = {0, 0};
    EV_SET(&change, (uintptr_t)fd, EVFILT_WRITE, flags | EV_RECEIPT, 0, 0, NULL);
    int count = kevent(ymA13TLSFDGuardQueue, &change, 1, &receipt, 1, &immediate);
    int result = EIO;
    if (count < 0) {
        result = errno ? errno : EIO;
    } else if (count == 1 && receipt.ident == (uintptr_t)fd &&
               receipt.filter == EVFILT_WRITE && (receipt.flags & EV_ERROR)) {
        if (receipt.data >= 0 && receipt.data <= INT32_MAX) result = (int)receipt.data;
    }
    errno = entryErrno;
    return result;
}

static inline bool YMA13TLSFDGuardRegister(int fd) {
    return YMA13TLSFDGuardChange(fd, EV_ADD | EV_DISABLE) == 0;
}

static inline bool YMA13TLSFDGuardValidate(int fd) {
    /* Deliberately omit EV_ADD: missing registrations must remain missing. */
    return YMA13TLSFDGuardChange(fd, EV_DISABLE) == 0;
}

static inline bool YMA13TLSFDGuardRelease(int fd) {
    int result = YMA13TLSFDGuardChange(fd, EV_DELETE);
    return result == 0 || result == ENOENT || result == EBADF;
}

#endif
