#ifndef YM_DPI_LAB_QUIC_H
#define YM_DPI_LAB_QUIC_H

#include "YMDPILabConfig.h"
#include "YMDPILabQUICCrypto.h"

#ifdef __OBJC__
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* Only image 0 sendto/sendmsg slots use these wrappers. All proxy/library
 * sockets use their own untouched dyld imports. Serializing all intercepted
 * UDP443 writes (including non-Initial writes) prevents a second hooked sender
 * observing a temporarily lowered socket TTL. A system-framework write on a
 * dup alias cannot be serialized by image-0 rebinding: diagnostics say so.
 * Configuration is immutable from constructor to process exit. */
enum { YMDPIQCacheSockets = 32, YMDPIQCacheIDs = 4, YMDPIQCaptureLimit = 4096 };
typedef struct {
    uint8_t bytes[20], length;
    uint32_t version;
    struct sockaddr_storage destination;
    socklen_t destinationLength;
    bool present;
} YMDPIQCachedID;
typedef struct {
    int fd;
    unsigned next;
    YMDPIQCachedID ids[YMDPIQCacheIDs];
    bool present;
} YMDPIQCacheSocket;
static YMDPILabConfig ymDPIQConfig;
static pthread_mutex_t ymDPIQLock = PTHREAD_MUTEX_INITIALIZER;
static YMDPIQCacheSocket ymDPIQCache[YMDPIQCacheSockets];
static unsigned ymDPIQCacheNext;
static int ymDPIQGuardQueue = -1;
static ssize_t (*ymDPIQRealSendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static ssize_t (*ymDPIQRealSendmsg)(int, const struct msghdr *, int);
static _Atomic(bool) ymDPIQEnabled;
static _Atomic(uint64_t) ymDPIQSeen, ymDPIQMatched, ymDPIQDecoys, ymDPIQSendErrors;
static _Atomic(uint64_t) ymDPIQTTLSetOK, ymDPIQRestoreOK, ymDPIQRestoreFail, ymDPIQAncillarySkipped;
static _Atomic(int) ymDPIQTTLSetErrno, ymDPIQRestoreErrno, ymDPIQTTLGetErrno, ymDPIQGuardErrno;

static inline bool YMDPIQSafeCopy(void *output, const void *input, size_t length) {
    if (!length) return true;
    if (!output || !input) return false;
    vm_size_t actual = 0;
    return vm_read_overwrite(mach_task_self(), (vm_address_t)(uintptr_t)input,
        (vm_size_t)length, (vm_address_t)(uintptr_t)output, &actual) == KERN_SUCCESS && actual == length;
}

static inline int YMDPIQGuardChange(int fd, uint16_t flags) {
    if (ymDPIQGuardQueue < 0 || fd < 0) return EINVAL;
    struct kevent change, receipt = {0};
    const struct timespec immediate = {0, 0};
    EV_SET(&change, (uintptr_t)fd, EVFILT_WRITE, flags | EV_RECEIPT, 0, 0, NULL);
    int count = kevent(ymDPIQGuardQueue, &change, 1, &receipt, 1, &immediate);
    if (count < 0) return errno ? errno : EIO;
    if (count != 1 || receipt.ident != (uintptr_t)fd || receipt.filter != EVFILT_WRITE ||
        !(receipt.flags & EV_ERROR) || receipt.data < 0 || receipt.data > INT32_MAX) return EIO;
    return (int)receipt.data;
}

static inline bool YMDPIQDestination(int fd, const struct sockaddr *address, socklen_t length,
        struct sockaddr_storage *output, socklen_t *outputLength) {
    int type = 0; socklen_t typeLength = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typeLength) != 0 ||
        typeLength != sizeof(type) || type != SOCK_DGRAM) return false;
    memset(output, 0, sizeof(*output));
    if (address) {
        if (length < sizeof(sa_family_t) + 1 || length > sizeof(*output) ||
            !YMDPIQSafeCopy(output, address, length)) return false;
        *outputLength = length;
    } else {
        *outputLength = sizeof(*output);
        if (getpeername(fd, (struct sockaddr *)output, outputLength) != 0) return false;
    }
    if (output->ss_family == AF_INET && *outputLength >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in *a = (struct sockaddr_in *)output;
        *outputLength = sizeof(*a); memset(a->sin_zero, 0, sizeof(a->sin_zero));
        return a->sin_port == htons(443);
    }
    if (output->ss_family == AF_INET6 && *outputLength >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)output;
        *outputLength = sizeof(*a);
        return a->sin6_port == htons(443);
    }
    return false;
}

/* The private disabled knote is removed by XNU on close/dup2, even when another
 * image closes a descriptor. Never EV_ADD during validation: a recycled fd
 * cannot accidentally inherit the old DCID suppression entry. */
static inline YMDPIQCacheSocket *YMDPIQSocketCache(int fd) {
    for (unsigned i = 0; i < YMDPIQCacheSockets; ++i) {
        YMDPIQCacheSocket *entry = &ymDPIQCache[i];
        if (entry->present && entry->fd == fd) {
            int error = YMDPIQGuardChange(fd, EV_DISABLE);
            if (!error) return entry;
            entry->present = false;
        }
    }
    YMDPIQCacheSocket *entry = &ymDPIQCache[ymDPIQCacheNext++ % YMDPIQCacheSockets];
    if (entry->present) (void)YMDPIQGuardChange(entry->fd, EV_DELETE);
    memset(entry, 0, sizeof(*entry));
    int error = YMDPIQGuardChange(fd, EV_ADD | EV_DISABLE);
    if (error) {
        atomic_store_explicit(&ymDPIQGuardErrno, error, memory_order_relaxed);
        return NULL;
    }
    entry->fd = fd; entry->present = true;
    return entry;
}

static inline bool YMDPIQRemember(YMDPIQCacheSocket *entry, const YMDPIQInitial *initial,
        const struct sockaddr_storage *destination, socklen_t length) {
    for (unsigned i = 0; i < YMDPIQCacheIDs; ++i) {
        YMDPIQCachedID *id = &entry->ids[i];
        if (id->present && id->version == initial->version && id->length == initial->dcidLength &&
            id->destinationLength == length && !memcmp(id->bytes, initial->dcid, id->length) &&
            !memcmp(&id->destination, destination, length)) return false;
    }
    YMDPIQCachedID *id = &entry->ids[entry->next++ % YMDPIQCacheIDs];
    memset(id, 0, sizeof(*id)); memcpy(id->bytes, initial->dcid, initial->dcidLength);
    id->length = initial->dcidLength; id->version = initial->version;
    id->destination = *destination; id->destinationLength = length; id->present = true;
    return true;
}

/* This is the only deliberate synchronous micro-delay. It runs once per new
 * DCID and is bounded to <=10 ms. EINTR ends it early, never an unbounded retry.
 * TCP pauses use the asynchronous loopback engine, never this helper. */
static inline void YMDPIQMicroDelay(unsigned milliseconds) {
    if (!milliseconds) return;
    if (milliseconds > 10) milliseconds = 10;
    struct timespec pause = {0, (long)milliseconds * 1000000L};
    (void)nanosleep(&pause, NULL);
}

/* Per-message hop-limit overrides defeat a socket-level drop TTL. Unknown or
 * malformed ancillary data is never changed: bypass the decoy in that case.
 * Interface/source-address selection is forwarded byte-for-byte. */
static inline bool YMDPIQAncillarySafe(const struct msghdr *message) {
    if (!message || !message->msg_controllen) return true;
    union { struct cmsghdr alignment; uint8_t bytes[512]; } control;
    size_t length = message->msg_controllen;
    if (length < sizeof(struct cmsghdr) || length > sizeof(control.bytes) ||
        !YMDPIQSafeCopy(control.bytes, message->msg_control, length)) return false;
    struct msghdr local = *message; local.msg_control = control.bytes;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&local); cmsg; cmsg = CMSG_NXTHDR(&local, cmsg)) {
        size_t offset = (size_t)((uint8_t *)cmsg - control.bytes);
        if (offset > length || length - offset < sizeof(*cmsg) || cmsg->cmsg_len < CMSG_LEN(0) ||
            cmsg->cmsg_len > length - offset) return false;
        bool knownInterface = false;
#ifdef IP_PKTINFO
        if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO) knownInterface = true;
#endif
#ifdef IPV6_PKTINFO
        if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO) knownInterface = true;
#endif
#ifdef IPV6_2292PKTINFO
        if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_2292PKTINFO) knownInterface = true;
#endif
        /* Unknown forms (including either Darwin hop-limit API generation)
         * bypass, rather than guessing cmsg constants hidden by SDK macros. */
        if (!knownInterface) return false;
    }
    return true;
}

static inline bool YMDPIQRestoreTTL(int stable, int level, int option, int original) {
    int error = 0, restored = -1;
    if (setsockopt(stable, level, option, &original, sizeof(original)) != 0) error = errno ? errno : EIO;
    socklen_t length = sizeof(restored);
    if (!error) {
        errno = 0;
        if (getsockopt(stable, level, option, &restored, &length) != 0 ||
            length != sizeof(restored) || restored != original) error = errno ? errno : EIO;
    }
    if (error) {
        atomic_fetch_add_explicit(&ymDPIQRestoreFail, 1, memory_order_relaxed);
        atomic_store(&ymDPIQRestoreErrno, error);
        (void)shutdown(stable, SHUT_RDWR);
        return false;
    }
    atomic_fetch_add_explicit(&ymDPIQRestoreOK, 1, memory_order_relaxed);
    return true;
}

/* A stable duplicate pins the same socket file description while TTL is
 * restored. Only decoys and sockopts use it; real send calls retain the caller's
 * original fd, address, flags and ancillary data. The duplicate is private and
 * never registered in the application's event loop. */
static inline void YMDPIQTryDecoy(int fd, const uint8_t *packet, size_t length,
        const struct sockaddr_storage *destination, socklen_t destinationLength,
        int flags, const struct msghdr *message) {
    YMDPIQInitial initial;
    if (!YMDPIQParseInitial(packet, length, &initial)) return;
    atomic_fetch_add_explicit(&ymDPIQMatched, 1, memory_order_relaxed);
    if (!YMDPIQAncillarySafe(message)) {
        atomic_fetch_add_explicit(&ymDPIQAncillarySkipped, 1, memory_order_relaxed); return;
    }
    if (!initial.dcidLength) return;
    YMDPIQCacheSocket *entry = YMDPIQSocketCache(fd);
    if (!entry || !YMDPIQRemember(entry, &initial, destination, destinationLength)) return;
    uint8_t random[32], scid[8], decoy[1200];
    arc4random_buf(random, sizeof(random)); arc4random_buf(scid, sizeof(scid));
    size_t decoyLength = YMDPIQBuildDecoy(&initial, (unsigned)ymDPIQConfig.udpSNI,
        ymDPIQConfig.udpMode == 2, random, scid, decoy, sizeof(decoy));
    if (!decoyLength) return;
    int stable = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (stable < 0) { atomic_store(&ymDPIQGuardErrno, errno); return; }
    int level = destination->ss_family == AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP;
    int option = destination->ss_family == AF_INET6 ? IPV6_UNICAST_HOPS : IP_TTL;
    int original = 64, low = ymDPIQConfig.udpTTL;
    socklen_t optionLength = sizeof(original);
    errno = 0;
    if (getsockopt(stable, level, option, &original, &optionLength) != 0 || optionLength != sizeof(original)) {
        atomic_store(&ymDPIQTTLGetErrno, errno ? errno : EIO);
        /* A fallback TTL cannot guarantee restoration of the caller's option.
         * On get failure skip the experiment and leave this socket untouched. */
        close(stable); return;
    }
    if (setsockopt(stable, level, option, &low, sizeof(low)) != 0) {
        atomic_store(&ymDPIQTTLSetErrno, errno);
        (void)YMDPIQRestoreTTL(stable, level, option, original); close(stable); return;
    }
    atomic_fetch_add_explicit(&ymDPIQTTLSetOK, 1, memory_order_relaxed);
    for (int repeat = 0; repeat < ymDPIQConfig.udpRepeat; ++repeat) {
        ssize_t result;
        if (message) {
            struct iovec vector = {decoy, decoyLength};
            struct msghdr fake = *message;
            fake.msg_iov = &vector; fake.msg_iovlen = 1;
            if (fake.msg_name) { fake.msg_name = (void *)destination; fake.msg_namelen = destinationLength; }
            result = ymDPIQRealSendmsg(stable, &fake, flags | MSG_DONTWAIT);
        } else {
            result = ymDPIQRealSendto(stable, decoy, decoyLength, flags | MSG_DONTWAIT,
                (const struct sockaddr *)destination, destinationLength);
        }
        if (result == (ssize_t)decoyLength) atomic_fetch_add_explicit(&ymDPIQDecoys, 1, memory_order_relaxed);
        else atomic_fetch_add_explicit(&ymDPIQSendErrors, 1, memory_order_relaxed);
    }
    YMDPIQMicroDelay((unsigned)ymDPIQConfig.udpPauseMs);
    /* On failure shutdown the pinned file description, never close a caller fd
     * that another thread might already have recycled. Original syscall follows. */
    (void)YMDPIQRestoreTTL(stable, level, option, original);
    close(stable);
}

static inline ssize_t YMDPILabUDPSendto(int fd, const void *bytes, size_t length, int flags,
        const struct sockaddr *address, socklen_t addressLength) {
    if (!atomic_load_explicit(&ymDPIQEnabled, memory_order_acquire))
        return ymDPIQRealSendto(fd, bytes, length, flags, address, addressLength);
    int entryErrno = errno;
    struct sockaddr_storage destination; socklen_t destinationLength;
    if (!YMDPIQDestination(fd, address, addressLength, &destination, &destinationLength)) {
        errno = entryErrno; return ymDPIQRealSendto(fd, bytes, length, flags, address, addressLength);
    }
    atomic_fetch_add_explicit(&ymDPIQSeen, 1, memory_order_relaxed);
    int socketFlags = fcntl(fd, F_GETFL);
    if (socketFlags < 0 || !(socketFlags & O_NONBLOCK)) {
        errno = entryErrno; return ymDPIQRealSendto(fd, bytes, length, flags, address, addressLength);
    }
    /* Lock even when packet isn't Initial: a concurrent hooked call must not
     * run while another call has lowered the shared file description's TTL. */
    pthread_mutex_lock(&ymDPIQLock);
    uint8_t packet[YMDPIQCaptureLimit];
    if (length <= sizeof(packet) && !(flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL)) &&
        YMDPIQSafeCopy(packet, bytes, length))
        YMDPIQTryDecoy(fd, packet, length, &destination, destinationLength, flags, NULL);
    errno = entryErrno;
    ssize_t result = ymDPIQRealSendto(fd, bytes, length, flags, address, addressLength);
    int resultErrno = errno;
    pthread_mutex_unlock(&ymDPIQLock);
    errno = resultErrno; return result;
}

static inline ssize_t YMDPILabUDPSendmsg(int fd, const struct msghdr *message, int flags) {
    if (!atomic_load_explicit(&ymDPIQEnabled, memory_order_acquire)) return ymDPIQRealSendmsg(fd, message, flags);
    int entryErrno = errno;
    struct msghdr local;
    if (!YMDPIQSafeCopy(&local, message, sizeof(local))) {
        errno = entryErrno; return ymDPIQRealSendmsg(fd, message, flags);
    }
    struct sockaddr_storage destination; socklen_t destinationLength;
    if (!YMDPIQDestination(fd, local.msg_name, local.msg_namelen, &destination, &destinationLength)) {
        errno = entryErrno; return ymDPIQRealSendmsg(fd, message, flags);
    }
    atomic_fetch_add_explicit(&ymDPIQSeen, 1, memory_order_relaxed);
    int socketFlags = fcntl(fd, F_GETFL);
    if (socketFlags < 0 || !(socketFlags & O_NONBLOCK)) {
        errno = entryErrno; return ymDPIQRealSendmsg(fd, message, flags);
    }
    pthread_mutex_lock(&ymDPIQLock);
    uint8_t packet[YMDPIQCaptureLimit]; struct iovec vectors[64];
    bool valid = local.msg_iovlen > 0 && local.msg_iovlen <= 64 &&
        !(flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL)) &&
        YMDPIQSafeCopy(vectors, local.msg_iov, (size_t)local.msg_iovlen * sizeof(*vectors));
    size_t total = 0;
    for (int i = 0; valid && i < local.msg_iovlen; ++i) {
        size_t amount = vectors[i].iov_len;
        if (amount > sizeof(packet) - total || !YMDPIQSafeCopy(packet + total, vectors[i].iov_base, amount)) valid = false;
        else total += amount;
    }
    if (valid) YMDPIQTryDecoy(fd, packet, total, &destination, destinationLength, flags, &local);
    errno = entryErrno;
    ssize_t result = ymDPIQRealSendmsg(fd, message, flags);
    int resultErrno = errno;
    pthread_mutex_unlock(&ymDPIQLock);
    errno = resultErrno; return result;
}

static inline bool YMDPILabQUICStart(YMDPILabConfig config) {
    YMDPILabConfigClamp(&config);
    ymDPIQConfig = config;
    ymDPIQRealSendto = (void *)dlsym(RTLD_DEFAULT, "sendto");
    ymDPIQRealSendmsg = (void *)dlsym(RTLD_DEFAULT, "sendmsg");
    if (!config.udpMode || !ymDPIQRealSendto || !ymDPIQRealSendmsg) return false;
    ymDPIQGuardQueue = kqueue();
    if (ymDPIQGuardQueue < 0 || fcntl(ymDPIQGuardQueue, F_SETFD, FD_CLOEXEC) < 0) {
        int error = errno; if (ymDPIQGuardQueue >= 0) close(ymDPIQGuardQueue);
        ymDPIQGuardQueue = -1; atomic_store(&ymDPIQGuardErrno, error); return false;
    }
    atomic_store_explicit(&ymDPIQEnabled, true, memory_order_release);
    return true;
}

/* Startup rollback can follow a partial GOT transaction. Wait for any wrapper
 * that already entered its TTL section before destroying its guard/cache. */
static inline void YMDPILabQUICStop(void) {
    atomic_store_explicit(&ymDPIQEnabled, false, memory_order_release);
    pthread_mutex_lock(&ymDPIQLock);
    if (ymDPIQGuardQueue >= 0) close(ymDPIQGuardQueue);
    ymDPIQGuardQueue = -1;
    memset(ymDPIQCache, 0, sizeof(ymDPIQCache));
    pthread_mutex_unlock(&ymDPIQLock);
}

static inline NSString *YMDPILabQUICDetails(void) {
    uint64_t seen = atomic_load(&ymDPIQSeen);
    return [NSString stringWithFormat:
        @"UDP decoy: %@; image0 UDP443 %llu, Initial %llu, decoys sent %llu (send errors %llu)\n"
         "UDP TTL set OK %llu / errno %d; get errno %d; restore OK %llu / fail %llu errno %d; guard errno %d; ancillary bypass %llu\n%@\n"
         "Nonblocking sockets only. Image0 sendto/sendmsg coverage only. Other images/dup aliases may write outside this lock. TTL-at-egress remains a device experiment.",
        atomic_load(&ymDPIQEnabled) ? @"armed" : @"Off / unavailable",
        (unsigned long long)seen, (unsigned long long)atomic_load(&ymDPIQMatched),
        (unsigned long long)atomic_load(&ymDPIQDecoys), (unsigned long long)atomic_load(&ymDPIQSendErrors),
        (unsigned long long)atomic_load(&ymDPIQTTLSetOK), atomic_load(&ymDPIQTTLSetErrno), atomic_load(&ymDPIQTTLGetErrno),
        (unsigned long long)atomic_load(&ymDPIQRestoreOK), (unsigned long long)atomic_load(&ymDPIQRestoreFail),
        atomic_load(&ymDPIQRestoreErrno), atomic_load(&ymDPIQGuardErrno), (unsigned long long)atomic_load(&ymDPIQAncillarySkipped),
        seen ? @"UDP443 observed; no proof of wire delivery or carrier handling." :
        @"0 UDP443 calls in image 0 (Envoy/system likely uses another framework or QUIC is disabled)"];
}
#endif /* __OBJC__ */

#endif /* YM_DPI_LAB_QUIC_H */
