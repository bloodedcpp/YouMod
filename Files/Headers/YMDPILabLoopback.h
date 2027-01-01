#ifndef YM_DPI_LAB_LOOPBACK_H
#define YM_DPI_LAB_LOOPBACK_H

#include "YMDPILabTLS.h"
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

/* These small state transitions are shared with the socket-mock tests. */
typedef struct {
    int original, low, setError, restoreError;
    bool touched, restored, usedFallback;
} YMDPILabTTLState;
typedef struct {
    int (*get)(void *, int *);
    int (*set)(void *, int);
} YMDPILabTTLIO;

static inline bool YMDPILabTTLBegin(YMDPILabTTLState *s, YMDPILabTTLIO io, void *ctx, int low) {
    *s = (YMDPILabTTLState){.original = 64, .low = low};
    int value = 64;
    /* IPv6 -1 selects the route/default hop limit; zero is legal as well. */
    if (io.get(ctx, &value) == 0 && value >= -1 && value <= 255) s->original = value;
    else s->usedFallback = true;
    /* Mark before the syscall: even a failed set takes the restoration path. */
    s->touched = true;
    if (io.set(ctx, low) == 0) return true;
    s->setError = errno ? errno : EIO;
    return false;
}

static inline bool YMDPILabTTLRestore(YMDPILabTTLState *s, YMDPILabTTLIO io, void *ctx) {
    if (!s->touched || s->restored) return true;
    int value = -1;
    if (io.set(ctx, s->original) == -1) { s->restoreError = errno ? errno : EIO; return false; }
    if (io.get(ctx, &value) == -1) { s->restoreError = errno ? errno : EIO; return false; }
    if (value != s->original) { s->restoreError = EIO; return false; }
    s->restored = true; s->restoreError = 0;
    return true;
}

typedef struct {
    bool used, accepted;
    int family;
    uint16_t port;
    uint64_t token, expires;
} YMDPILabTuple;
enum { YMDPILabSessionLimit = 64, YMDPILabHistoryCount = 6, YMDPILabRelayCapacity = 32768 };

static inline int YMDPILabTupleFind(const YMDPILabTuple *keys, int family, uint16_t port) {
    for (int i = 0; i < YMDPILabSessionLimit; ++i)
        if (keys[i].used && keys[i].family == family && keys[i].port == port) return i;
    return -1;
}

static inline int YMDPILabTupleReserve(YMDPILabTuple *keys, int family, uint16_t port,
                                     uint64_t token, uint64_t now) {
    if (!port || !token || YMDPILabTupleFind(keys, family, port) >= 0) return -1;
    for (int i = 0; i < YMDPILabSessionLimit; ++i) if (!keys[i].used) {
        keys[i] = (YMDPILabTuple){.used = true, .family = family, .port = port,
            .token = token, .expires = now + 5000};
        return i;
    }
    return -1;
}

static inline bool YMDPILabTupleRelease(YMDPILabTuple *keys, int index, uint64_t token) {
    if (index < 0 || index >= YMDPILabSessionLimit || !keys[index].used || keys[index].token != token) return false;
    keys[index] = (YMDPILabTuple){0};
    return true;
}

/* EINTR/EAGAIN do not consume a byte. Real zero is a closed write side. */
static inline int YMDPILabAdvance(size_t *offset, size_t limit, int64_t result, int error) {
    if (result > 0) {
        if (*offset > limit || (uint64_t)result > limit - *offset) return EIO;
        *offset += (size_t)result; return 0;
    }
    if (!result) return EPIPE;
    return error == EAGAIN || error == EWOULDBLOCK || error == EINTR ? 0 : error ? error : EIO;
}

#ifndef YMDPILAB_CORE_ONLY
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#ifdef __OBJC__
#import <Foundation/Foundation.h>
#import <Network/Network.h>
#endif

typedef struct {
    char hostname[254], ip[INET6_ADDRSTRLEN], outcome[48];
    uint64_t token, up, down;
    int family, preset, ttl;
} YMDPILabConnectionDiagnostic;
typedef struct {
    int client, upstream, mapIndex, family, preset, pathKind;
    uint64_t token, created, lastIO, nextSend, drainUntil, pathGeneration;
    bool connecting, helloPending, planActive, clientEOF, upstreamEOF;
    bool upstreamWriteShutdown, clientWriteShutdown, draining, learned, sawAlert;
    bool relayBufferSized, watchesInitialized;
    uint8_t watchState;
    uint8_t *up, *flat, *down;
    size_t upLength, upOffset, downLength, downOffset;
    size_t serverPrefixLength;
    uint8_t serverPrefix[5];
    uint64_t received, sent;
    YMDPILabConfig config;
    YMDPILabHello hello;
    YMDPILabPlan plan;
    YMDPILabTTLState ttl;
} YMDPILabSession;
typedef struct { int fd; uint64_t token; } YMDPILabOwnFD;
typedef struct { int preset, failures, successfulPreset; uint64_t generation; bool successful; } YMDPILabLearned;

static YMDPILabConfig ymDPILabLoopConfig;
static os_unfair_lock ymDPILabRegistryLock = OS_UNFAIR_LOCK_INIT;
static YMDPILabTuple ymDPILabTuples[YMDPILabSessionLimit];
static struct sockaddr_storage ymDPILabDestinations[YMDPILabSessionLimit];
static socklen_t ymDPILabDestinationLengths[YMDPILabSessionLimit];
static YMDPILabSession *ymDPILabSessions[YMDPILabSessionLimit];
static YMDPILabOwnFD ymDPILabOwnFDs[YMDPILabSessionLimit * 2 + 4];
static YMDPILabConnectionDiagnostic ymDPILabConnections[YMDPILabHistoryCount];
static size_t ymDPILabHistoryNext;
static YMDPILabLearned ymDPILabLearned[3];
static uint64_t ymDPILabNextToken = 1;
static int ymDPILabQueue = -1, ymDPILabListener4 = -1, ymDPILabListener6 = -1;
static uint16_t ymDPILabPort4, ymDPILabPort6;
static _Atomic(int) ymDPILabListener4Error, ymDPILabListener6Error, ymDPILabStartError;
static _Atomic(int) ymDPILabActive, ymDPILabTTLSetError, ymDPILabTTLRestoreError;
static _Atomic(int) ymDPILabNoDelayError;
static _Atomic(bool) ymDPILabRunning;
static _Atomic(uint64_t) ymDPILabTotal, ymDPILabProcessed, ymDPILabSkipped[8];
static _Atomic(uint64_t) ymDPILabTLSRecords, ymDPILabDisorders, ymDPILabMultiSplits;
static _Atomic(uint64_t) ymDPILabTTLSetOK, ymDPILabTTLRestoreOK, ymDPILabTTLRestoreFail, ymDPILabTTLGetFallback;
static _Atomic(uint64_t) ymDPILabBypass, ymDPILabCapacityBypass;
static _Atomic(int) ymDPILabPathKind;
static _Atomic(uint64_t) ymDPILabPathGeneration = 1;
static int (*ymDPILabRealConnect)(int, const struct sockaddr *, socklen_t);
static int (*ymDPILabRealGetpeername)(int, struct sockaddr *, socklen_t *);
static int (*ymDPILabRealClose)(int);
static int (*ymDPILabRealCloseNoCancel)(int);
static pthread_t ymDPILabWorkerThread;
static bool ymDPILabWorkerCreated;
#ifdef __OBJC__
static nw_path_monitor_t ymDPILabPathMonitor;
#endif

static uint64_t YMDPILabNow(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

/* Own descriptors have registry tokens; no recursion assumption rests on TLS. */
static bool YMDPILabOwn(int fd) {
    bool found = false;
    os_unfair_lock_lock(&ymDPILabRegistryLock);
    for (size_t i = 0; i < sizeof(ymDPILabOwnFDs) / sizeof(ymDPILabOwnFDs[0]); ++i)
        if (ymDPILabOwnFDs[i].token && ymDPILabOwnFDs[i].fd == fd) { found = true; break; }
    os_unfair_lock_unlock(&ymDPILabRegistryLock);
    return found;
}

static bool YMDPILabOwnAdd(int fd, uint64_t token) {
    bool added = false;
    os_unfair_lock_lock(&ymDPILabRegistryLock);
    for (size_t i = 0; i < sizeof(ymDPILabOwnFDs) / sizeof(ymDPILabOwnFDs[0]); ++i)
        if (!ymDPILabOwnFDs[i].token) { ymDPILabOwnFDs[i] = (YMDPILabOwnFD){fd, token}; added = true; break; }
    os_unfair_lock_unlock(&ymDPILabRegistryLock);
    return added;
}

static void YMDPILabOwnClose(int fd) {
    if (fd < 0) return;
    os_unfair_lock_lock(&ymDPILabRegistryLock);
    for (size_t i = 0; i < sizeof(ymDPILabOwnFDs) / sizeof(ymDPILabOwnFDs[0]); ++i)
        if (ymDPILabOwnFDs[i].token && ymDPILabOwnFDs[i].fd == fd) ymDPILabOwnFDs[i] = (YMDPILabOwnFD){0};
    os_unfair_lock_unlock(&ymDPILabRegistryLock);
    ymDPILabRealClose(fd);
}

static bool YMDPILabNonblocking(int fd) {
    int one = 1, flags = fcntl(fd, F_GETFL);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 &&
        fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 &&
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) == 0;
}

static bool YMDPILabCopyAddress(const struct sockaddr *address, socklen_t length, struct sockaddr_storage *out) {
    if (!address || length < sizeof(struct sockaddr_in) || length > sizeof(*out)) return false;
    vm_size_t copied = 0;
    memset(out, 0, sizeof(*out));
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)address, length,
            (vm_address_t)out, &copied) != KERN_SUCCESS || copied != length) return false;
    return (out->ss_family == AF_INET && length == sizeof(struct sockaddr_in)) ||
        (out->ss_family == AF_INET6 && length == sizeof(struct sockaddr_in6));
}

static uint16_t YMDPILabAddressPort(const struct sockaddr_storage *address) {
    return address->ss_family == AF_INET ? ((const struct sockaddr_in *)address)->sin_port :
        address->ss_family == AF_INET6 ? ((const struct sockaddr_in6 *)address)->sin6_port : 0;
}

static bool YMDPILabWildcard(const struct sockaddr_storage *address) {
    if (address->ss_family == AF_INET) return ((const struct sockaddr_in *)address)->sin_addr.s_addr == INADDR_ANY;
    if (address->ss_family == AF_INET6) return IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)address)->sin6_addr);
    return false;
}

static bool YMDPILabIsListener(const struct sockaddr_storage *address) {
    if (address->ss_family == AF_INET) return ymDPILabPort4 &&
        ((const struct sockaddr_in *)address)->sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
        YMDPILabAddressPort(address) == ymDPILabPort4;
    if (address->ss_family == AF_INET6) return ymDPILabPort6 &&
        IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)address)->sin6_addr) &&
        YMDPILabAddressPort(address) == ymDPILabPort6;
    return false;
}

static bool YMDPILabInterfaceBound(int fd, int family) {
    unsigned int index = 0; socklen_t size = sizeof(index);
    int result = getsockopt(fd, family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
        family == AF_INET ? IP_BOUND_IF : IPV6_BOUND_IF, &index, &size);
    /* Do not guess how an unqueryable interface binding will route loopback. */
    return result || size != sizeof(index) || index != 0;
}

static void YMDPILabWake(void) {
    if (ymDPILabQueue < 0) return;
    struct kevent event;
    EV_SET(&event, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
    kevent(ymDPILabQueue, &event, 1, NULL, 0, NULL);
}

static int YMDPILabConnect(int fd, const struct sockaddr *address, socklen_t length) {
    if (!atomic_load_explicit(&ymDPILabRunning, memory_order_acquire) || YMDPILabOwn(fd))
        return ymDPILabRealConnect(fd, address, length);
    int entryError = errno, type = 0; socklen_t typeLength = sizeof(type);
    struct sockaddr_storage destination, local, peer;
    socklen_t localLength = sizeof(local), peerLength = sizeof(peer);
    if (!YMDPILabCopyAddress(address, length, &destination) || YMDPILabAddressPort(&destination) != htons(443) ||
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typeLength) || typeLength != sizeof(type) || type != SOCK_STREAM ||
        getsockname(fd, (struct sockaddr *)&local, &localLength) || local.ss_family != destination.ss_family ||
        !YMDPILabWildcard(&local) || YMDPILabInterfaceBound(fd, destination.ss_family) ||
        (destination.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&((struct sockaddr_in6 *)&destination)->sin6_addr)) ||
        (destination.ss_family == AF_INET && !ymDPILabPort4) || (destination.ss_family == AF_INET6 && !ymDPILabPort6) ||
        ymDPILabRealGetpeername(fd, (struct sockaddr *)&peer, &peerLength) == 0) {
        atomic_fetch_add_explicit(&ymDPILabBypass, 1, memory_order_relaxed);
        errno = entryError; return ymDPILabRealConnect(fd, address, length);
    }
    /* Binding first closes the connect/accept race: publish the source port
     * before connect can make the socket visible to accept(). Non-wildcard
     * caller bindings bypass, since moving them to loopback changes routing. */
    if (!YMDPILabAddressPort(&local)) {
        if (bind(fd, (struct sockaddr *)&local, localLength) ||
            getsockname(fd, (struct sockaddr *)&local, &localLength)) {
            errno = entryError; return ymDPILabRealConnect(fd, address, length);
        }
    }
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) {
        errno = entryError; return ymDPILabRealConnect(fd, address, length);
    }
    struct sockaddr_storage loop = {0}; socklen_t loopLength;
    if (destination.ss_family == AF_INET) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&loop;
        v4->sin_len = sizeof(*v4); v4->sin_family = AF_INET; v4->sin_port = ymDPILabPort4;
        v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK); loopLength = sizeof(*v4);
    } else {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&loop;
        v6->sin6_len = sizeof(*v6); v6->sin6_family = AF_INET6; v6->sin6_port = ymDPILabPort6;
        v6->sin6_addr = in6addr_loopback; loopLength = sizeof(*v6);
    }
    os_unfair_lock_lock(&ymDPILabRegistryLock);
    uint64_t token = ++ymDPILabNextToken;
    int index = YMDPILabTupleReserve(ymDPILabTuples, destination.ss_family, YMDPILabAddressPort(&local), token, YMDPILabNow());
    if (index >= 0) { ymDPILabDestinations[index] = destination; ymDPILabDestinationLengths[index] = length; }
    os_unfair_lock_unlock(&ymDPILabRegistryLock);
    if (index < 0) {
        atomic_fetch_add_explicit(&ymDPILabCapacityBypass, 1, memory_order_relaxed);
        errno = entryError; return ymDPILabRealConnect(fd, address, length);
    }
    errno = entryError;
    int result = ymDPILabRealConnect(fd, (struct sockaddr *)&loop, loopLength), resultError = errno;
    if (result == -1 && resultError != EINPROGRESS && resultError != EALREADY && resultError != EINTR) {
        os_unfair_lock_lock(&ymDPILabRegistryLock);
        if (!ymDPILabTuples[index].accepted) YMDPILabTupleRelease(ymDPILabTuples, index, token);
        os_unfair_lock_unlock(&ymDPILabRegistryLock);
    }
    YMDPILabWake(); errno = resultError; return result;
}

/* Translation follows the actual socket tuple, including dup/F_DUPFD aliases.
 * A close of one alias cannot invalidate the still-open TCP socket. No fcntl
 * varargs ABI guessing is necessary. Kernel EOF plus bounded timeout owns map
 * lifetime; no caller descriptor number is treated as socket identity. */
static int YMDPILabGetpeername(int fd, struct sockaddr *address, socklen_t *length) {
    int entryError = errno; socklen_t capacity = 0; vm_size_t copied = 0;
    bool haveCapacity = length && vm_read_overwrite(mach_task_self(), (vm_address_t)length,
        sizeof(capacity), (vm_address_t)&capacity, &copied) == KERN_SUCCESS && copied == sizeof(capacity);
    errno = entryError;
    int result = ymDPILabRealGetpeername(fd, address, length), resultError = errno;
    if (result || !haveCapacity || !atomic_load_explicit(&ymDPILabRunning, memory_order_acquire)) { errno = resultError; return result; }
    struct sockaddr_storage peer, local, original;
    socklen_t peerLength = sizeof(peer), localLength = sizeof(local), originalLength = 0;
    if (!ymDPILabRealGetpeername(fd, (struct sockaddr *)&peer, &peerLength) && YMDPILabIsListener(&peer) &&
        !getsockname(fd, (struct sockaddr *)&local, &localLength)) {
        os_unfair_lock_lock(&ymDPILabRegistryLock);
        int i = YMDPILabTupleFind(ymDPILabTuples, local.ss_family, YMDPILabAddressPort(&local));
        if (i >= 0) { original = ymDPILabDestinations[i]; originalLength = ymDPILabDestinationLengths[i]; }
        os_unfair_lock_unlock(&ymDPILabRegistryLock);
        size_t count = capacity < originalLength ? capacity : originalLength;
        if (originalLength && ((count && vm_write(mach_task_self(), (vm_address_t)address,
                (vm_offset_t)&original, (mach_msg_type_number_t)count) != KERN_SUCCESS) ||
            vm_write(mach_task_self(), (vm_address_t)length, (vm_offset_t)&originalLength,
                sizeof(originalLength)) != KERN_SUCCESS)) { errno = EFAULT; return -1; }
    }
    errno = resultError; return result;
}

/* Connected maps survive a primary-fd close while aliases exist. accept/EOF
 * and the pending reservation deadline clean them, including foreign-image
 * close/dup2 operations that main-image rebinding cannot observe. */
static int YMDPILabClose(int fd) { return ymDPILabRealClose(fd); }
static int YMDPILabCloseNoCancel(int fd) { return ymDPILabRealCloseNoCancel(fd); }

typedef struct { int fd, family; } YMDPILabTTLSocket;
static int YMDPILabTTLGetSocket(void *context, int *value) {
    YMDPILabTTLSocket *s = context; socklen_t length = sizeof(*value);
    int result = getsockopt(s->fd, s->family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
        s->family == AF_INET ? IP_TTL : IPV6_UNICAST_HOPS, value, &length);
    if (!result && length != sizeof(*value)) { errno = EIO; return -1; }
    return result;
}
static int YMDPILabTTLSetSocket(void *context, int value) {
    YMDPILabTTLSocket *s = context;
    return setsockopt(s->fd, s->family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
        s->family == AF_INET ? IP_TTL : IPV6_UNICAST_HOPS, &value, sizeof(value));
}

static bool YMDPILabSessionRestore(YMDPILabSession *s) {
    if (!s->ttl.touched || s->ttl.restored) return true;
    YMDPILabTTLSocket socketContext = {s->upstream, s->family};
    bool ok = YMDPILabTTLRestore(&s->ttl, (YMDPILabTTLIO){YMDPILabTTLGetSocket, YMDPILabTTLSetSocket}, &socketContext);
    atomic_fetch_add_explicit(ok ? &ymDPILabTTLRestoreOK : &ymDPILabTTLRestoreFail, 1, memory_order_relaxed);
    if (!ok) atomic_store_explicit(&ymDPILabTTLRestoreError, s->ttl.restoreError, memory_order_relaxed);
    return ok;
}

static void YMDPILabHistoryUpdate(YMDPILabSession *s, const char *outcome) {
    os_unfair_lock_lock(&ymDPILabRegistryLock);
    for (int i = 0; i < YMDPILabHistoryCount; ++i) if (ymDPILabConnections[i].token == s->token) {
        YMDPILabConnectionDiagnostic *d = &ymDPILabConnections[i];
        d->up = s->sent; d->down = s->received; d->preset = s->preset;
        d->ttl = s->ttl.touched ? s->ttl.low : 0;
        if (s->hello.hostname[0]) memcpy(d->hostname, s->hello.hostname, sizeof(d->hostname));
        if (outcome) { strncpy(d->outcome, outcome, sizeof(d->outcome) - 1); d->outcome[sizeof(d->outcome) - 1] = 0; }
        break;
    }
    os_unfair_lock_unlock(&ymDPILabRegistryLock);
}

static void YMDPILabLearn(YMDPILabSession *s, bool success) {
    if (!s->config.rotator || s->hello.policy != YMA13TLSHostPolicyMedia || s->learned) return;
    s->learned = true;
    os_unfair_lock_lock(&ymDPILabRegistryLock);
    YMDPILabLearned *l = &ymDPILabLearned[s->pathKind];
    if (l->generation == s->pathGeneration) {
        if (success) { l->preset = l->successfulPreset = s->preset; l->failures = 0; l->successful = true; }
        else if (++l->failures >= 2) {
            static const int presets[] = {4, 1, 2, 3}; int next = 0;
            for (int i = 0; i < 4; ++i) if (presets[i] == l->preset) next = (i + 1) % 4;
            l->preset = presets[next]; l->failures = 0; l->successful = false;
        }
    }
    os_unfair_lock_unlock(&ymDPILabRegistryLock);
}

static void YMDPILabDestroy(int index, int error, const char *outcome) {
    YMDPILabSession *s = ymDPILabSessions[index];
    if (!s) return;
    /* Best effort is still performed on every close path; a failed verify
     * always closes upstream, never sends the remainder with the low TTL. */
    if (!YMDPILabSessionRestore(s)) { error = s->ttl.restoreError; outcome = "TTL restore failed"; }
    if (s->received > 65536 && YMDPILabNow() - s->created <= 30000) YMDPILabLearn(s, true);
    else if (error || !s->received || s->sawAlert) YMDPILabLearn(s, false);
    char message[48];
    if (!outcome) {
        if (error == ECONNRESET) outcome = "RST";
        else if (error == ETIMEDOUT) outcome = "timeout";
        else if (s->sawAlert) outcome = "TLS alert";
        else if (error) { snprintf(message, sizeof(message), "errno=%d", error); outcome = message; }
        else outcome = s->received > 65536 ? "OK" : "EOF (<64KiB)";
    }
    YMDPILabHistoryUpdate(s, outcome);
    YMDPILabOwnClose(s->client); YMDPILabOwnClose(s->upstream);
    os_unfair_lock_lock(&ymDPILabRegistryLock);
    YMDPILabTupleRelease(ymDPILabTuples, s->mapIndex, s->token);
    os_unfair_lock_unlock(&ymDPILabRegistryLock);
    free(s->up); free(s->flat); free(s->down); free(s); ymDPILabSessions[index] = NULL;
    atomic_fetch_sub_explicit(&ymDPILabActive, 1, memory_order_relaxed);
}

static int YMDPILabWatch(int fd, int16_t filter, bool enabled, uint64_t token) {
    struct kevent event;
    EV_SET(&event, (uintptr_t)fd, filter, EV_ADD | (enabled ? EV_ENABLE : EV_DISABLE), 0, 0, (void *)(uintptr_t)token);
    return kevent(ymDPILabQueue, &event, 1, NULL, 0, NULL) == -1 ? (errno ? errno : EIO) : 0;
}

static int YMDPILabUpdateWatches(YMDPILabSession *s, uint64_t now) {
    bool haveUp = s->upOffset < s->upLength && !s->helloPending;
    bool paused = s->planActive && ((s->nextSend && s->nextSend > now) || (s->draining && s->drainUntil > now));
    bool roomUp = s->helloPending ? s->upLength < YMDPILabMaxInput : !s->upLength;
    bool enabled[4] = {!s->clientEOF && roomUp, s->downOffset < s->downLength,
        !s->connecting && !s->upstreamEOF && !s->downLength, s->connecting || (haveUp && !paused)};
    int descriptors[4] = {s->client, s->client, s->upstream, s->upstream};
    for (int i = 0; i < 4; ++i) {
        uint8_t bit = (uint8_t)(1U << i);
        if (!s->watchesInitialized || !!(s->watchState & bit) != enabled[i]) {
            int error = YMDPILabWatch(descriptors[i], (i & 1) ? EVFILT_WRITE : EVFILT_READ, enabled[i], s->token);
            if (error) return error;
            if (enabled[i]) s->watchState |= bit; else s->watchState &= (uint8_t)~bit;
        }
    }
    s->watchesInitialized = true;
    return 0;
}

static void YMDPILabChooseLearned(YMDPILabSession *s) {
    if (!s->config.rotator || s->hello.policy != YMA13TLSHostPolicyMedia) return;
    s->pathKind = atomic_load_explicit(&ymDPILabPathKind, memory_order_relaxed);
    if (s->pathKind < 0 || s->pathKind > 2) s->pathKind = 0;
    s->pathGeneration = atomic_load_explicit(&ymDPILabPathGeneration, memory_order_relaxed);
    os_unfair_lock_lock(&ymDPILabRegistryLock);
    YMDPILabLearned *l = &ymDPILabLearned[s->pathKind];
    if (l->generation != s->pathGeneration) {
        /* A path generation invalidates failure streaks/in-flight feedback.
         * Keep the last measured success separately for Wi-Fi/cellular. */
        int measured = l->successfulPreset >= 1 && l->successfulPreset <= 4 ? l->successfulPreset : 0;
        *l = (YMDPILabLearned){.preset = measured ? measured : 4, .generation = s->pathGeneration,
            .successful = measured != 0, .successfulPreset = measured};
    }
    int preset = l->preset;
    os_unfair_lock_unlock(&ymDPILabRegistryLock);
    YMDPILabConfig chosen = YMDPILabConfigPreset(preset);
    chosen.api = s->config.api; chosen.otherPolicy = s->config.otherPolicy; chosen.rotator = true;
    s->config = chosen; s->preset = preset;
}

static void YMDPILabAddTailCuts(YMDPILabSession *s) {
    if (s->plan.light || !s->plan.disorderEnd || !s->config.fastTail) return;
    size_t start = s->plan.disorderEnd, end = s->plan.wireLength;
    for (int i = 1; i < s->config.fastTail; ++i) {
        size_t cut = start + (end - start) * (size_t)i / (size_t)s->config.fastTail;
        if (cut <= start || cut >= end || s->plan.cutCount >= YMDPILabMaxCuts) continue;
        size_t at = 0; while (at < s->plan.cutCount && s->plan.cuts[at] < cut) ++at;
        if (at < s->plan.cutCount && s->plan.cuts[at] == cut) continue;
        memmove(s->plan.cuts + at + 1, s->plan.cuts + at, (s->plan.cutCount - at) * sizeof(size_t));
        s->plan.cuts[at] = cut; ++s->plan.cutCount;
    }
}

static void YMDPILabInspect(YMDPILabSession *s, bool timedOut) {
    YMDPILabParseResult result = timedOut ? YMDPILabBypass :
        YMDPILabParse(s->up, s->upLength, s->flat, YMDPILabMaxHandshake, &s->hello, &s->config);
    if (result == YMDPILabPartial && s->upLength < YMDPILabMaxInput && !s->clientEOF) return;
    if (result != YMDPILabReady) {
        if ((unsigned)result < 8) atomic_fetch_add_explicit(&ymDPILabSkipped[result], 1, memory_order_relaxed);
        s->helloPending = false; free(s->flat); s->flat = NULL; return;
    }
    YMDPILabChooseLearned(s);
    uint8_t *wire = malloc(YMDPILabMaxWire);
    if (!wire || !YMDPILabBuild(s->up, s->flat, &s->hello, &s->config, wire, YMDPILabMaxWire, &s->plan) ||
        s->upLength - s->hello.inputLength > YMDPILabMaxWire - s->plan.wireLength) {
        free(wire); s->helloPending = false; free(s->flat); s->flat = NULL;
        atomic_fetch_add_explicit(&ymDPILabSkipped[YMDPILabTooLarge], 1, memory_order_relaxed); return;
    }
    size_t tail = s->upLength - s->hello.inputLength;
    memcpy(wire + s->plan.wireLength, s->up + s->hello.inputLength, tail);
    free(s->up); free(s->flat); s->flat = NULL; s->up = wire;
    s->upLength = s->plan.wireLength + tail; s->helloPending = false; s->planActive = true;
    YMDPILabAddTailCuts(s);
    int one = 1;
    if (setsockopt(s->upstream, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one))) {
        /* NODELAY is best effort; syscall boundaries never promise segments. */
        atomic_store_explicit(&ymDPILabNoDelayError, errno, memory_order_relaxed);
    }
    atomic_fetch_add_explicit(&ymDPILabProcessed, 1, memory_order_relaxed);
    if (s->plan.transformed) atomic_fetch_add_explicit(&ymDPILabTLSRecords, 1, memory_order_relaxed);
    if (s->plan.cutCount) atomic_fetch_add_explicit(&ymDPILabMultiSplits, 1, memory_order_relaxed);
    YMDPILabHistoryUpdate(s, "ClientHello ready");
}

static int YMDPILabWriteUp(YMDPILabSession *s, uint64_t now) {
    if (s->connecting || s->helloPending || s->upOffset >= s->upLength) return 0;
    if (s->planActive && s->plan.disorderEnd && !s->ttl.touched) {
        YMDPILabTTLSocket ctx = {s->upstream, s->family};
        atomic_fetch_add_explicit(&ymDPILabDisorders, 1, memory_order_relaxed);
        bool ok = YMDPILabTTLBegin(&s->ttl, (YMDPILabTTLIO){YMDPILabTTLGetSocket, YMDPILabTTLSetSocket}, &ctx, s->config.ttl);
        if (s->ttl.usedFallback) atomic_fetch_add_explicit(&ymDPILabTTLGetFallback, 1, memory_order_relaxed);
        if (!ok) { atomic_store_explicit(&ymDPILabTTLSetError, s->ttl.setError, memory_order_relaxed); return s->ttl.setError; }
        atomic_fetch_add_explicit(&ymDPILabTTLSetOK, 1, memory_order_relaxed);
    }
    if (s->draining) {
        if (now < s->drainUntil) return 0;
        if (!YMDPILabSessionRestore(s)) return s->ttl.restoreError;
        s->draining = false;
    }
    if (s->nextSend > now) return 0;
    size_t end = s->upLength;
    if (s->planActive) {
        end = s->plan.wireLength;
        for (size_t i = 0; i < s->plan.cutCount; ++i) if (s->plan.cuts[i] > s->upOffset) { end = s->plan.cuts[i]; break; }
    }
    ssize_t result = send(s->upstream, s->up + s->upOffset, end - s->upOffset, 0);
    int error = errno; size_t before = s->upOffset;
    int fatal = YMDPILabAdvance(&s->upOffset, end, result, error);
    if (fatal) return fatal;
    if (s->upOffset > before) { s->lastIO = now; s->sent += s->upOffset - before; }
    if (s->planActive && s->upOffset == end && s->upOffset > before) {
        if (s->plan.disorderEnd && s->upOffset == s->plan.disorderEnd && !s->ttl.restored) {
            s->draining = true; s->drainUntil = now + (uint64_t)s->config.drainMs;
        }
        if (s->upOffset >= s->plan.wireLength) {
            if (!YMDPILabSessionRestore(s)) return s->ttl.restoreError;
            s->planActive = false; s->nextSend = 0;
        } else {
            int pause = s->plan.light ? 0 : s->config.pauseMs;
            if (s->config.fastTail && s->ttl.restored && pause == 0) pause = 5;
            s->nextSend = now + (uint64_t)pause;
        }
    }
    return 0;
}

/* One bounded read/write per side per readiness turn. The stream following
 * the initial Hello has no TLS parser, cuts, timers or transport mutation. */
static void YMDPILabService(int index, uint64_t now) {
    YMDPILabSession *s = ymDPILabSessions[index]; if (!s) return;
    if (now - s->lastIO > 60000 || (s->connecting && now - s->created > 10000)) { YMDPILabDestroy(index, ETIMEDOUT, NULL); return; }
    if (s->connecting) {
        int error = 0; socklen_t size = sizeof(error);
        if (getsockopt(s->upstream, SOL_SOCKET, SO_ERROR, &error, &size)) error = errno;
        if (error) { YMDPILabDestroy(index, error, NULL); return; }
        struct sockaddr_storage peer; socklen_t length = sizeof(peer);
        if (!ymDPILabRealGetpeername(s->upstream, (struct sockaddr *)&peer, &length)) s->connecting = false;
        else if (errno != ENOTCONN && errno != EINVAL) { YMDPILabDestroy(index, errno, NULL); return; }
    }
    if (s->upOffset == s->upLength && !s->helloPending) s->upOffset = s->upLength = 0;
    if (!s->helloPending && !s->planActive && !s->upLength && !s->relayBufferSized) {
        uint8_t *small = realloc(s->up, YMDPILabRelayCapacity);
        if (small) s->up = small;
        s->relayBufferSized = true;
    }
    if (!s->clientEOF && (s->helloPending || !s->upLength)) {
        size_t capacity = s->helloPending ? YMDPILabMaxInput : YMDPILabRelayCapacity;
        if (s->upLength < capacity) {
            ssize_t n = recv(s->client, s->up + s->upLength, capacity - s->upLength, 0);
            if (n > 0) { s->upLength += (size_t)n; s->lastIO = now; }
            else if (!n) s->clientEOF = true;
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { YMDPILabDestroy(index, errno, NULL); return; }
        }
        if (s->helloPending) YMDPILabInspect(s, now - s->created >= 3000);
    } else if (s->helloPending && now - s->created >= 3000) YMDPILabInspect(s, true);
    if (!s->connecting && !s->upstreamEOF && !s->downLength) {
        ssize_t n = recv(s->upstream, s->down, YMDPILabRelayCapacity, 0);
        if (n > 0) {
            s->downLength = (size_t)n; s->received += (uint64_t)n; s->lastIO = now;
            size_t copy = sizeof(s->serverPrefix) - s->serverPrefixLength; if (copy > (size_t)n) copy = (size_t)n;
            memcpy(s->serverPrefix + s->serverPrefixLength, s->down, copy); s->serverPrefixLength += copy;
            if (s->serverPrefixLength >= 3 && s->serverPrefix[0] == 0x15 && s->serverPrefix[1] == 3) s->sawAlert = true;
            if (s->received > 65536 && now - s->created <= 30000) YMDPILabLearn(s, true);
        } else if (!n) s->upstreamEOF = true;
        else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { YMDPILabDestroy(index, errno, NULL); return; }
    }
    int error = YMDPILabWriteUp(s, now);
    if (error) { YMDPILabDestroy(index, error, NULL); return; }
    /* Re-arm client reads in this turn. Leaving a drained length nonzero
     * would wait for the idle timer and accidentally throttle the relay. */
    if (s->upOffset == s->upLength && !s->helloPending) s->upOffset = s->upLength = 0;
    if (s->downOffset < s->downLength) {
        ssize_t n = send(s->client, s->down + s->downOffset, s->downLength - s->downOffset, 0);
        error = YMDPILabAdvance(&s->downOffset, s->downLength, n, errno);
        if (error) { YMDPILabDestroy(index, error, NULL); return; }
        if (n > 0) s->lastIO = now;
        if (s->downOffset == s->downLength) s->downOffset = s->downLength = 0;
    }
    if (s->clientEOF && !s->upLength && !s->connecting && !s->upstreamWriteShutdown) {
        if (!YMDPILabSessionRestore(s)) { YMDPILabDestroy(index, s->ttl.restoreError, NULL); return; }
        shutdown(s->upstream, SHUT_WR); s->upstreamWriteShutdown = true;
    }
    if (s->upstreamEOF && !s->downLength && !s->clientWriteShutdown) { shutdown(s->client, SHUT_WR); s->clientWriteShutdown = true; }
    if (s->clientEOF && s->upstreamEOF && !s->upLength && !s->downLength) { YMDPILabDestroy(index, 0, NULL); return; }
    YMDPILabHistoryUpdate(s, s->sawAlert ? "TLS alert observed" : s->received > 65536 ? "OK (>64KiB)" : "active");
    error = YMDPILabUpdateWatches(s, now);
    if (error) YMDPILabDestroy(index, error, "kqueue registration failed");
}

static void YMDPILabAccept(int listener, uint64_t now) {
    for (int attempt = 0; attempt < YMDPILabSessionLimit; ++attempt) {
        struct sockaddr_storage peer, destination; socklen_t peerLength = sizeof(peer), destinationLength = 0;
        int client = accept(listener, (struct sockaddr *)&peer, &peerLength);
        if (client < 0) { if (errno == EINTR) continue; return; }
        int index = -1; uint64_t token = 0;
        os_unfair_lock_lock(&ymDPILabRegistryLock);
        int candidate = YMDPILabTupleFind(ymDPILabTuples, peer.ss_family, YMDPILabAddressPort(&peer));
        if (candidate >= 0 && !ymDPILabTuples[candidate].accepted && ymDPILabTuples[candidate].expires >= now) {
            index = candidate; token = ymDPILabTuples[index].token; ymDPILabTuples[index].accepted = true;
            destination = ymDPILabDestinations[index]; destinationLength = ymDPILabDestinationLengths[index];
        }
        os_unfair_lock_unlock(&ymDPILabRegistryLock);
        if (index < 0) { ymDPILabRealClose(client); continue; }
        if (!YMDPILabOwnAdd(client, token)) {
            ymDPILabRealClose(client);
            os_unfair_lock_lock(&ymDPILabRegistryLock);
            YMDPILabTupleRelease(ymDPILabTuples, index, token);
            os_unfair_lock_unlock(&ymDPILabRegistryLock); continue;
        }
        int upstream = socket(peer.ss_family, SOCK_STREAM, IPPROTO_TCP);
        bool ownUpstream = upstream >= 0 && YMDPILabOwnAdd(upstream, token);
        YMDPILabSession *s = calloc(1, sizeof(*s));
        if (s) { s->up = malloc(YMDPILabMaxWire); s->flat = malloc(YMDPILabMaxHandshake); s->down = malloc(YMDPILabRelayCapacity); }
        if (!ownUpstream || !s || !s->up || !s->flat || !s->down || !YMDPILabNonblocking(client) || !YMDPILabNonblocking(upstream)) {
            if (s) { free(s->up); free(s->flat); free(s->down); free(s); }
            YMDPILabOwnClose(client); if (ownUpstream) YMDPILabOwnClose(upstream); else if (upstream >= 0) ymDPILabRealClose(upstream);
            os_unfair_lock_lock(&ymDPILabRegistryLock); YMDPILabTupleRelease(ymDPILabTuples, index, token); os_unfair_lock_unlock(&ymDPILabRegistryLock); continue;
        }
        s->client = client; s->upstream = upstream; s->mapIndex = index; s->family = peer.ss_family; s->token = token;
        s->created = s->lastIO = now; s->helloPending = true; s->config = ymDPILabLoopConfig; s->preset = s->config.preset;
        ymDPILabSessions[index] = s;
        atomic_fetch_add_explicit(&ymDPILabActive, 1, memory_order_relaxed); atomic_fetch_add_explicit(&ymDPILabTotal, 1, memory_order_relaxed);
        YMDPILabConnectionDiagnostic d = {.token = token, .family = peer.ss_family, .preset = s->preset};
        memcpy(d.hostname, "no-sni", 7); memcpy(d.outcome, "connecting", 11);
        inet_ntop(destination.ss_family, destination.ss_family == AF_INET ?
            (const void *)&((struct sockaddr_in *)&destination)->sin_addr : (const void *)&((struct sockaddr_in6 *)&destination)->sin6_addr, d.ip, sizeof(d.ip));
        os_unfair_lock_lock(&ymDPILabRegistryLock); ymDPILabConnections[ymDPILabHistoryNext] = d;
        ymDPILabHistoryNext = (ymDPILabHistoryNext + 1) % YMDPILabHistoryCount; os_unfair_lock_unlock(&ymDPILabRegistryLock);
        int result = ymDPILabRealConnect(upstream, (struct sockaddr *)&destination, destinationLength);
        if (result == -1 && errno != EINPROGRESS && errno != EALREADY && errno != EINTR) { YMDPILabDestroy(index, errno, NULL); continue; }
        s->connecting = result == -1;
        int watchError = YMDPILabUpdateWatches(s, now);
        if (watchError) YMDPILabDestroy(index, watchError, "kqueue registration failed");
    }
}

static void *YMDPILabWorker(void *unused) {
    (void)unused;
    struct kevent events[YMDPILabSessionLimit * 4 + 4];
    while (atomic_load_explicit(&ymDPILabRunning, memory_order_acquire)) {
        uint64_t now = YMDPILabNow(), deadline = now + 1000;
        for (int i = 0; i < YMDPILabSessionLimit; ++i) {
            YMDPILabSession *s = ymDPILabSessions[i]; if (!s) continue;
            uint64_t next = s->helloPending ? s->created + 3000 : s->lastIO + 60000;
            if (s->nextSend > now && s->nextSend < next) next = s->nextSend;
            if (s->draining && s->drainUntil < next) next = s->drainUntil;
            if (s->connecting && s->created + 10000 < next) next = s->created + 10000;
            if (next < deadline) deadline = next;
        }
        uint64_t wait = deadline > now ? deadline - now : 0;
        struct timespec timeout = {(time_t)(wait / 1000), (long)(wait % 1000) * 1000000};
        int count = kevent(ymDPILabQueue, NULL, 0, events, (int)(sizeof(events) / sizeof(events[0])), &timeout);
        if (count < 0 && errno != EINTR) { atomic_store_explicit(&ymDPILabStartError, errno, memory_order_relaxed); break; }
        now = YMDPILabNow();
        for (int e = 0; e < count; ++e) {
            if (events[e].filter == EVFILT_READ && (int)events[e].ident == ymDPILabListener4) YMDPILabAccept(ymDPILabListener4, now);
            else if (events[e].filter == EVFILT_READ && (int)events[e].ident == ymDPILabListener6) YMDPILabAccept(ymDPILabListener6, now);
        }
        /* Service all bounded sessions once: stale readiness events never
         * dereference a freed udata pointer or operate on a replaced token. */
        for (int i = 0; i < YMDPILabSessionLimit; ++i) if (ymDPILabSessions[i]) YMDPILabService(i, now);
        os_unfair_lock_lock(&ymDPILabRegistryLock);
        for (int i = 0; i < YMDPILabSessionLimit; ++i)
            if (ymDPILabTuples[i].used && !ymDPILabTuples[i].accepted && ymDPILabTuples[i].expires < now)
                YMDPILabTupleRelease(ymDPILabTuples, i, ymDPILabTuples[i].token);
        os_unfair_lock_unlock(&ymDPILabRegistryLock);
    }
    atomic_store_explicit(&ymDPILabRunning, false, memory_order_release);
    for (int i = 0; i < YMDPILabSessionLimit; ++i) if (ymDPILabSessions[i]) YMDPILabDestroy(i, EIO, "worker stopped");
    YMDPILabOwnClose(ymDPILabListener4); YMDPILabOwnClose(ymDPILabListener6);
    YMDPILabOwnClose(ymDPILabQueue);
    return NULL;
}

/* Used only by startup rollback, before a successful rebinder can expose the
 * engine to application connect calls. Wake + join completes descriptor
 * cleanup without leaving an idle listener/thread after installation failure. */
static void YMDPILabLoopbackStop(void) {
#ifdef __OBJC__
    if (ymDPILabPathMonitor) { nw_path_monitor_cancel(ymDPILabPathMonitor); ymDPILabPathMonitor = nil; }
#endif
    if (ymDPILabWorkerCreated) {
        atomic_store_explicit(&ymDPILabRunning, false, memory_order_release);
        YMDPILabWake(); pthread_join(ymDPILabWorkerThread, NULL); ymDPILabWorkerCreated = false;
    }
    ymDPILabQueue = ymDPILabListener4 = ymDPILabListener6 = -1; ymDPILabPort4 = ymDPILabPort6 = 0;
}

static int YMDPILabListener(int family, uint16_t *port) {
    int fd = socket(family, SOCK_STREAM, IPPROTO_TCP); if (fd < 0) return -1;
    if (!YMDPILabNonblocking(fd)) { int error = errno; ymDPILabRealClose(fd); errno = error; return -1; }
    struct sockaddr_storage address = {0}; socklen_t length;
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&address; a->sin_len = sizeof(*a); a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK); length = sizeof(*a);
    } else {
        int one = 1;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one))) { int error = errno; ymDPILabRealClose(fd); errno = error; return -1; }
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&address; a->sin6_len = sizeof(*a); a->sin6_family = AF_INET6;
        a->sin6_addr = in6addr_loopback; length = sizeof(*a);
    }
    if (bind(fd, (struct sockaddr *)&address, length) || listen(fd, YMDPILabSessionLimit * 2) ||
        getsockname(fd, (struct sockaddr *)&address, &length)) { int error = errno; ymDPILabRealClose(fd); errno = error; return -1; }
    *port = YMDPILabAddressPort(&address); return fd;
}

static void YMDPILabResetLearned(void) {
    os_unfair_lock_lock(&ymDPILabRegistryLock); memset(ymDPILabLearned, 0, sizeof(ymDPILabLearned));
    atomic_fetch_add_explicit(&ymDPILabPathGeneration, 1, memory_order_relaxed); os_unfair_lock_unlock(&ymDPILabRegistryLock);
}

static bool YMDPILabLoopbackStart(YMDPILabConfig config) {
    if (config.engine != YMDPILabEngineLoopback) return false;
    if (atomic_load_explicit(&ymDPILabRunning, memory_order_acquire)) return true;
    ymDPILabRealConnect = (void *)dlsym(RTLD_DEFAULT, "connect");
    ymDPILabRealGetpeername = (void *)dlsym(RTLD_DEFAULT, "getpeername");
    ymDPILabRealClose = (void *)dlsym(RTLD_DEFAULT, "close");
    ymDPILabRealCloseNoCancel = (void *)dlsym(RTLD_DEFAULT, "close$NOCANCEL");
    if (!ymDPILabRealConnect || !ymDPILabRealGetpeername || !ymDPILabRealClose || !ymDPILabRealCloseNoCancel) { atomic_store(&ymDPILabStartError, ENOSYS); return false; }
    ymDPILabLoopConfig = config; YMDPILabConfigClamp(&ymDPILabLoopConfig);
    ymDPILabQueue = kqueue();
    if (ymDPILabQueue < 0) { atomic_store(&ymDPILabStartError, errno); return false; }
    if (fcntl(ymDPILabQueue, F_SETFD, FD_CLOEXEC)) {
        atomic_store(&ymDPILabStartError, errno); ymDPILabRealClose(ymDPILabQueue); ymDPILabQueue = -1; return false;
    }
    ymDPILabListener4 = YMDPILabListener(AF_INET, &ymDPILabPort4);
    if (ymDPILabListener4 < 0) atomic_store(&ymDPILabListener4Error, errno);
    ymDPILabListener6 = YMDPILabListener(AF_INET6, &ymDPILabPort6);
    if (ymDPILabListener6 < 0) atomic_store(&ymDPILabListener6Error, errno);
    if (ymDPILabListener4 < 0 && ymDPILabListener6 < 0) { ymDPILabRealClose(ymDPILabQueue); ymDPILabQueue = -1; return false; }
    struct kevent events[3]; int count = 0;
    if (ymDPILabListener4 >= 0) { EV_SET(&events[count], (uintptr_t)ymDPILabListener4, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL); ++count; }
    if (ymDPILabListener6 >= 0) { EV_SET(&events[count], (uintptr_t)ymDPILabListener6, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL); ++count; }
    EV_SET(&events[count], 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL); ++count;
    if (kevent(ymDPILabQueue, events, count, NULL, 0, NULL)) {
        atomic_store(&ymDPILabStartError, errno);
        if (ymDPILabListener4 >= 0) ymDPILabRealClose(ymDPILabListener4);
        if (ymDPILabListener6 >= 0) ymDPILabRealClose(ymDPILabListener6);
        ymDPILabRealClose(ymDPILabQueue); ymDPILabQueue = ymDPILabListener4 = ymDPILabListener6 = -1; ymDPILabPort4 = ymDPILabPort6 = 0; return false;
    }
    YMDPILabOwnAdd(ymDPILabQueue, 1);
    if (ymDPILabListener4 >= 0) YMDPILabOwnAdd(ymDPILabListener4, 1);
    if (ymDPILabListener6 >= 0) YMDPILabOwnAdd(ymDPILabListener6, 1);
    atomic_store_explicit(&ymDPILabRunning, true, memory_order_release);
    int error = pthread_create(&ymDPILabWorkerThread, NULL, YMDPILabWorker, NULL);
    if (error) {
        atomic_store(&ymDPILabRunning, false); atomic_store(&ymDPILabStartError, error);
        YMDPILabOwnClose(ymDPILabListener4); YMDPILabOwnClose(ymDPILabListener6); YMDPILabOwnClose(ymDPILabQueue);
        ymDPILabQueue = ymDPILabListener4 = ymDPILabListener6 = -1; ymDPILabPort4 = ymDPILabPort6 = 0; return false;
    }
    ymDPILabWorkerCreated = true;
#ifdef __OBJC__
    if (config.rotator) {
        ymDPILabPathMonitor = nw_path_monitor_create();
        if (ymDPILabPathMonitor) {
          nw_path_monitor_set_queue(ymDPILabPathMonitor, dispatch_queue_create("com.youmod.dpilab.path", DISPATCH_QUEUE_SERIAL));
          nw_path_monitor_set_update_handler(ymDPILabPathMonitor, ^(nw_path_t path) {
            int kind = nw_path_uses_interface_type(path, nw_interface_type_wifi) ? 1 :
                nw_path_uses_interface_type(path, nw_interface_type_cellular) ? 2 : 0;
            atomic_store_explicit(&ymDPILabPathKind, kind, memory_order_relaxed);
            atomic_fetch_add_explicit(&ymDPILabPathGeneration, 1, memory_order_relaxed);
        });
          nw_path_monitor_start(ymDPILabPathMonitor);
        }
    }
#endif
    return true;
}

#ifdef __OBJC__
static NSString *YMDPILabLoopbackDetails(void) {
    YMDPILabConnectionDiagnostic history[YMDPILabHistoryCount]; YMDPILabLearned learned[3]; size_t first;
    os_unfair_lock_lock(&ymDPILabRegistryLock); memcpy(history, ymDPILabConnections, sizeof(history));
    memcpy(learned, ymDPILabLearned, sizeof(learned)); first = ymDPILabHistoryNext; os_unfair_lock_unlock(&ymDPILabRegistryLock);
    NSString *text = [NSString stringWithFormat:
        @"Loopback %@; start errno=%d\nIPv4 listener: %@ errno=%d; IPv6: %@ errno=%d\n"
         "active %d/64, total %llu, bypass %llu, capacity bypass %llu\n"
         "CH %llu; skipped partial %llu/bypass %llu/invalid %llu/large %llu/no-sni %llu/not-allowed %llu\n"
         "TLSRec %llu; disorder %llu; multisplit %llu; NODELAY errno=%d\nTTL set OK %llu errno=%d; get fallback64 %llu; restore OK %llu/fail %llu errno=%d\n"
         "Rotator WiFi preset %d, failures %d; Cellular preset %d, failures %d; path generation %llu\n",
        atomic_load(&ymDPILabRunning) ? @"running" : @"off/unavailable", atomic_load(&ymDPILabStartError),
        atomic_load(&ymDPILabRunning) && ymDPILabPort4 ? @"OK" : @"unavailable/bypass", atomic_load(&ymDPILabListener4Error),
        atomic_load(&ymDPILabRunning) && ymDPILabPort6 ? @"OK" : @"unavailable/bypass", atomic_load(&ymDPILabListener6Error),
        atomic_load(&ymDPILabActive), (unsigned long long)atomic_load(&ymDPILabTotal),
        (unsigned long long)atomic_load(&ymDPILabBypass), (unsigned long long)atomic_load(&ymDPILabCapacityBypass),
        (unsigned long long)atomic_load(&ymDPILabProcessed), (unsigned long long)atomic_load(&ymDPILabSkipped[YMDPILabPartial]),
        (unsigned long long)atomic_load(&ymDPILabSkipped[YMDPILabBypass]), (unsigned long long)atomic_load(&ymDPILabSkipped[YMDPILabInvalid]),
        (unsigned long long)atomic_load(&ymDPILabSkipped[YMDPILabTooLarge]), (unsigned long long)atomic_load(&ymDPILabSkipped[YMDPILabNoSNI]),
        (unsigned long long)atomic_load(&ymDPILabSkipped[YMDPILabNotAllowed]), (unsigned long long)atomic_load(&ymDPILabTLSRecords),
        (unsigned long long)atomic_load(&ymDPILabDisorders), (unsigned long long)atomic_load(&ymDPILabMultiSplits), atomic_load(&ymDPILabNoDelayError),
        (unsigned long long)atomic_load(&ymDPILabTTLSetOK), atomic_load(&ymDPILabTTLSetError),
        (unsigned long long)atomic_load(&ymDPILabTTLGetFallback), (unsigned long long)atomic_load(&ymDPILabTTLRestoreOK),
        (unsigned long long)atomic_load(&ymDPILabTTLRestoreFail), atomic_load(&ymDPILabTTLRestoreError),
        learned[1].preset, learned[1].failures, learned[2].preset, learned[2].failures,
        (unsigned long long)atomic_load(&ymDPILabPathGeneration)];
    for (size_t n = 0; n < YMDPILabHistoryCount; ++n) {
        YMDPILabConnectionDiagnostic *d = &history[(first + n) % YMDPILabHistoryCount]; if (!d->token) continue;
        text = [text stringByAppendingFormat:@"#%llu %s IPv%d %s preset=%d TTL=%d up=%llu down=%llu %s\n",
            (unsigned long long)d->token, d->hostname, d->family == AF_INET ? 4 : 6, d->ip, d->preset, d->ttl,
            (unsigned long long)d->up, (unsigned long long)d->down, d->outcome];
    }
    return [text stringByAppendingString:@"Loopback connect/SO_ERROR reports the local connection; upstream failures arrive as EOF/error. Caller interface bindings and traffic metadata are not transferred to upstream. TTL socket options and send calls do not guarantee wire packet boundaries, low-TTL transmission, dup-ACKs or retransmission TTL."];
}
#endif
#endif /* !YMDPILAB_CORE_ONLY */
#endif /* YM_DPI_LAB_LOOPBACK_H */
