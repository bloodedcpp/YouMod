#import "Headers.h"
#import "Headers/YMA13MainRebinder.h"
#import "Headers/YMA13TLSClientHello.h"
#import "Headers/YMA13TLSRecordPlan.h"
#import "Headers/YMA13TLSFDGuard.h"
#import "Headers/YMA13TLSDiagnostics.h"
#import "Headers/YMDPILabPreferences.h"
#import "Headers/YMDPILabLoopback.h"
#import "Headers/YMDPILabQUIC.h"
#import <errno.h>
#import <limits.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <os/lock.h>
#import <stdatomic.h>
#import <sys/socket.h>
#import <sys/sysctl.h>
#import <sys/uio.h>
#import <unistd.h>

typedef enum {
    YMA13TLSInstallPending, YMA13TLSInstallOff, YMA13TLSInstallOK,
    YMA13TLSInstallVersion, YMA13TLSInstallStatistics, YMA13TLSInstallSymbols,
    YMA13TLSInstallGuard, YMA13TLSInstallRebinder, YMA13TLSInstallMethods,
    YMA13TLSInstallUnchanged, YMA13TLSInstallClass, YMA13TLSInstallSelector, YMA13TLSInstallABI,
    YMA13TLSInstallEngine
} YMA13TLSInstallState;
static _Atomic(int) ymA13TLSRebinderState = YMA13TLSInstallPending;
static _Atomic(int) ymA13TLSQUICState = YMA13TLSInstallPending;
static _Atomic(int) ymA13TLSMetricsState = YMA13TLSInstallPending;
static _Atomic(int) ymA13TLSQUICStates[2];
static _Atomic(int) ymA13TLSMetricStates[2];
static _Atomic(int) ymA13TLSCompletionState = YMA13TLSInstallPending;
static _Atomic(int) ymA13TLSRebinderResult = -1;
static _Atomic(int) ymA13TLSStatisticsErrno;
static _Atomic(uint64_t) ymA13TLSQUICGetterCalls[2];
static YMDPILabConfig ymDPILabLaunchConfig;
static _Atomic(int) ymDPILabTransportState;
static _Atomic(int) ymDPILabTransportResult = -1;
static _Atomic(int) ymDPILabLoopHookState = YMA13TLSInstallOff;
static _Atomic(int) ymDPILabUDPHookState = YMA13TLSInstallOff;

void YMDPILabResetLearnedStrategies(void) {
    YMDPILabResetLearned();
}

// One legal short stream write in TCP mode; record mode tracks header expansion.
// The caller retains ownership of every unsent byte and its normal retry loop.
// TCP may coalesce those retries: this does not guarantee packet boundaries.
// TCPS_ESTABLISHED is ABI value 4; tcp_fsm.h is absent from the public SDK.
enum { YMA13TLSEstablished = 4, YMA13TLSMaxWire = 16384 + 5, YMA13TLSMaxIOV = 64, YMA13TLSLockCount = 64 };
static _Atomic(int) ymA13TLSMode = YMA13TLSModeOff;
static _Atomic(bool) ymA13TCPSplitReady = false;
static os_unfair_lock ymA13TLSLocks[YMA13TLSLockCount];
static ssize_t (*ymA13RealSend)(int, const void *, size_t, int);
static ssize_t (*ymA13RealSendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static ssize_t (*ymA13RealSendmsg)(int, const struct msghdr *, int);
static ssize_t (*ymA13RealWrite)(int, const void *, size_t);
static ssize_t (*ymA13RealWritev)(int, const struct iovec *, int);
static int (*ymA13RealCloseNoCancel)(int);

static _Atomic(uint64_t) ymA13TLSCounters[YMA13TLSCounterCount];

// Bounded diagnostics only: retain SNI, never the ClientHello or application data.
// The lock covers four small copies at most, never a syscall or string formatting.
enum { YMA13TLSHelloHistoryCount = 4 };
typedef struct {
    char hostname[254];
    size_t splitInName;
    ssize_t firstResult;
    int firstErrno, callKind, mode;
} YMA13TLSHelloObservation;
static YMA13TLSHelloObservation ymA13TLSHelloHistory[YMA13TLSHelloHistoryCount];
static size_t ymA13TLSHelloHistoryNext, ymA13TLSHelloHistorySize;
static os_unfair_lock ymA13TLSHelloHistoryLock = OS_UNFAIR_LOCK_INIT;

static void YMA13TLSHelloPrepare(YMA13TLSHelloObservation *observation, const uint8_t *bytes,
                                 const YMA13TLSClientHelloInfo *hello, int mode) {
    *observation = (YMA13TLSHelloObservation){0};
    // The parser has already validated DNS length, ASCII and an interior split.
    memcpy(observation->hostname, bytes + hello->serverNameOffset, hello->serverNameLength);
    observation->splitInName = hello->splitOffset - hello->serverNameOffset;
    observation->mode = mode;
}

static void YMA13TLSHelloRemember(YMA13TLSHelloObservation *observation, int kind,
                                  ssize_t result, int resultErrno) {
    int savedErrno = errno;
    observation->firstResult = result;
    observation->firstErrno = result < 0 ? resultErrno : 0;
    observation->callKind = kind;
    os_unfair_lock_lock(&ymA13TLSHelloHistoryLock);
    ymA13TLSHelloHistory[ymA13TLSHelloHistoryNext] = *observation;
    ymA13TLSHelloHistoryNext = (ymA13TLSHelloHistoryNext + 1) % YMA13TLSHelloHistoryCount;
    if (ymA13TLSHelloHistorySize < YMA13TLSHelloHistoryCount) ++ymA13TLSHelloHistorySize;
    os_unfair_lock_unlock(&ymA13TLSHelloHistoryLock);
    errno = savedErrno;
}

static size_t YMA13TLSHelloSnapshot(YMA13TLSHelloObservation output[YMA13TLSHelloHistoryCount]) {
    int savedErrno = errno;
    os_unfair_lock_lock(&ymA13TLSHelloHistoryLock);
    size_t count = ymA13TLSHelloHistorySize;
    size_t first = (ymA13TLSHelloHistoryNext + YMA13TLSHelloHistoryCount - count) % YMA13TLSHelloHistoryCount;
    for (size_t i = 0; i < count; ++i)
        output[i] = ymA13TLSHelloHistory[(first + i) % YMA13TLSHelloHistoryCount];
    os_unfair_lock_unlock(&ymA13TLSHelloHistoryLock);
    errno = savedErrno;
    return count;
}

static void YMA13TLSCount(YMA13TLSCounter counter) {
    atomic_fetch_add_explicit(&ymA13TLSCounters[counter], 1, memory_order_relaxed);
}

static bool YMA13TLSUsesRecords(int mode) {
    return mode == YMA13TLSModeRecordSplit || mode == YMA13TLSModeCombined;
}

static void YMA13TLSCountParse(YMA13TLSParseResult result) {
    switch (result) {
        case YMA13TLSParsePartial: YMA13TLSCount(YMA13TLSCountPartial); break;
        case YMA13TLSParseNotAllowlisted: YMA13TLSCount(YMA13TLSCountNotAllowlisted); break;
        case YMA13TLSParseUnknownExtension: YMA13TLSCount(YMA13TLSCountUnknownExtension); break;
        case YMA13TLSParseUnsupported: YMA13TLSCount(YMA13TLSCountUnsupported); break;
        default: break;
    }
}

// Change only this eligible socket. NODELAY stays enabled for its lifetime.
static bool YMA13TLSNoDelay(int fd) {
    int savedErrno = errno;
    int enabled = 0;
    socklen_t length = sizeof(enabled);
    bool ok = getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, &length) == 0 &&
              length == sizeof(enabled);
    if (ok && !enabled) {
        enabled = 1;
        ok = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)) == 0;
    }
    if (!ok) YMA13TLSCount(YMA13TLSCountNoDelayFailed);
    errno = savedErrno;
    return ok;
}

// Use a fault-reporting copy rather than dereferencing an invalid user pointer:
// a failed inspection must leave EFAULT and other validation to the real call.
static bool YMA13TLSCopy(void *destination, const void *source, size_t length) {
    if (!length) return true;
    if (!source || length > UINTPTR_MAX - (uintptr_t)source) return false;
    vm_size_t copied = 0;
    return vm_read_overwrite(mach_task_self(), (vm_address_t)(uintptr_t)source,
        length, (vm_address_t)(uintptr_t)destination, &copied) == KERN_SUCCESS && copied == length;
}

static bool YMA13TLSCopyIOV(void *destination, const struct iovec *iov, int count, size_t length) {
    uint8_t *output = destination;
    for (int i = 0; i < count && length; ++i) {
        size_t amount = iov[i].iov_len < length ? iov[i].iov_len : length;
        if (!YMA13TLSCopy(output, iov[i].iov_base, amount)) return false;
        output += amount;
        length -= amount;
    }
    return length == 0;
}

static bool YMA13TLSOrdinaryFlags(int flags) {
    int allowed = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    allowed |= MSG_NOSIGNAL;
#endif
    // OOB, EOF, EOR, DONTROUTE, FASTOPEN and any unknown semantics bypass.
    return (flags & ~allowed) == 0;
}

static bool YMA13TLSFreshTCP443WithReason(int fd, bool *nonFresh) {
    if (nonFresh) *nonFresh = false;
    int type = 0;
    socklen_t typeSize = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typeSize) != 0 ||
        typeSize != sizeof(type) || type != SOCK_STREAM) return false;
    struct sockaddr_storage peer = {0};
    socklen_t peerSize = sizeof(peer);
    if (getpeername(fd, (struct sockaddr *)&peer, &peerSize) != 0) return false;
    if (peer.ss_family == AF_INET) {
        if (peerSize != sizeof(struct sockaddr_in) ||
            ((const struct sockaddr_in *)&peer)->sin_port != htons(443)) return false;
    } else if (peer.ss_family == AF_INET6) {
        if (peerSize != sizeof(struct sockaddr_in6) ||
            ((const struct sockaddr_in6 *)&peer)->sin6_port != htons(443)) return false;
    } else {
        return false;
    }
    struct tcp_connection_info info = {0};
    socklen_t infoSize = sizeof(info);
    const size_t required = offsetof(struct tcp_connection_info, tcpi_txbytes) + sizeof(info.tcpi_txbytes);
    if (getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &infoSize) != 0 ||
        infoSize < required) return false;
    // XNU counts transmitted payload, not SYN/ACK headers. Accepted data is
    // either in so_snd or in the cumulative counter, including after an ACK.
    // Thus new transformations exclude retries, HRR and established traffic.
    // TCP mode keeps no fd state. Record mode finishes its explicit pending
    // first ClientHello before consulting this eligibility test again.
    bool fresh = info.tcpi_state == YMA13TLSEstablished &&
                 info.tcpi_txbytes == 0 && info.tcpi_snd_sbbytes == 0;
    if (nonFresh) *nonFresh = !fresh;
    return fresh;
}

static bool YMA13TLSLooksLikeHello(const struct iovec *iov, int count, size_t total) {
    uint8_t header[6];
    size_t peek = total < sizeof(header) ? total : sizeof(header);
    return peek && YMA13TLSCopyIOV(header, iov, count, peek) && header[0] == 0x16 &&
        (peek < 2 || header[1] == 0x03) && (peek < 6 || header[5] == 0x01);
}

// Count Hello observations only. Skipped retries can repeat an observation;
// ordinary encrypted application data never increments these skip counters.
static bool YMA13TLSInspect(const struct iovec *iov, int count, size_t total,
                             uint8_t *bytes, YMA13TLSClientHelloInfo *hello) {
    if (!total) return false;
    if (!YMA13TLSLooksLikeHello(iov, count, total)) return false;
    if (total > YMA13TLSMaxWire) {
        YMA13TLSCount(YMA13TLSCountUnsupported);
        return false;
    }
    if (!YMA13TLSCopyIOV(bytes, iov, count, total)) return false;
    YMA13TLSParseResult result = YMA13TLSParseClientHelloDetailed(bytes, total, hello);
    YMA13TLSCountParse(result);
    return result == YMA13TLSParseOK;
}

static size_t YMA13TLSPrefix(int fd, const struct iovec *iov, int count, os_unfair_lock **held,
                             YMA13TLSHelloObservation *observation) {
    *held = NULL;
    if (!atomic_load_explicit(&ymA13TCPSplitReady, memory_order_acquire) ||
        atomic_load_explicit(&ymA13TLSMode, memory_order_relaxed) != YMA13TLSModeTCPSplit ||
        fd < 0 || count <= 0 || count > YMA13TLSMaxIOV) return 0;
    size_t total = 0;
    for (int i = 0; i < count; ++i) {
        if (iov[i].iov_len > (size_t)SSIZE_MAX - total) return 0;
        total += iov[i].iov_len;
    }
    uint8_t bytes[YMA13TLSMaxWire];
    YMA13TLSClientHelloInfo hello;
    if (!YMA13TLSInspect(iov, count, total, bytes, &hello)) return 0;
    os_unfair_lock *lock = &ymA13TLSLocks[(unsigned int)fd % YMA13TLSLockCount];
    // Never wait behind another socket or a blocking writer.
    if (!os_unfair_lock_trylock(lock)) {
        YMA13TLSCount(YMA13TLSCountResourceBypass);
        return 0;
    }
    bool nonFresh = false;
    if (!YMA13TLSFreshTCP443WithReason(fd, &nonFresh)) {
        if (nonFresh) YMA13TLSCount(YMA13TLSCountNonFresh);
        os_unfair_lock_unlock(lock);
        return 0;
    }
    YMA13TLSHostPolicyKind policy = YMA13TLSHostPolicy(bytes + hello.serverNameOffset, hello.serverNameLength);
    // The exact API hostname has a light policy: no socket option changes.
    if (policy != YMA13TLSHostPolicyAPI && !YMA13TLSNoDelay(fd)) {
        os_unfair_lock_unlock(lock);
        return 0;
    }
    YMA13TLSHelloPrepare(observation, bytes, &hello, YMA13TLSModeTCPSplit);
    *held = lock;
    return hello.splitOffset;
}

static int YMA13TLSLimitIOV(struct iovec *iov, int count, size_t prefix) {
    for (int i = 0; i < count; ++i) {
        if (prefix <= iov[i].iov_len) {
            iov[i].iov_len = prefix;
            return i + 1;
        }
        prefix -= iov[i].iov_len;
    }
    return count;
}

static ssize_t YMA13TLSFinish(ssize_t result, os_unfair_lock *held) {
    int resultErrno = errno;
    if (held) os_unfair_lock_unlock(held);
    errno = resultErrno;
    return result;
}

static ssize_t YMA13TLSFinishTCP(ssize_t result, os_unfair_lock *held,
                                 YMA13TLSHelloObservation *observation, int kind) {
    int savedErrno = errno;
    if (held) YMA13TLSHelloRemember(observation, kind, result, savedErrno);
    if (held && result > 0) {
        YMA13TLSCount(YMA13TLSCountProcessed);
        YMA13TLSCount(YMA13TLSCountTCP);
    } else if (held && result < 0 && savedErrno != EAGAIN && savedErrno != EINTR && savedErrno != EWOULDBLOCK) {
        YMA13TLSCount(YMA13TLSCountSendErrors);
    }
    errno = savedErrno;
    return YMA13TLSFinish(result, held);
}

// Record expansion has +5 wire bytes. Retain only this first ClientHello until
// the kernel accepts its last byte; never retain application data or ACK bytes
// still owned by BoringSSL. The TLS owner must serialize writes and fd aliases.
enum { YMA13TLSRecordSlots = 8 };
typedef struct {
    _Atomic(int) descriptorPlusOne; // Zero means free; published under the lock.
    YMA13TLSRecordPlan plan;
    size_t sourceAccepted, wireAccepted;
    bool tcpSplit;
    bool firstSendObserved;
    YMA13TLSHelloObservation observation;
    uint8_t source[YMA13TLSMaxWire];
    uint8_t wire[YMA13TLSMaxWire + 5];
} YMA13TLSRecordPending;
static YMA13TLSRecordPending ymA13TLSPending[YMA13TLSRecordSlots];
static os_unfair_lock ymA13TLSRecordLock = OS_UNFAIR_LOCK_INIT;

enum { YMA13TLSCallSend, YMA13TLSCallWrite, YMA13TLSCallSendto, YMA13TLSCallWritev, YMA13TLSCallSendmsg };
typedef struct {
    int kind, fd, flags;
    const void *bytes;
    size_t length;
    const struct iovec *vectors;
    int count;
    const struct msghdr *message;
    const struct sockaddr *address;
    socklen_t addressLength;
} YMA13TLSRecordCall;

static YMA13TLSRecordPending *YMA13TLSRecordFind(int fd) {
    if (fd < 0 || fd == INT_MAX) return NULL;
    for (size_t i = 0; i < YMA13TLSRecordSlots; ++i) {
        if (atomic_load_explicit(&ymA13TLSPending[i].descriptorPlusOne, memory_order_acquire) == fd + 1)
            return &ymA13TLSPending[i];
    }
    return NULL;
}

static void YMA13TLSRecordDispose(YMA13TLSRecordPending *pending) {
    int descriptor = atomic_load_explicit(&pending->descriptorPlusOne, memory_order_relaxed);
    if (descriptor) YMA13TLSFDGuardRelease(descriptor - 1);
    memset(pending->source, 0, sizeof(pending->source));
    memset(pending->wire, 0, sizeof(pending->wire));
    pending->plan = (YMA13TLSRecordPlan){0};
    pending->sourceAccepted = pending->wireAccepted = 0;
    pending->tcpSplit = false;
    pending->firstSendObserved = false;
    pending->observation = (YMA13TLSHelloObservation){0};
    atomic_store_explicit(&pending->descriptorPlusOne, 0, memory_order_release);
}

static bool YMA13TLSRecordNonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && (flags & O_NONBLOCK) != 0;
}

static bool YMA13TLSRecordDescribe(const YMA13TLSRecordCall *call, struct iovec *vectors,
                                   int *count, size_t *length) {
    *length = 0;
    if (!YMA13TLSOrdinaryFlags(call->flags)) return false;
    if (call->kind == YMA13TLSCallSendmsg) {
        struct msghdr message;
        if (!YMA13TLSCopy(&message, call->message, sizeof(message)) ||
            message.msg_name || message.msg_namelen || message.msg_control ||
            message.msg_controllen || message.msg_flags || message.msg_iovlen < 0 ||
            message.msg_iovlen > YMA13TLSMaxIOV) return false;
        *count = message.msg_iovlen;
        if (*count && !YMA13TLSCopy(vectors, message.msg_iov, (size_t)*count * sizeof(*vectors))) return false;
    } else if (call->kind == YMA13TLSCallWritev) {
        if (call->count < 0 || call->count > YMA13TLSMaxIOV) return false;
        *count = call->count;
        if (*count && !YMA13TLSCopy(vectors, call->vectors, (size_t)*count * sizeof(*vectors))) return false;
    } else {
        if (call->address || call->addressLength) return false;
        vectors[0] = (struct iovec){(void *)call->bytes, call->length};
        *count = 1;
    }
    for (int i = 0; i < *count; ++i) {
        if (vectors[i].iov_len > (size_t)SSIZE_MAX - *length) return false;
        *length += vectors[i].iov_len;
    }
    return true;
}

static ssize_t YMA13TLSRecordEmit(const YMA13TLSRecordCall *call, const void *wire, size_t length) {
    struct iovec vector = {(void *)wire, length};
    switch (call->kind) {
        case YMA13TLSCallSend: return ymA13RealSend(call->fd, wire, length, call->flags);
        case YMA13TLSCallWrite: return ymA13RealWrite(call->fd, wire, length);
        case YMA13TLSCallSendto: return ymA13RealSendto(call->fd, wire, length, call->flags, NULL, 0);
        case YMA13TLSCallWritev: return ymA13RealWritev(call->fd, &vector, 1);
        case YMA13TLSCallSendmsg: {
            struct msghdr message = {0};
            message.msg_iov = &vector;
            message.msg_iovlen = 1;
            return ymA13RealSendmsg(call->fd, &message, call->flags);
        }
    }
    errno = EINVAL;
    return -1;
}

// False means the original syscall must receive its original arguments. Once
// a rewritten byte is sent, uncertain retries return an error, never raw bytes.
static bool YMA13TLSRecordTry(const YMA13TLSRecordCall *call, ssize_t *result) {
    int entryErrno = errno;
    if (!atomic_load_explicit(&ymA13TCPSplitReady, memory_order_acquire) || call->fd < 0 || call->fd == INT_MAX) return false;
    bool wasPending = YMA13TLSRecordFind(call->fd) != NULL;
    if (!wasPending && !YMA13TLSUsesRecords(atomic_load_explicit(&ymA13TLSMode, memory_order_relaxed))) {
        errno = entryErrno;
        return false;
    }
    bool nonFresh = false;
    if (!wasPending && !YMA13TLSFreshTCP443WithReason(call->fd, &nonFresh)) {
        // Completed connections keep no pending state and never take the
        // record lock or copy a payload. A read-only six-byte peek labels HRR.
        struct iovec vectors[YMA13TLSMaxIOV];
        int count = 0;
        size_t length = 0;
        if (nonFresh && YMA13TLSRecordDescribe(call, vectors, &count, &length) &&
            YMA13TLSLooksLikeHello(vectors, count, length)) YMA13TLSCount(YMA13TLSCountNonFresh);
        errno = entryErrno;
        return false;
    }
    // Serialize only bounded first-ClientHello work on O_NONBLOCK descriptors.
    // A contended trylock must NOT synthesize EAGAIN on a writable socket:
    // an edge-triggered event loop may never receive another writable edge.
    os_unfair_lock_lock(&ymA13TLSRecordLock);
    YMA13TLSRecordPending *pending = YMA13TLSRecordFind(call->fd);
    if (pending) {
        int lifetime = YMA13TLSFDGuardChange(call->fd, EV_DISABLE);
        if (lifetime == ENOENT || lifetime == EBADF) {
            YMA13TLSRecordDispose(pending);
            pending = NULL;
        } else if (lifetime != 0) {
            *result = -1;
            errno = lifetime;
            *result = YMA13TLSFinish(*result, &ymA13TLSRecordLock);
            return true;
        }
    }
    struct iovec vectors[YMA13TLSMaxIOV];
    int count = 0;
    size_t length = 0;
    if (!YMA13TLSRecordDescribe(call, vectors, &count, &length) ||
        (pending && !YMA13TLSRecordNonblocking(call->fd))) {
        if (!pending) {
            os_unfair_lock_unlock(&ymA13TLSRecordLock);
            errno = entryErrno;
            return false;
        }
        errno = EINVAL;
        *result = YMA13TLSFinish(-1, &ymA13TLSRecordLock);
        return true;
    }
    if (!length) {
        os_unfair_lock_unlock(&ymA13TLSRecordLock);
        errno = entryErrno;
        return false;
    }
    if (!pending) {
        uint8_t source[YMA13TLSMaxWire];
        YMA13TLSClientHelloInfo hello;
        if (!YMA13TLSUsesRecords(atomic_load_explicit(&ymA13TLSMode, memory_order_relaxed)) ||
            !YMA13TLSInspect(vectors, count, length, source, &hello)) {
            os_unfair_lock_unlock(&ymA13TLSRecordLock);
            errno = entryErrno;
            return false;
        }
        if (!YMA13TLSFreshTCP443WithReason(call->fd, &nonFresh)) {
            if (nonFresh) YMA13TLSCount(YMA13TLSCountNonFresh);
            os_unfair_lock_unlock(&ymA13TLSRecordLock);
            errno = entryErrno;
            return false;
        }
        if (!YMA13TLSRecordNonblocking(call->fd)) {
            YMA13TLSCount(YMA13TLSCountResourceBypass);
            os_unfair_lock_unlock(&ymA13TLSRecordLock);
            errno = entryErrno;
            return false;
        }
        bool tcpSplit = atomic_load_explicit(&ymA13TLSMode, memory_order_relaxed) == YMA13TLSModeCombined &&
            YMA13TLSHostPolicy(source + hello.serverNameOffset, hello.serverNameLength) != YMA13TLSHostPolicyAPI;
        if (tcpSplit && !YMA13TLSNoDelay(call->fd)) {
            os_unfair_lock_unlock(&ymA13TLSRecordLock);
            errno = entryErrno;
            return false;
        }
        for (size_t i = 0; i < YMA13TLSRecordSlots; ++i) {
            YMA13TLSRecordPending *candidate = &ymA13TLSPending[i];
            int descriptor = atomic_load_explicit(&candidate->descriptorPlusOne, memory_order_relaxed);
            // Reclaim closes performed by other images without keeping a socket
            // alive. A no-ADD kqueue probe distinguishes a reused numeric fd.
            if (descriptor) {
                int lifetime = YMA13TLSFDGuardChange(descriptor - 1, EV_DISABLE);
                if (lifetime == ENOENT || lifetime == EBADF) YMA13TLSRecordDispose(candidate);
            }
            if (!atomic_load_explicit(&candidate->descriptorPlusOne, memory_order_relaxed)) {
                pending = candidate;
                break;
            }
        }
        if (pending) memcpy(pending->source, source, length);
        if (!pending ||
            !YMA13TLSBuildRecordPlan(pending->source, length, pending->wire, sizeof(pending->wire), &pending->plan) ||
            !YMA13TLSFDGuardRegister(call->fd)) {
            if (pending) YMA13TLSRecordDispose(pending);
            YMA13TLSCount(YMA13TLSCountResourceBypass);
            os_unfair_lock_unlock(&ymA13TLSRecordLock);
            errno = entryErrno;
            return false;
        }
        pending->tcpSplit = tcpSplit;
        YMA13TLSHelloPrepare(&pending->observation, source, &hello,
            tcpSplit ? YMA13TLSModeCombined : YMA13TLSModeRecordSplit);
        atomic_store_explicit(&pending->descriptorPlusOne, call->fd + 1, memory_order_release);
    }
    size_t amount = pending->plan.sourceLength - pending->sourceAccepted;
    if (amount > length) amount = length;
    uint8_t retry[YMA13TLSMaxWire];
    if (!YMA13TLSCopyIOV(retry, vectors, count, amount) ||
        memcmp(retry, pending->source + pending->sourceAccepted, amount)) {
        // Preserve the in-progress wire image. BoringSSL retries the same data;
        // forwarding a different buffer here would corrupt the record stream.
        errno = EINVAL;
        *result = YMA13TLSFinish(-1, &ymA13TLSRecordLock);
        return true;
    }
    size_t sourceBefore = pending->sourceAccepted;
    size_t wireLimit = YMA13TLSRecordWireOffset(&pending->plan, sourceBefore + amount);
    // Combined mode completes the first record in a separate real write. The
    // caller owns the retry; no timer, synthetic EAGAIN or deferred tail exists.
    if (pending->tcpSplit && pending->wireAccepted < pending->plan.splitOffset &&
        wireLimit > pending->plan.splitOffset) wireLimit = pending->plan.splitOffset;
    for (;;) {
        errno = entryErrno;
        ssize_t sent = YMA13TLSRecordEmit(call, pending->wire + pending->wireAccepted, wireLimit - pending->wireAccepted);
        int sendErrno = errno;
        if (!pending->firstSendObserved) {
            YMA13TLSHelloRemember(&pending->observation, call->kind, sent, sendErrno);
            pending->firstSendObserved = true;
        }
        if (sent <= 0) {
            if (sent < 0 && sendErrno != EAGAIN && sendErrno != EINTR && sendErrno != EWOULDBLOCK)
                YMA13TLSCount(YMA13TLSCountSendErrors);
            if (!pending->wireAccepted) YMA13TLSRecordDispose(pending);
            errno = sendErrno;
            *result = YMA13TLSFinish(sent, &ymA13TLSRecordLock);
            return true;
        }
        if (!pending->wireAccepted) {
            YMA13TLSCount(YMA13TLSCountProcessed);
            YMA13TLSCount(YMA13TLSCountRecord);
            if (pending->tcpSplit) YMA13TLSCount(YMA13TLSCountTCP);
        }
        pending->wireAccepted += (size_t)sent;
        pending->sourceAccepted = YMA13TLSRecordSourceConsumed(&pending->plan, pending->wireAccepted);
        if (pending->sourceAccepted > sourceBefore) {
            ssize_t consumed = (ssize_t)(pending->sourceAccepted - sourceBefore);
            if (pending->wireAccepted == pending->plan.wireLength) {
                // Synchronous transition to direct bypass. No queued tail,
                // delayed work, sleep, timer, or application payload survives.
                YMA13TLSRecordDispose(pending);
            }
            errno = sendErrno;
            *result = YMA13TLSFinish(consumed, &ymA13TLSRecordLock);
            return true;
        }
        // Only the inserted five-byte header can progress without consuming a
        // caller byte. Finish that header or encounter a REAL EAGAIN/EINTR.
        // At most six positive nonblocking writes; no synthetic WANT_WRITE
        // while the descriptor is writable, and no loop over caller payload.
    }
}

static int YMA13TLSCloseNoCancel(int fd) {
    int entryErrno = errno;
    if (YMA13TLSRecordFind(fd)) {
        os_unfair_lock_lock(&ymA13TLSRecordLock);
        YMA13TLSRecordPending *pending = YMA13TLSRecordFind(fd);
        if (pending) YMA13TLSRecordDispose(pending);
        os_unfair_lock_unlock(&ymA13TLSRecordLock);
    }
    errno = entryErrno;
    return ymA13RealCloseNoCancel(fd);
}

static ssize_t YMA13TLSSend(int fd, const void *bytes, size_t length, int flags) {
    int entryErrno = errno;
    YMA13TLSRecordCall call = {.kind = YMA13TLSCallSend, .fd = fd, .flags = flags, .bytes = bytes, .length = length};
    ssize_t recordResult;
    if (YMA13TLSRecordTry(&call, &recordResult)) return recordResult;
    errno = entryErrno;
    os_unfair_lock *held = NULL;
    YMA13TLSHelloObservation observation;
    struct iovec iov = {(void *)bytes, length};
    size_t prefix = YMA13TLSOrdinaryFlags(flags) ? YMA13TLSPrefix(fd, &iov, 1, &held, &observation) : 0;
    errno = entryErrno;
    return YMA13TLSFinishTCP(ymA13RealSend(fd, bytes, prefix ?: length, flags), held, &observation, YMA13TLSCallSend);
}

static ssize_t YMA13TLSWrite(int fd, const void *bytes, size_t length) {
    int entryErrno = errno;
    YMA13TLSRecordCall call = {.kind = YMA13TLSCallWrite, .fd = fd, .bytes = bytes, .length = length};
    ssize_t recordResult;
    if (YMA13TLSRecordTry(&call, &recordResult)) return recordResult;
    errno = entryErrno;
    os_unfair_lock *held = NULL;
    YMA13TLSHelloObservation observation;
    struct iovec iov = {(void *)bytes, length};
    size_t prefix = YMA13TLSPrefix(fd, &iov, 1, &held, &observation);
    errno = entryErrno;
    return YMA13TLSFinishTCP(ymA13RealWrite(fd, bytes, prefix ?: length), held, &observation, YMA13TLSCallWrite);
}

static ssize_t YMA13TLSSendto(int fd, const void *bytes, size_t length, int flags,
                              const struct sockaddr *address, socklen_t addressLength) {
    int entryErrno = errno;
    YMA13TLSRecordCall call = {.kind = YMA13TLSCallSendto, .fd = fd, .flags = flags, .bytes = bytes,
        .length = length, .address = address, .addressLength = addressLength};
    ssize_t recordResult;
    if (YMA13TLSRecordTry(&call, &recordResult)) return recordResult;
    errno = entryErrno;
    os_unfair_lock *held = NULL;
    YMA13TLSHelloObservation observation;
    struct iovec iov = {(void *)bytes, length};
    size_t prefix = !address && !addressLength && YMA13TLSOrdinaryFlags(flags) ?
        YMA13TLSPrefix(fd, &iov, 1, &held, &observation) : 0;
    errno = entryErrno;
    return YMA13TLSFinishTCP(ymA13RealSendto(fd, bytes, prefix ?: length, flags, address, addressLength), held, &observation, YMA13TLSCallSendto);
}

static ssize_t YMA13TLSWritev(int fd, const struct iovec *vectors, int count) {
    int entryErrno = errno;
    YMA13TLSRecordCall call = {.kind = YMA13TLSCallWritev, .fd = fd, .vectors = vectors, .count = count};
    ssize_t recordResult;
    if (YMA13TLSRecordTry(&call, &recordResult)) return recordResult;
    errno = entryErrno;
    os_unfair_lock *held = NULL;
    YMA13TLSHelloObservation observation;
    struct iovec local[YMA13TLSMaxIOV];
    size_t prefix = 0;
    if (atomic_load_explicit(&ymA13TCPSplitReady, memory_order_acquire) &&
        atomic_load_explicit(&ymA13TLSMode, memory_order_relaxed) == YMA13TLSModeTCPSplit &&
        count > 0 && count <= YMA13TLSMaxIOV && YMA13TLSCopy(local, vectors, (size_t)count * sizeof(*local))) {
        prefix = YMA13TLSPrefix(fd, local, count, &held, &observation);
    }
    int limitedCount = prefix ? YMA13TLSLimitIOV(local, count, prefix) : count;
    errno = entryErrno;
    return YMA13TLSFinishTCP(ymA13RealWritev(fd, prefix ? local : vectors, limitedCount), held, &observation, YMA13TLSCallWritev);
}

static ssize_t YMA13TLSSendmsg(int fd, const struct msghdr *message, int flags) {
    int entryErrno = errno;
    YMA13TLSRecordCall call = {.kind = YMA13TLSCallSendmsg, .fd = fd, .flags = flags, .message = message};
    ssize_t recordResult;
    if (YMA13TLSRecordTry(&call, &recordResult)) return recordResult;
    errno = entryErrno;
    os_unfair_lock *held = NULL;
    YMA13TLSHelloObservation observation;
    struct msghdr localMessage;
    struct iovec local[YMA13TLSMaxIOV];
    size_t prefix = 0;
    if (atomic_load_explicit(&ymA13TCPSplitReady, memory_order_acquire) &&
        atomic_load_explicit(&ymA13TLSMode, memory_order_relaxed) == YMA13TLSModeTCPSplit &&
        YMA13TLSOrdinaryFlags(flags) && YMA13TLSCopy(&localMessage, message, sizeof(localMessage)) &&
        !localMessage.msg_name && !localMessage.msg_namelen &&
        !localMessage.msg_control && !localMessage.msg_controllen && !localMessage.msg_flags &&
        localMessage.msg_iovlen > 0 && localMessage.msg_iovlen <= YMA13TLSMaxIOV &&
        YMA13TLSCopy(local, localMessage.msg_iov, (size_t)localMessage.msg_iovlen * sizeof(*local))) {
        prefix = YMA13TLSPrefix(fd, local, localMessage.msg_iovlen, &held, &observation);
    }
    if (prefix) {
        localMessage.msg_iovlen = YMA13TLSLimitIOV(local, localMessage.msg_iovlen, prefix);
        localMessage.msg_iov = local;
    }
    errno = entryErrno;
    return YMA13TLSFinishTCP(ymA13RealSendmsg(fd, prefix ? &localMessage : message, flags), held, &observation, YMA13TLSCallSendmsg);
}

%group YMA13EnvoyQUICOff

%hook YTHotConfig
- (BOOL)iosPlayerClientSharedConfigHamplayerEnvoyMobileDisableQuic {
    atomic_fetch_add_explicit(&ymA13TLSQUICGetterCalls[0], 1, memory_order_relaxed);
    return YES;
}
%end
%end

%group YMA13EnvoyQUICSharedOff

%hook YTHotConfigIosPlayerClientSharedConfigImpl
- (BOOL)hamplayerEnvoyMobileDisableQuic {
    atomic_fetch_add_explicit(&ymA13TLSQUICGetterCalls[1], 1, memory_order_relaxed);
    return YES;
}
%end

%end

#import "Headers/YMA13TLSTaskMetrics.h"

%group YMA13TLSHAMMetrics
%hook HAMEnvoyDataLoadTask
- (long long)countOfBytesReceived {
    long long count = %orig;
    int savedErrno = errno;
    YMA13TLSObserveTask(self, count);
    errno = savedErrno;
    return count;
}
%end
%end

%group YMA13TLSHAMSessionMetrics
%hook HAMURLSessionDataLoadTask
- (long long)countOfBytesReceived {
    long long count = %orig;
    int savedErrno = errno;
    YMA13TLSObserveTask(self, count);
    errno = savedErrno;
    return count;
}
%end
%end

// These exact selectors and signatures are present in the 21.51.1 executable.
// Several layers can observe one completion: per-task atomics deduplicate it.
%group YMA13TLSHAMCompletions
%hook MLMediaDataLoadTask
- (void)dataLoadTask:(id)task didCompleteWithError:(NSError *)error {
    int savedErrno = errno;
    YMA13TLSObserveTaskError(task, error);
    errno = savedErrno;
    %orig;
}
%end
%hook MLNetworkChunkLoadTask
- (void)dataLoadTask:(id)task didCompleteWithError:(NSError *)error {
    int savedErrno = errno;
    YMA13TLSObserveTaskError(task, error);
    errno = savedErrno;
    %orig;
}
%end
%hook MLHAMDataLoadTaskObserverImpl
- (void)dataLoadTask:(id)task didCompleteWithError:(NSError *)error {
    int savedErrno = errno;
    YMA13TLSObserveTaskError(task, error);
    errno = savedErrno;
    %orig;
}
%end
%hook MLOnesieConnectionOpener
- (void)dataLoadTask:(id)task didCompleteWithError:(NSError *)error {
    int savedErrno = errno;
    YMA13TLSObserveTaskError(task, error);
    errno = savedErrno;
    %orig;
}
%end
%hook MLOnesieUMPFetcherTask
- (void)dataLoadTask:(id)task didCompleteWithError:(NSError *)error {
    int savedErrno = errno;
    YMA13TLSObserveTaskError(task, error);
    errno = savedErrno;
    %orig;
}
%end
%hook MLNetFetchCallbacks
- (void)dataLoadTask:(id)task didCompleteWithError:(NSError *)error {
    int savedErrno = errno;
    YMA13TLSObserveTaskError(task, error);
    errno = savedErrno;
    %orig;
}
%end
%hook HAMFileDownloadTask
- (void)dataLoadTask:(id)task didCompleteWithError:(NSError *)error {
    int savedErrno = errno;
    YMA13TLSObserveTaskError(task, error);
    errno = savedErrno;
    %orig;
}
%end
%hook HAMNetworkChunkLoadTask
- (void)dataLoadTask:(id)task didCompleteWithError:(NSError *)error {
    int savedErrno = errno;
    YMA13TLSObserveTaskError(task, error);
    errno = savedErrno;
    %orig;
}
%end
%hook HAMCompletionBlockDataLoadTaskDelegate
- (void)dataLoadTask:(id)task didCompleteWithError:(NSError *)error {
    int savedErrno = errno;
    YMA13TLSObserveTaskError(task, error);
    errno = savedErrno;
    %orig;
}
%end
%end

static NSString *YMA13TLSInstallDescription(int state) {
    switch (state) {
        case YMA13TLSInstallPending: return @"pending";
        case YMA13TLSInstallOff: return @"OFF at startup";
        case YMA13TLSInstallOK: return @"OK";
        case YMA13TLSInstallVersion: return @"skip: expected YouTube 21.51.1";
        case YMA13TLSInstallStatistics: return @"skip: unexpected net.statistics result";
        case YMA13TLSInstallSymbols: return @"skip: required dlsym symbol unavailable";
        case YMA13TLSInstallGuard: return @"skip: fd lifetime guard unavailable";
        case YMA13TLSInstallRebinder: return @"skip: rebinder rejected image/slots";
        case YMA13TLSInstallMethods: return @"skip: expected method/signature unavailable";
        case YMA13TLSInstallUnchanged: return @"failed: hook IMP did not change";
        case YMA13TLSInstallClass: return @"skip: class missing";
        case YMA13TLSInstallSelector: return @"skip: getter missing";
        case YMA13TLSInstallABI: return @"skip: getter ABI mismatch";
        case YMA13TLSInstallEngine: return @"skip: engine startup failed; see listener/guard errno";
    }
    return @"unknown";
}

static NSString *YMA13TLSModeDescription(int mode) {
    switch (mode) {
        case YMA13TLSModeTCPSplit: return @"TCP + NODELAY";
        case YMA13TLSModeRecordSplit: return @"TLS Record";
        case YMA13TLSModeCombined: return @"TCP + TLS Record";
        default: return @"Off";
    }
}

static NSString *YMA13TLSHelloHistoryDescription(void) {
    YMA13TLSHelloObservation entries[YMA13TLSHelloHistoryCount];
    size_t count = YMA13TLSHelloSnapshot(entries);
    if (!count) return @"Recent Hello attempts: none";
    NSString *description = @"Recent Hello attempts (oldest first; split +bytes from SNI start):";
    for (size_t i = 0; i < count; ++i) {
        const YMA13TLSHelloObservation *entry = &entries[i];
        const char *call = "unknown";
        switch (entry->callKind) {
            case YMA13TLSCallSend: call = "send"; break;
            case YMA13TLSCallWrite: call = "write"; break;
            case YMA13TLSCallSendto: call = "sendto"; break;
            case YMA13TLSCallWritev: call = "writev"; break;
            case YMA13TLSCallSendmsg: call = "sendmsg"; break;
        }
        description = [description stringByAppendingFormat:@"\n%s | +%lu B | %@ %s=%lld errno=%d",
            entry->hostname, (unsigned long)entry->splitInName, YMA13TLSModeDescription(entry->mode),
            call, (long long)entry->firstResult, entry->firstErrno];
    }
    return [description stringByAppendingString:
        @"\nFirst real syscall per attempt; accepted wire bytes, not a server acknowledgement. Initial failures/retries can appear separately."];
}

NSString *YMA13TLSDiagnosticSummary(void) {
    return @"DPI Lab / Network diagnostics V2";
}

static NSString *YMA13TLSRebinderDescription(void) {
    int state = atomic_load_explicit(&ymA13TLSRebinderState, memory_order_relaxed);
    if (state == YMA13TLSInstallStatistics) {
        int statusErrno = atomic_load_explicit(&ymA13TLSStatisticsErrno, memory_order_relaxed);
        return statusErrno ? [NSString stringWithFormat:@"skip: kernel statistics gate (errno %d)", statusErrno] :
            @"skip: optional kernel statistics switch";
    }
    if (state != YMA13TLSInstallRebinder) return YMA13TLSInstallDescription(state);
    switch (atomic_load_explicit(&ymA13TLSRebinderResult, memory_order_relaxed)) {
        case YMA13MainRebindUnsupported: return @"skip: unsupported executable/fixups";
        case YMA13MainRebindInvalid: return @"skip: invalid Mach-O metadata";
        case YMA13MainRebindMissing: return @"skip: required import missing";
        case YMA13MainRebindProtection: return @"skip: GOT protection failure";
        case YMA13MainRebindConflict: return @"skip: import already replaced";
        case YMA13MainRebindRollbackFailed: return @"error: rebinder rollback failed";
        default: return YMA13TLSInstallDescription(state);
    }
}

NSString *YMA13TLSDiagnosticDetails(void) {
    uint64_t counts[YMA13TLSCounterCount];
    for (int i = 0; i < YMA13TLSCounterCount; ++i)
        counts[i] = atomic_load_explicit(&ymA13TLSCounters[i], memory_order_relaxed);
    uint64_t skipped = counts[YMA13TLSCountUnknownExtension] + counts[YMA13TLSCountPartial] +
        counts[YMA13TLSCountNotAllowlisted] + counts[YMA13TLSCountNonFresh] +
        counts[YMA13TLSCountUnsupported] + counts[YMA13TLSCountNoDelayFailed] + counts[YMA13TLSCountResourceBypass];
    NSString *legacy = [NSString stringWithFormat:
        @"Legacy mode at launch: %@\nLegacy rebinder: %@\n"
         "QUIC YTHotConfig: %@\nQUIC SharedConfig: %@\n"
         "QUIC getter calls: %llu / %llu\n"
         "Hello starts: %llu (TCP %llu, record %llu; combined counted once)\n"
         "Skipped observations: %llu; retries may repeat a skip\n"
         "unknown ext %llu | partial %llu | not allowlisted %llu | non-fresh %llu\n"
         "unsupported/ECH %llu | NODELAY failed %llu | resource/guard %llu\n"
         "Non-transient Hello send errors: %llu\n"
         "%@\n"
         "HAM Envoy getter: %@; URLSession getter: %@\nCompletion hooks: %@\n%@\n"
         "Legacy-only API policy: youtubei.googleapis.com light; combined uses record only. Legacy record modes require O_NONBLOCK. Main-image sockets only; legacy has no UDP capture or TCP packet-boundary guarantee.",
        YMA13TLSModeDescription(atomic_load_explicit(&ymA13TLSMode, memory_order_relaxed)),
        YMA13TLSRebinderDescription(),
        YMA13TLSInstallDescription(atomic_load_explicit(&ymA13TLSQUICStates[0], memory_order_relaxed)),
        YMA13TLSInstallDescription(atomic_load_explicit(&ymA13TLSQUICStates[1], memory_order_relaxed)),
        (unsigned long long)atomic_load_explicit(&ymA13TLSQUICGetterCalls[0], memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&ymA13TLSQUICGetterCalls[1], memory_order_relaxed),
        (unsigned long long)counts[YMA13TLSCountProcessed],
        (unsigned long long)counts[YMA13TLSCountTCP], (unsigned long long)counts[YMA13TLSCountRecord],
        (unsigned long long)skipped,
        (unsigned long long)counts[YMA13TLSCountUnknownExtension], (unsigned long long)counts[YMA13TLSCountPartial],
        (unsigned long long)counts[YMA13TLSCountNotAllowlisted], (unsigned long long)counts[YMA13TLSCountNonFresh],
        (unsigned long long)counts[YMA13TLSCountUnsupported], (unsigned long long)counts[YMA13TLSCountNoDelayFailed],
        (unsigned long long)counts[YMA13TLSCountResourceBypass], (unsigned long long)counts[YMA13TLSCountSendErrors],
        YMA13TLSHelloHistoryDescription(),
        YMA13TLSInstallDescription(atomic_load_explicit(&ymA13TLSMetricStates[0], memory_order_relaxed)),
        YMA13TLSInstallDescription(atomic_load_explicit(&ymA13TLSMetricStates[1], memory_order_relaxed)),
        YMA13TLSInstallDescription(atomic_load_explicit(&ymA13TLSCompletionState, memory_order_relaxed)),
        YMA13TLSTaskMetricsDescription()];
    return [NSString stringWithFormat:
        @"DPI Lab preset at launch: %d; diagnostics %@\n"
         "Image 0 Lab rebinder: %@ (result %d)\n"
         "TCP connect/getpeername/close hooks: %@; UDP sendto/sendmsg hooks: %@\n"
         "Disable Envoy QUIC at launch: %@ (QUIC decoy requires OFF)\n"
         "Loopback policy: exact API %@; other domains %d (Same=0/Light=1/Bypass=2); rotator %@\n"
         "Pipeline: tlsrec=%d split=%d count=%d step=%d pause=%dms; disorder=%d point=%d TTL=%d drain=%dms fastTail=%d\n"
         "UDP config: mode=%d TTL=%d repeat=%d pause=%dms decoySNI=%d\n"
         "UDP route: image 0 imports sendto/sendmsg; 8/3 direct stub callers in 21.51.1 include MDX/Chromecast. Envoy QUIC attribution is unconfirmed until UDP443/Initial counters increase.\n"
         "%@\n%@\n%@",
        ymDPILabLaunchConfig.preset, ymDPILabLaunchConfig.diagnostics ? @"ON" : @"OFF",
        YMA13TLSInstallDescription(atomic_load(&ymDPILabTransportState)),
        atomic_load(&ymDPILabTransportResult),
        YMA13TLSInstallDescription(atomic_load(&ymDPILabLoopHookState)),
        YMA13TLSInstallDescription(atomic_load(&ymDPILabUDPHookState)),
        atomic_load(&ymA13TLSQUICStates[0]) != YMA13TLSInstallOff ||
            atomic_load(&ymA13TLSQUICStates[1]) != YMA13TLSInstallOff ? @"requested ON; see getter statuses" : @"OFF",
        ymDPILabLaunchConfig.api ? @"ON" : @"OFF", ymDPILabLaunchConfig.otherPolicy,
        ymDPILabLaunchConfig.rotator ? @"ON" : @"OFF",
        ymDPILabLaunchConfig.tlsrec, ymDPILabLaunchConfig.split, ymDPILabLaunchConfig.multiCount,
        ymDPILabLaunchConfig.step, ymDPILabLaunchConfig.pauseMs, ymDPILabLaunchConfig.disorder,
        ymDPILabLaunchConfig.disorderPoint, ymDPILabLaunchConfig.ttl, ymDPILabLaunchConfig.drainMs,
        ymDPILabLaunchConfig.fastTail, ymDPILabLaunchConfig.udpMode, ymDPILabLaunchConfig.udpTTL,
        ymDPILabLaunchConfig.udpRepeat, ymDPILabLaunchConfig.udpPauseMs, ymDPILabLaunchConfig.udpSNI,
        YMDPILabLoopbackDetails(), YMDPILabQUICDetails(), legacy];
}

static bool YMA13TLSMethodMatches(Class cls, SEL selector, char result, unsigned int arguments) {
    Method method = cls ? class_getInstanceMethod(cls, selector) : NULL;
    if (!method || method_getNumberOfArguments(method) != arguments) return false;
    char type[16] = {0};
    method_getReturnType(method, type, sizeof(type));
    return type[0] == result && type[1] == '\0';
}

// Validate each getter independently: one absent class must not hide the other
// hook's status or prevent the available HAM stack from reporting samples.
static bool YMA13TLSPrepareGetter(_Atomic(int) *state, Class cls, SEL selector, char result, IMP *before) {
    YMA13TLSInstallState status = !cls ? YMA13TLSInstallClass :
        !class_getInstanceMethod(cls, selector) ? YMA13TLSInstallSelector :
        !YMA13TLSMethodMatches(cls, selector, result, 2) ? YMA13TLSInstallABI : YMA13TLSInstallOK;
    if (status == YMA13TLSInstallOK) {
        Method method = class_getInstanceMethod(cls, selector);
        char receiver[16] = {0}, command[16] = {0};
        method_getArgumentType(method, 0, receiver, sizeof(receiver));
        method_getArgumentType(method, 1, command, sizeof(command));
        *before = method_getImplementation(method);
        if (!*before || strcmp(receiver, "@") || strcmp(command, ":")) status = YMA13TLSInstallABI;
    }
    atomic_store_explicit(state, status, memory_order_relaxed);
    return status == YMA13TLSInstallOK;
}

static void YMA13TLSConfirmGetter(_Atomic(int) *state, Class cls, SEL selector, IMP before) {
    IMP after = method_getImplementation(class_getInstanceMethod(cls, selector));
    atomic_store_explicit(state, after && after != before ? YMA13TLSInstallOK : YMA13TLSInstallUnchanged, memory_order_relaxed);
}

static int YMA13TLSPairState(_Atomic(int) states[2]) {
    int first = atomic_load_explicit(&states[0], memory_order_relaxed);
    int second = atomic_load_explicit(&states[1], memory_order_relaxed);
    return first == YMA13TLSInstallOK ? second : first;
}

static bool YMDPILabAddBinding(YMA13MainBinding *bindings, size_t *count,
                              const char *symbol, void *replacement, bool required) {
    void *original = dlsym(RTLD_DEFAULT, symbol);
    if (!original && !required) return true;
    bindings[(*count)++] = (YMA13MainBinding){symbol, replacement, original, required};
    return original || !required;
}

static void YMDPILabInstallTransport(void) {
    if (ymDPILabLaunchConfig.engine != 1 && !ymDPILabLaunchConfig.udpMode) return;
    YMA13MainBinding bindings[8];
    size_t count = 0;
    bool symbols = true;
    bool loop = ymDPILabLaunchConfig.engine == 1 && YMDPILabLoopbackStart(ymDPILabLaunchConfig);
    bool udp = ymDPILabLaunchConfig.udpMode && YMDPILabQUICStart(ymDPILabLaunchConfig);
    if (ymDPILabLaunchConfig.engine == 1) atomic_store(&ymDPILabLoopHookState, YMA13TLSInstallEngine);
    if (ymDPILabLaunchConfig.udpMode) atomic_store(&ymDPILabUDPHookState, YMA13TLSInstallEngine);
    if (loop) {
        symbols &= YMDPILabAddBinding(bindings, &count, "connect", (void *)YMDPILabConnect, true);
        symbols &= YMDPILabAddBinding(bindings, &count, "getpeername", (void *)YMDPILabGetpeername, true);
        symbols &= YMDPILabAddBinding(bindings, &count, "close$NOCANCEL", (void *)YMDPILabCloseNoCancel, true);
        symbols &= YMDPILabAddBinding(bindings, &count, "close", (void *)YMDPILabClose, false);
    }
    if (udp) {
        symbols &= YMDPILabAddBinding(bindings, &count, "sendto", (void *)YMDPILabUDPSendto, true);
        symbols &= YMDPILabAddBinding(bindings, &count, "sendmsg", (void *)YMDPILabUDPSendmsg, true);
    }
    if (!count) {
        // Both starts failed: no import audit or GOT transaction was attempted.
        atomic_store(&ymDPILabTransportState, YMA13TLSInstallEngine);
        return;
    }
    YMA13MainRebindStatus status = symbols ? YMA13RebindMain(bindings, count) : YMA13MainRebindMissing;
    atomic_store(&ymDPILabTransportResult, status);
    atomic_store(&ymDPILabTransportState, status == YMA13MainRebindOK ? YMA13TLSInstallOK :
        symbols ? YMA13TLSInstallRebinder : YMA13TLSInstallSymbols);
    if (loop) atomic_store(&ymDPILabLoopHookState, atomic_load(&ymDPILabTransportState));
    if (udp) atomic_store(&ymDPILabUDPHookState, atomic_load(&ymDPILabTransportState));
    if (status != YMA13MainRebindOK) {
        if (loop) YMDPILabLoopbackStop();
        if (udp) YMDPILabQUICStop();
    }
}

%ctor {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    // DPI Lab starts Off even if a previous build had legacy Split selected.
    // QUIC remains an independent, pre-engine setting.
    [defaults registerDefaults:@{A13EnvoyQUICOffEnabled: @NO}];
    ymDPILabLaunchConfig = YMDPILabLoadPreferences(defaults);
    atomic_store(&ymDPILabTransportState, YMA13TLSInstallOff);
    NSBundle *bundle = NSBundle.mainBundle;
    if (![[bundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] isEqualToString:@"21.51.1"] ||
        ![[bundle objectForInfoDictionaryKey:@"CFBundleExecutable"] isEqualToString:@"YouTube"]) {
        atomic_store(&ymA13TLSRebinderState, YMA13TLSInstallVersion);
        atomic_store(&ymA13TLSQUICState, YMA13TLSInstallVersion);
        atomic_store(&ymA13TLSMetricsState, YMA13TLSInstallVersion);
        atomic_store(&ymA13TLSCompletionState, YMA13TLSInstallVersion);
        for (size_t i = 0; i < 2; ++i) {
            atomic_store(&ymA13TLSQUICStates[i], YMA13TLSInstallVersion);
            atomic_store(&ymA13TLSMetricStates[i], YMA13TLSInstallVersion);
        }
        return;
    }
    // Install before this constructor does any transport work. Never create an
    // engine here; preferences take effect only on a fresh process launch.
    if ([defaults boolForKey:A13EnvoyQUICOffEnabled]) {
        Class hot = NSClassFromString(@"YTHotConfig");
        Class shared = NSClassFromString(@"YTHotConfigIosPlayerClientSharedConfigImpl");
        SEL hotSelector = @selector(iosPlayerClientSharedConfigHamplayerEnvoyMobileDisableQuic);
        SEL sharedSelector = @selector(hamplayerEnvoyMobileDisableQuic);
        IMP beforeHot = NULL, beforeShared = NULL;
        if (YMA13TLSPrepareGetter(&ymA13TLSQUICStates[0], hot, hotSelector, 'B', &beforeHot)) {
            %init(YMA13EnvoyQUICOff);
            YMA13TLSConfirmGetter(&ymA13TLSQUICStates[0], hot, hotSelector, beforeHot);
        }
        if (YMA13TLSPrepareGetter(&ymA13TLSQUICStates[1], shared, sharedSelector, 'B', &beforeShared)) {
            %init(YMA13EnvoyQUICSharedOff);
            YMA13TLSConfirmGetter(&ymA13TLSQUICStates[1], shared, sharedSelector, beforeShared);
        }
        atomic_store(&ymA13TLSQUICState, YMA13TLSPairState(ymA13TLSQUICStates));
    } else {
        atomic_store(&ymA13TLSQUICState, YMA13TLSInstallOff);
        atomic_store(&ymA13TLSQUICStates[0], YMA13TLSInstallOff);
        atomic_store(&ymA13TLSQUICStates[1], YMA13TLSInstallOff);
    }
    // Off baseline capture is explicit opt-in. No associated objects, getter
    // hooks or completion observers are installed otherwise.
    if (ymDPILabLaunchConfig.diagnostics) {
        YMA13TLSTaskMetricsInitialize();
        Class envoyTask = NSClassFromString(@"HAMEnvoyDataLoadTask");
        Class sessionTask = NSClassFromString(@"HAMURLSessionDataLoadTask");
        SEL bytesSelector = @selector(countOfBytesReceived);
        IMP beforeEnvoy = NULL, beforeSession = NULL;
        if (YMA13TLSPrepareGetter(&ymA13TLSMetricStates[0], envoyTask, bytesSelector, 'q', &beforeEnvoy)) {
            %init(YMA13TLSHAMMetrics);
            YMA13TLSConfirmGetter(&ymA13TLSMetricStates[0], envoyTask, bytesSelector, beforeEnvoy);
        }
        if (YMA13TLSPrepareGetter(&ymA13TLSMetricStates[1], sessionTask, bytesSelector, 'q', &beforeSession)) {
            %init(YMA13TLSHAMSessionMetrics);
            YMA13TLSConfirmGetter(&ymA13TLSMetricStates[1], sessionTask, bytesSelector, beforeSession);
        }
        atomic_store(&ymA13TLSMetricsState, YMA13TLSPairState(ymA13TLSMetricStates));
        NSArray<NSString *> *completionClasses = @[@"MLMediaDataLoadTask", @"MLNetworkChunkLoadTask",
            @"MLHAMDataLoadTaskObserverImpl", @"MLOnesieConnectionOpener", @"MLOnesieUMPFetcherTask",
            @"MLNetFetchCallbacks", @"HAMFileDownloadTask", @"HAMNetworkChunkLoadTask",
            @"HAMCompletionBlockDataLoadTaskDelegate"];
        SEL completionSelector = @selector(dataLoadTask:didCompleteWithError:);
        IMP beforeCompletion[9];
        bool completionMethods = true;
        for (NSUInteger i = 0; i < completionClasses.count; ++i) {
            Class cls = NSClassFromString(completionClasses[i]);
            if (!YMA13TLSMethodMatches(cls, completionSelector, 'v', 4)) {
                completionMethods = false;
                break;
            }
            beforeCompletion[i] = method_getImplementation(class_getInstanceMethod(cls, completionSelector));
        }
        if (completionMethods) {
            %init(YMA13TLSHAMCompletions);
            bool installed = true;
            for (NSUInteger i = 0; i < completionClasses.count; ++i) {
                Class cls = NSClassFromString(completionClasses[i]);
                if (beforeCompletion[i] == method_getImplementation(class_getInstanceMethod(cls, completionSelector))) installed = false;
            }
            atomic_store(&ymA13TLSCompletionState, installed ? YMA13TLSInstallOK : YMA13TLSInstallUnchanged);
        } else {
            atomic_store(&ymA13TLSCompletionState, YMA13TLSInstallMethods);
        }
    } else {
        atomic_store(&ymA13TLSMetricsState, YMA13TLSInstallOff);
        atomic_store(&ymA13TLSMetricStates[0], YMA13TLSInstallOff);
        atomic_store(&ymA13TLSMetricStates[1], YMA13TLSInstallOff);
        atomic_store(&ymA13TLSCompletionState, YMA13TLSInstallOff);
    }
    // Main executable only: the dylib and FFmpeg socket imports are untouched.
    YMDPILabInstallTransport();
    int mode = ymDPILabLaunchConfig.engine == 2 ? YMA13TLSModeTCPSplit :
        ymDPILabLaunchConfig.engine == 3 ? YMA13TLSModeRecordSplit : YMA13TLSModeOff;
    if (mode == YMA13TLSModeOff) {
        atomic_store(&ymA13TLSRebinderState, YMA13TLSInstallOff);
        return;
    }
    atomic_store_explicit(&ymA13TLSMode, mode, memory_order_relaxed);
    // On release XNU, collection is always enabled; the writable switch exists
    // only on development kernels. Bypass those kernels even if currently ON.
    int statistics = 0;
    size_t statisticsSize = sizeof(statistics);
    errno = 0;
    int statisticsResult = sysctlbyname("net.statistics", &statistics, &statisticsSize, NULL, 0);
    atomic_store(&ymA13TLSStatisticsErrno, statisticsResult == 0 ? 0 : errno);
    if (statisticsResult == 0 || errno != ENOENT) {
        atomic_store(&ymA13TLSRebinderState, YMA13TLSInstallStatistics);
        return;
    }
    ymA13RealSend = (void *)dlsym(RTLD_DEFAULT, "send");
    ymA13RealSendto = (void *)dlsym(RTLD_DEFAULT, "sendto");
    ymA13RealSendmsg = (void *)dlsym(RTLD_DEFAULT, "sendmsg");
    ymA13RealWrite = (void *)dlsym(RTLD_DEFAULT, "write");
    ymA13RealWritev = (void *)dlsym(RTLD_DEFAULT, "writev");
    ymA13RealCloseNoCancel = (void *)dlsym(RTLD_DEFAULT, "close$NOCANCEL");
    if (!ymA13RealSend || !ymA13RealSendto || !ymA13RealSendmsg || !ymA13RealWrite || !ymA13RealWritev ||
        (YMA13TLSUsesRecords(mode) && !ymA13RealCloseNoCancel)) {
        atomic_store(&ymA13TLSRebinderState, YMA13TLSInstallSymbols);
        return;
    }
    if (YMA13TLSUsesRecords(mode) && !YMA13TLSFDGuardInitialize()) {
        atomic_store(&ymA13TLSRebinderState, YMA13TLSInstallGuard);
        return;
    }
    const YMA13MainBinding bindings[] = {
        {"send", (void *)YMA13TLSSend, (void *)ymA13RealSend, true},
        {"sendto", (void *)YMA13TLSSendto, (void *)ymA13RealSendto, true},
        {"sendmsg", (void *)YMA13TLSSendmsg, (void *)ymA13RealSendmsg, true},
        {"write", (void *)YMA13TLSWrite, (void *)ymA13RealWrite, true},
        {"writev", (void *)YMA13TLSWritev, (void *)ymA13RealWritev, true},
        {"close$NOCANCEL", (void *)YMA13TLSCloseNoCancel, (void *)ymA13RealCloseNoCancel, true}
    };
    size_t bindingCount = YMA13TLSUsesRecords(mode) ? 6 : 5;
    YMA13MainRebindStatus status = YMA13RebindMain(bindings, bindingCount);
    atomic_store(&ymA13TLSRebinderResult, status);
    if (status == YMA13MainRebindOK) {
        atomic_store_explicit(&ymA13TCPSplitReady, true, memory_order_release);
        atomic_store(&ymA13TLSRebinderState, YMA13TLSInstallOK);
    } else {
        atomic_store(&ymA13TLSRebinderState, YMA13TLSInstallRebinder);
    }
}
