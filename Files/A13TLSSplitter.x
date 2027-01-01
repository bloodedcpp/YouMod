#import "Headers.h"
#import "Headers/YMA13MainRebinder.h"
#import "Headers/YMA13TLSClientHello.h"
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

// One legal short stream write, never TLS record rewriting or hidden buffering.
// The caller retains ownership of every unsent byte and its normal retry loop.
// TCP may coalesce those retries: this does not guarantee packet boundaries.
// TCPS_ESTABLISHED is ABI value 4; tcp_fsm.h is absent from the public SDK.
enum { YMA13TLSEstablished = 4, YMA13TLSMaxWire = 16384 + 5, YMA13TLSMaxIOV = 64, YMA13TLSLockCount = 64 };
static _Atomic(bool) ymA13TCPSplitReady = false;
static os_unfair_lock ymA13TLSLocks[YMA13TLSLockCount];
static ssize_t (*ymA13RealSend)(int, const void *, size_t, int);
static ssize_t (*ymA13RealSendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static ssize_t (*ymA13RealSendmsg)(int, const struct msghdr *, int);
static ssize_t (*ymA13RealWrite)(int, const void *, size_t);
static ssize_t (*ymA13RealWritev)(int, const struct iovec *, int);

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

static bool YMA13TLSFreshTCP443(int fd) {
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
    // Thus retries, HRR, renegotiation and established traffic are transparent.
    // There is NO fd-indexed state: close$NOCANCEL/dup/fd reuse need no cleanup.
    return info.tcpi_state == YMA13TLSEstablished &&
           info.tcpi_txbytes == 0 && info.tcpi_snd_sbbytes == 0;
}

static size_t YMA13TLSPrefix(int fd, const struct iovec *iov, int count, os_unfair_lock **held) {
    *held = NULL;
    if (!atomic_load_explicit(&ymA13TCPSplitReady, memory_order_acquire) ||
        fd < 0 || count <= 0 || count > YMA13TLSMaxIOV) return 0;
    size_t total = 0;
    for (int i = 0; i < count; ++i) {
        if (iov[i].iov_len > YMA13TLSMaxWire - total) return 0;
        total += iov[i].iov_len;
    }
    if (total < 9) return 0;
    uint8_t header[6];
    if (!YMA13TLSCopyIOV(header, iov, count, sizeof(header)) ||
        header[0] != 0x16 || header[1] != 0x03 || header[5] != 0x01 ||
        (size_t)YMA13TLSReadU16(header + 3) + 5 != total) return 0;
    os_unfair_lock *lock = &ymA13TLSLocks[(unsigned int)fd % YMA13TLSLockCount];
    // Never wait behind another socket or a blocking writer.
    if (!os_unfair_lock_trylock(lock)) return 0;
    uint8_t bytes[YMA13TLSMaxWire];
    YMA13TLSClientHelloInfo hello;
    if (!YMA13TLSCopyIOV(bytes, iov, count, total) ||
        !YMA13TLSParseClientHello(bytes, total, &hello) || !YMA13TLSFreshTCP443(fd)) {
        os_unfair_lock_unlock(lock);
        return 0;
    }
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

static ssize_t YMA13TLSSend(int fd, const void *bytes, size_t length, int flags) {
    int entryErrno = errno;
    os_unfair_lock *held = NULL;
    struct iovec iov = {(void *)bytes, length};
    size_t prefix = YMA13TLSOrdinaryFlags(flags) ? YMA13TLSPrefix(fd, &iov, 1, &held) : 0;
    errno = entryErrno;
    return YMA13TLSFinish(ymA13RealSend(fd, bytes, prefix ?: length, flags), held);
}

static ssize_t YMA13TLSWrite(int fd, const void *bytes, size_t length) {
    int entryErrno = errno;
    os_unfair_lock *held = NULL;
    struct iovec iov = {(void *)bytes, length};
    size_t prefix = YMA13TLSPrefix(fd, &iov, 1, &held);
    errno = entryErrno;
    return YMA13TLSFinish(ymA13RealWrite(fd, bytes, prefix ?: length), held);
}

static ssize_t YMA13TLSSendto(int fd, const void *bytes, size_t length, int flags,
                              const struct sockaddr *address, socklen_t addressLength) {
    int entryErrno = errno;
    os_unfair_lock *held = NULL;
    struct iovec iov = {(void *)bytes, length};
    size_t prefix = !address && !addressLength && YMA13TLSOrdinaryFlags(flags) ?
        YMA13TLSPrefix(fd, &iov, 1, &held) : 0;
    errno = entryErrno;
    return YMA13TLSFinish(ymA13RealSendto(fd, bytes, prefix ?: length, flags, address, addressLength), held);
}

static ssize_t YMA13TLSWritev(int fd, const struct iovec *vectors, int count) {
    int entryErrno = errno;
    os_unfair_lock *held = NULL;
    struct iovec local[YMA13TLSMaxIOV];
    size_t prefix = 0;
    if (atomic_load_explicit(&ymA13TCPSplitReady, memory_order_acquire) &&
        count > 0 && count <= YMA13TLSMaxIOV && YMA13TLSCopy(local, vectors, (size_t)count * sizeof(*local))) {
        prefix = YMA13TLSPrefix(fd, local, count, &held);
    }
    int limitedCount = prefix ? YMA13TLSLimitIOV(local, count, prefix) : count;
    errno = entryErrno;
    return YMA13TLSFinish(ymA13RealWritev(fd, prefix ? local : vectors, limitedCount), held);
}

static ssize_t YMA13TLSSendmsg(int fd, const struct msghdr *message, int flags) {
    int entryErrno = errno;
    os_unfair_lock *held = NULL;
    struct msghdr localMessage;
    struct iovec local[YMA13TLSMaxIOV];
    size_t prefix = 0;
    if (atomic_load_explicit(&ymA13TCPSplitReady, memory_order_acquire) &&
        YMA13TLSOrdinaryFlags(flags) && YMA13TLSCopy(&localMessage, message, sizeof(localMessage)) &&
        !localMessage.msg_name && !localMessage.msg_namelen &&
        !localMessage.msg_control && !localMessage.msg_controllen && !localMessage.msg_flags &&
        localMessage.msg_iovlen > 0 && localMessage.msg_iovlen <= YMA13TLSMaxIOV &&
        YMA13TLSCopy(local, localMessage.msg_iov, (size_t)localMessage.msg_iovlen * sizeof(*local))) {
        prefix = YMA13TLSPrefix(fd, local, localMessage.msg_iovlen, &held);
    }
    if (prefix) {
        localMessage.msg_iovlen = YMA13TLSLimitIOV(local, localMessage.msg_iovlen, prefix);
        localMessage.msg_iov = local;
    }
    errno = entryErrno;
    return YMA13TLSFinish(ymA13RealSendmsg(fd, prefix ? &localMessage : message, flags), held);
}

%group YMA13EnvoyQUICOff

%hook YTHotConfig
- (BOOL)iosPlayerClientSharedConfigHamplayerEnvoyMobileDisableQuic { return YES; }
%end

%hook YTHotConfigIosPlayerClientSharedConfigImpl
- (BOOL)hamplayerEnvoyMobileDisableQuic { return YES; }
%end

%end

%ctor {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    [defaults registerDefaults:@{A13EnvoyQUICOffEnabled: @NO, A13TCPClientHelloSplitEnabled: @NO}];
    NSBundle *bundle = NSBundle.mainBundle;
    if (![[bundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] isEqualToString:@"21.51.1"] ||
        ![[bundle objectForInfoDictionaryKey:@"CFBundleExecutable"] isEqualToString:@"YouTube"]) return;
    // Startup-only independent switches. No defaults observer or hot install.
    if ([defaults boolForKey:A13EnvoyQUICOffEnabled]) {
        %init(YMA13EnvoyQUICOff);
    }
    if (![defaults boolForKey:A13TCPClientHelloSplitEnabled]) return;
    // On release XNU, collection is always enabled; the writable switch exists
    // only on development kernels. Bypass those kernels even if currently ON.
    int statistics = 0;
    size_t statisticsSize = sizeof(statistics);
    errno = 0;
    if (sysctlbyname("net.statistics", &statistics, &statisticsSize, NULL, 0) == 0 || errno != ENOENT) return;
    ymA13RealSend = (void *)dlsym(RTLD_DEFAULT, "send");
    ymA13RealSendto = (void *)dlsym(RTLD_DEFAULT, "sendto");
    ymA13RealSendmsg = (void *)dlsym(RTLD_DEFAULT, "sendmsg");
    ymA13RealWrite = (void *)dlsym(RTLD_DEFAULT, "write");
    ymA13RealWritev = (void *)dlsym(RTLD_DEFAULT, "writev");
    if (!ymA13RealSend || !ymA13RealSendto || !ymA13RealSendmsg || !ymA13RealWrite || !ymA13RealWritev) return;
    const YMA13MainBinding bindings[] = {
        {"send", (void *)YMA13TLSSend, (void *)ymA13RealSend, true},
        {"sendto", (void *)YMA13TLSSendto, (void *)ymA13RealSendto, true},
        {"sendmsg", (void *)YMA13TLSSendmsg, (void *)ymA13RealSendmsg, true},
        {"write", (void *)YMA13TLSWrite, (void *)ymA13RealWrite, true},
        {"writev", (void *)YMA13TLSWritev, (void *)ymA13RealWritev, true}
    };
    if (YMA13RebindMain(bindings, sizeof(bindings) / sizeof(bindings[0])) == YMA13MainRebindOK) {
        atomic_store_explicit(&ymA13TCPSplitReady, true, memory_order_release);
    }
}
