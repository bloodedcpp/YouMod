#!/usr/bin/env python3
"""Test the actual splitter C wrappers against deterministic platform stubs.

Checks syscall contracts, not Darwin ABI, iOS hooking, packet boundaries, or
network effectiveness. Requires a C11 compiler; use --cc /path/to/zig or clang.
All generated files live in a temporary directory.
"""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from test_a13_main_rebinder import find_compiler


PLATFORM = r'''
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <errno.h>
#include <limits.h>
#ifndef SSIZE_MAX
#define SSIZE_MAX INTPTR_MAX
#endif
#ifdef _WIN32
typedef intptr_t ssize_t;
#else
#include <sys/types.h>
#endif
typedef unsigned int socklen_t;
typedef uintptr_t vm_size_t;
typedef uintptr_t vm_address_t;
typedef int os_unfair_lock;
#define OS_UNFAIR_LOCK_INIT 0
#define KERN_SUCCESS 0
#define SOL_SOCKET 0xffff
#define SO_TYPE 0x1008
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define AF_INET 2
#define AF_INET6 30
#define IPPROTO_TCP 6
#define TCP_CONNECTION_INFO 0x106
#define TCP_NODELAY 1
#define TCPS_ESTABLISHED 4
#define MSG_DONTWAIT 0x80
#define MSG_NOSIGNAL 0x80000
#define MSG_OOB 1
struct sockaddr { uint8_t sa_len, sa_family; char data[14]; };
struct sockaddr_storage { uint8_t ss_len, ss_family; char data[126]; };
struct sockaddr_in { uint8_t sin_len, sin_family; uint16_t sin_port; uint32_t address; char zero[8]; };
struct sockaddr_in6 { uint8_t sin6_len, sin6_family; uint16_t sin6_port; uint32_t flow; uint8_t address[16]; uint32_t scope; };
struct iovec { void *iov_base; size_t iov_len; };
struct msghdr { void *msg_name; socklen_t msg_namelen; struct iovec *msg_iov; int msg_iovlen; void *msg_control; socklen_t msg_controllen; int msg_flags; };
struct tcp_connection_info { uint8_t tcpi_state; uint32_t tcpi_snd_sbbytes; uint64_t tcpi_txbytes; uint64_t unused_tail; };
static struct tcp_connection_info fakeInfo;
static int fakeType, fakeFamily, fakePort, fakeProbeError;
static int fakeNoDelay, fakeNoDelayGetError, fakeNoDelaySetError;
static socklen_t fakeNoDelayLength = sizeof(int);
static unsigned noDelayGets, noDelaySets;
static socklen_t fakeInfoLength, fakePeerLength, fakeTypeLength;
static unsigned probes, copies, locksTaken, locksReleased;
static size_t maximumCopyLength;
static bool fakeBusy, fakeCopyFailure, fakeQueueAccepted;
static const void *fakeFaultAddress;
static uint16_t htons(uint16_t value) { return (uint16_t)((value << 8) | (value >> 8)); }
static unsigned mach_task_self(void) { return 0; }
static int vm_read_overwrite(unsigned task, vm_address_t source, vm_size_t length, vm_address_t destination, vm_size_t *copied) {
    (void)task; ++copies; errno = ENOTTY;
    if (length > maximumCopyLength) maximumCopyLength = length;
    if (fakeCopyFailure || (fakeFaultAddress && source == (uintptr_t)fakeFaultAddress)) { *copied = 0; return 1; }
    memcpy((void *)(uintptr_t)destination, (const void *)(uintptr_t)source, (size_t)length);
    *copied = length; return KERN_SUCCESS;
}
static bool os_unfair_lock_trylock(os_unfair_lock *lock) {
    errno = EBUSY; if (fakeBusy || *lock) return false; *lock = 1; ++locksTaken; return true;
}
static void os_unfair_lock_unlock(os_unfair_lock *lock) {
    if (!*lock) abort();
    *lock = 0; ++locksReleased; errno = ERANGE;
}
static int getsockopt(int fd, int level, int option, void *value, socklen_t *length) {
    (void)fd; ++probes; errno = ENOTTY; if (fakeProbeError) return -1;
    if (level == IPPROTO_TCP && option == TCP_NODELAY) {
        ++noDelayGets;
        if (fakeNoDelayGetError) { errno = fakeNoDelayGetError; return -1; }
        memcpy(value, &fakeNoDelay, sizeof(fakeNoDelay)); *length = fakeNoDelayLength; return 0;
    }
    if (level == SOL_SOCKET && option == SO_TYPE) { memcpy(value, &fakeType, sizeof(fakeType)); *length = fakeTypeLength; return 0; }
    if (level == IPPROTO_TCP && option == TCP_CONNECTION_INFO) { memcpy(value, &fakeInfo, sizeof(fakeInfo)); *length = fakeInfoLength; return 0; }
    abort();
}
static int setsockopt(int fd, int level, int option, const void *value, socklen_t length) {
    (void)fd; ++noDelaySets; errno = ENOTTY;
    if (level != IPPROTO_TCP || option != TCP_NODELAY || length != sizeof(int)) abort();
    if (fakeNoDelaySetError) { errno = fakeNoDelaySetError; return -1; }
    memcpy(&fakeNoDelay, value, sizeof(fakeNoDelay)); return 0;
}
static int getpeername(int fd, struct sockaddr *peer, socklen_t *length) {
    (void)fd; ++probes; errno = ENOTTY; if (fakeProbeError) return -1;
    memset(peer, 0, *length); peer->sa_family = (uint8_t)fakeFamily;
    if (fakeFamily == AF_INET) { ((struct sockaddr_in *)peer)->sin_port = htons((uint16_t)fakePort); *length = sizeof(struct sockaddr_in); }
    else if (fakeFamily == AF_INET6) { ((struct sockaddr_in6 *)peer)->sin6_port = htons((uint16_t)fakePort); *length = sizeof(struct sockaddr_in6); }
    if (fakePeerLength) *length = fakePeerLength;
    return 0;
}
'''

TCP_MODE_PLATFORM = r'''
/* Record-mode helpers are linked into the same wrapper source, but these
 * regression tests explicitly select TCP mode. An unavailable descriptor
 * guard must not change that mode's existing short-write contracts. Keep
 * these stubs separate from PLATFORM, shared by the record-mode test suite. */
#define F_GETFL 3
#define O_NONBLOCK 4
#define EV_DISABLE 8
static int fcntl(int fd, int command, ...) {
    (void)fd; (void)command; errno = EBADF; return -1;
}
static void os_unfair_lock_lock(os_unfair_lock *lock) {
    if (*lock) abort();
    *lock = 1; ++locksTaken;
}
static bool YMA13TLSFDGuardInitialize(void) { return false; }
static bool YMA13TLSFDGuardRegister(int fd) { (void)fd; return false; }
static bool YMA13TLSFDGuardValidate(int fd) { (void)fd; return false; }
static int YMA13TLSFDGuardChange(int fd, uint16_t flags) {
    (void)fd; (void)flags; return EIO;
}
static bool YMA13TLSFDGuardRelease(int fd) { (void)fd; return false; }
'''

HARNESS = r'''
enum { REAL_SEND, REAL_WRITE, REAL_SENDTO, REAL_WRITEV, REAL_SENDMSG };
static unsigned realCalls;
static int realKind, realFD, realFlags, realEntryErrno, realErrno;
static ssize_t realResult;
static size_t realLength;
static const void *realPointer, *realAddress;
static socklen_t realAddressLength;
static int realCount;
static bool capturePayload;
static uint8_t captured[40000];
static ssize_t finishReal(int kind, int fd, size_t length) {
    ssize_t result;
    ++realCalls; realKind = kind; realFD = fd; realLength = length; realEntryErrno = errno;
    result = realResult == -2 ? (ssize_t)length : realResult;
    if (result > 0) {
        CHECK((size_t)result <= length);
        if (fakeQueueAccepted) fakeInfo.tcpi_snd_sbbytes += (uint32_t)result;
        else fakeInfo.tcpi_txbytes += (uint64_t)result;
    }
    errno = realErrno; return result;
}
static void capture(const struct iovec *iov, int count) {
    size_t offset = 0;
    if (!capturePayload) return;
    for (int i = 0; i < count; ++i) {
        CHECK(iov[i].iov_len <= sizeof(captured) - offset);
        if (iov[i].iov_len) memcpy(captured + offset, iov[i].iov_base, iov[i].iov_len);
        offset += iov[i].iov_len;
    }
}
static size_t vectorsLength(const struct iovec *iov, int count) {
    size_t total = 0; if (!capturePayload) return 0;
    for (int i = 0; i < count; ++i) total += iov[i].iov_len;
    return total;
}
static ssize_t mockSend(int fd, const void *bytes, size_t length, int flags) {
    struct iovec iov = {(void *)bytes, length};
    realPointer = bytes; realFlags = flags; capture(&iov, 1); return finishReal(REAL_SEND, fd, length);
}
static ssize_t mockWrite(int fd, const void *bytes, size_t length) {
    struct iovec iov = {(void *)bytes, length};
    realPointer = bytes; capture(&iov, 1); return finishReal(REAL_WRITE, fd, length);
}
static ssize_t mockSendto(int fd, const void *bytes, size_t length, int flags, const struct sockaddr *address, socklen_t addressLength) {
    struct iovec iov = {(void *)bytes, length};
    realPointer = bytes; realFlags = flags; realAddress = address; realAddressLength = addressLength;
    capture(&iov, 1); return finishReal(REAL_SENDTO, fd, length);
}
static ssize_t mockWritev(int fd, const struct iovec *iov, int count) {
    realPointer = iov; realCount = count; capture(iov, count); return finishReal(REAL_WRITEV, fd, vectorsLength(iov, count));
}
static ssize_t mockSendmsg(int fd, const struct msghdr *message, int flags) {
    realPointer = message; realFlags = flags;
    if (!capturePayload) return finishReal(REAL_SENDMSG, fd, 0);
    realCount = message->msg_iovlen; realAddress = message->msg_name; realAddressLength = message->msg_namelen;
    capture(message->msg_iov, message->msg_iovlen);
    return finishReal(REAL_SENDMSG, fd, vectorsLength(message->msg_iov, message->msg_iovlen));
}
static void reset(void) {
    CHECK(locksTaken == locksReleased);
    memset(ymA13TLSHelloHistory, 0, sizeof(ymA13TLSHelloHistory));
    ymA13TLSHelloHistoryNext = ymA13TLSHelloHistorySize = 0;
    memset(ymA13TLSLocks, 0, sizeof(ymA13TLSLocks));
    memset(&fakeInfo, 0, sizeof(fakeInfo)); fakeInfo.tcpi_state = TCPS_ESTABLISHED;
    fakeType = SOCK_STREAM; fakeFamily = AF_INET; fakePort = 443; fakeProbeError = 0;
    fakeTypeLength = sizeof(fakeType); fakePeerLength = 0; fakeInfoLength = sizeof(fakeInfo);
    fakeNoDelay = fakeNoDelayGetError = fakeNoDelaySetError = 0;
    fakeNoDelayLength = sizeof(fakeNoDelay); noDelayGets = noDelaySets = 0;
    fakeBusy = false; fakeCopyFailure = false; fakeQueueAccepted = false; fakeFaultAddress = NULL;
    probes = copies = realCalls = 0; realCount = realFlags = realKind = -1;
    realResult = -2; realErrno = 117; capturePayload = true; realPointer = realAddress = NULL;
    memset(captured, 0, sizeof(captured));
    for (size_t i = 0; i < YMA13TLSCounterCount; ++i) atomic_store(&ymA13TLSCounters[i], 0);
    atomic_store(&ymA13TCPSplitReady, true); atomic_store(&ymA13TLSMode, 1); errno = EDOM;
}
static void oneCall(ssize_t result, ssize_t expected, size_t requested) {
    CHECK(result == expected); CHECK(realCalls == 1); CHECK(realLength == requested);
    CHECK(realEntryErrno == EDOM); CHECK(errno == realErrno); CHECK(locksTaken == locksReleased);
}
static void expectUnchanged(Hello *hello) {
    size_t length = hello->length;
    oneCall(YMA13TLSSend(7, hello->bytes, length, 0), (ssize_t)length, length);
    CHECK(realPointer == hello->bytes); CHECK(memcmp(captured, hello->bytes, length) == 0);
}
static ssize_t ordinaryCall(int kind, Hello *hello) {
    struct iovec iov[2] = {{hello->bytes, 3}, {hello->bytes + 3, hello->length - 3}};
    struct msghdr message = {0}; message.msg_iov = iov; message.msg_iovlen = 2;
    switch (kind) {
        case REAL_SEND: return YMA13TLSSend(7, hello->bytes, hello->length, 0);
        case REAL_WRITE: return YMA13TLSWrite(7, hello->bytes, hello->length);
        case REAL_SENDTO: return YMA13TLSSendto(7, hello->bytes, hello->length, 0, NULL, 0);
        case REAL_WRITEV: return YMA13TLSWritev(7, iov, 2);
        case REAL_SENDMSG: return YMA13TLSSendmsg(7, &message, 0);
    }
    abort();
}
static void checkHelloObservation(Hello *hello, int kind, ssize_t result, int error) {
    YMA13TLSHelloObservation entries[YMA13TLSHelloHistoryCount];
    YMA13TLSClientHelloInfo parsed;
    int savedErrno = errno;
    CHECK(YMA13TLSHelloSnapshot(entries) == 1 && errno == savedErrno);
    CHECK(YMA13TLSParseClientHello(hello->bytes, hello->length, &parsed));
    CHECK(strlen(entries[0].hostname) == parsed.serverNameLength);
    CHECK(memcmp(entries[0].hostname, hello->bytes + parsed.serverNameOffset, parsed.serverNameLength) == 0);
    CHECK(entries[0].splitInName == parsed.splitOffset - parsed.serverNameOffset);
    CHECK(entries[0].firstResult == result && entries[0].firstErrno == error);
    CHECK(entries[0].callKind == kind && entries[0].mode == YMA13TLSModeTCPSplit);
    CHECK(locksTaken == locksReleased);
}
int main(void) {
    Hello hello = makeHello("r1---sn-123.googlevideo.com", true), before = hello;
    YMA13TLSClientHelloInfo parsed;
    CHECK(YMA13TLSParseClientHello(hello.bytes, hello.length, &parsed));
    size_t split = parsed.splitOffset;
    struct iovec iov[5], saved[5];
    struct msghdr message = {0}, savedMessage;
    struct sockaddr address = {0};
    unsigned long startChecks = checks;
    ymA13RealSend = mockSend; ymA13RealWrite = mockWrite; ymA13RealSendto = mockSendto;
    ymA13RealWritev = mockWritev; ymA13RealSendmsg = mockSendmsg;

    reset(); oneCall(YMA13TLSSend(7, hello.bytes, hello.length, MSG_DONTWAIT | MSG_NOSIGNAL), (ssize_t)split, split);
    CHECK(realKind == REAL_SEND && realFD == 7 && realPointer == hello.bytes);
    CHECK(realFlags == (MSG_DONTWAIT | MSG_NOSIGNAL)); CHECK(memcmp(captured, hello.bytes, split) == 0);
    CHECK(memcmp(&hello, &before, sizeof(hello)) == 0);
    CHECK(noDelayGets == 1 && noDelaySets == 1 && fakeNoDelay == 1);
    CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 1);
    CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountTCP]) == 1);
    CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountRecord]) == 0);
    reset(); oneCall(YMA13TLSWrite(7, hello.bytes, hello.length), (ssize_t)split, split); CHECK(realKind == REAL_WRITE);
    reset(); oneCall(YMA13TLSSendto(7, hello.bytes, hello.length, MSG_DONTWAIT, NULL, 0), (ssize_t)split, split);
    CHECK(realKind == REAL_SENDTO && realFlags == MSG_DONTWAIT && !realAddress && !realAddressLength);

    /* The SNI split can land within any input vector; caller metadata is immutable. */
    for (size_t boundary = 0; boundary <= hello.length; ++boundary) {
        iov[0] = (struct iovec){NULL, 0}; iov[1] = (struct iovec){hello.bytes, boundary};
        iov[2] = (struct iovec){NULL, 0}; iov[3] = (struct iovec){hello.bytes + boundary, hello.length - boundary};
        iov[4] = (struct iovec){NULL, 0}; memcpy(saved, iov, sizeof(iov));
        reset(); oneCall(YMA13TLSWritev(7, iov, 5), (ssize_t)split, split);
        CHECK(realKind == REAL_WRITEV); CHECK(memcmp(captured, hello.bytes, split) == 0); CHECK(memcmp(saved, iov, sizeof(iov)) == 0);
        message = (struct msghdr){0}; message.msg_iov = iov; message.msg_iovlen = 5; savedMessage = message;
        reset(); oneCall(YMA13TLSSendmsg(7, &message, MSG_DONTWAIT), (ssize_t)split, split);
        CHECK(realKind == REAL_SENDMSG && realFlags == MSG_DONTWAIT); CHECK(memcmp(captured, hello.bytes, split) == 0);
        CHECK(memcmp(&message, &savedMessage, sizeof(message)) == 0); CHECK(memcmp(saved, iov, sizeof(iov)) == 0);
    }
    /* Return exactly what the original syscall accepted, including before SNI. */
    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        for (ssize_t accepted = 0; accepted <= (ssize_t)split; ++accepted) {
            reset(); realResult = accepted; oneCall(ordinaryCall(kind, &hello), accepted, split); CHECK(realKind == kind);
        }
    }
    {
        const int errors[] = {EAGAIN, EINTR, EPIPE, EBADF, EFAULT};
        for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
            for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
                reset(); realResult = -1; realErrno = errors[i];
                oneCall(ordinaryCall(kind, &hello), -1, split); CHECK(realKind == kind);
                CHECK(!fakeInfo.tcpi_txbytes && !fakeInfo.tcpi_snd_sbbytes);
                CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 0);
                CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountSendErrors]) ==
                      (uint64_t)(errors[i] != EAGAIN && errors[i] != EINTR));
                realCalls = 0; realResult = -2; errno = EDOM;
                oneCall(ordinaryCall(kind, &hello), (ssize_t)split, split);
            }
        }
    }
    /* Accepted bytes either remain queued or are permanently counted after ACK. */
    for (int queued = 0; queued <= 1; ++queued) {
        reset(); fakeQueueAccepted = queued != 0;
        oneCall(YMA13TLSSend(7, hello.bytes, hello.length, 0), (ssize_t)split, split);
        realCalls = 0; errno = EDOM; expectUnchanged(&hello); /* Complete HRR-style CH on same socket. */
        realCalls = 0; errno = EDOM;
        oneCall(YMA13TLSSend(7, hello.bytes + split, hello.length - split, 0), (ssize_t)(hello.length - split), hello.length - split);
        reset(); /* Same numeric fd, replacement kernel socket with fresh counters. */
        oneCall(YMA13TLSSend(7, hello.bytes, hello.length, 0), (ssize_t)split, split);
    }

    reset(); atomic_store(&ymA13TCPSplitReady, false); expectUnchanged(&hello); CHECK(!probes && !copies);
    for (int kind = REAL_WRITE; kind <= REAL_SENDMSG; ++kind) {
        reset(); atomic_store(&ymA13TCPSplitReady, false);
        oneCall(ordinaryCall(kind, &hello), (ssize_t)hello.length, hello.length); CHECK(realKind == kind && !probes && !copies);
    }
    reset(); fakeType = SOCK_DGRAM; expectUnchanged(&hello);
    reset(); fakeFamily = AF_INET6; oneCall(YMA13TLSSend(7, hello.bytes, hello.length, 0), (ssize_t)split, split);
    reset(); fakePort = 80; expectUnchanged(&hello);
    reset(); fakeFamily = 1; expectUnchanged(&hello);
    reset(); fakePeerLength = 3; expectUnchanged(&hello);
    reset(); fakeTypeLength = 1; expectUnchanged(&hello);
    reset(); fakeInfoLength = offsetof(struct tcp_connection_info, tcpi_txbytes); expectUnchanged(&hello);
    reset(); fakeInfoLength = offsetof(struct tcp_connection_info, tcpi_txbytes) + sizeof(fakeInfo.tcpi_txbytes);
    oneCall(YMA13TLSSend(7, hello.bytes, hello.length, 0), (ssize_t)split, split);
    reset(); fakeProbeError = 1; expectUnchanged(&hello);
    reset(); fakeInfo.tcpi_state = 2; expectUnchanged(&hello);
    reset(); fakeInfo.tcpi_txbytes = UINT64_MAX; expectUnchanged(&hello);
    reset(); fakeInfo.tcpi_snd_sbbytes = 1; expectUnchanged(&hello);
    reset(); fakeBusy = true; expectUnchanged(&hello); CHECK(!probes);
    reset(); fakeCopyFailure = true; expectUnchanged(&hello); CHECK(!probes);
    reset(); oneCall(YMA13TLSSend(7, hello.bytes, hello.length, MSG_OOB), (ssize_t)hello.length, hello.length); CHECK(realFlags == MSG_OOB && !probes && !copies);
    reset(); oneCall(YMA13TLSSendto(7, hello.bytes, hello.length, 0, &address, sizeof(address)), (ssize_t)hello.length, hello.length); CHECK(realAddress == &address && realAddressLength == sizeof(address) && !copies);
    reset(); oneCall(YMA13TLSSendto(7, hello.bytes, hello.length, 0, NULL, 3), (ssize_t)hello.length, hello.length); CHECK(realAddressLength == 3 && !copies);

    iov[0] = (struct iovec){hello.bytes, hello.length};
    for (int variant = 0; variant < 6; ++variant) {
        message = (struct msghdr){0}; message.msg_iov = iov; message.msg_iovlen = 1;
        switch (variant) {
            case 0: message.msg_name = &address; break; case 1: message.msg_namelen = 1; break;
            case 2: message.msg_control = &address; break; case 3: message.msg_controllen = 1; break;
            case 4: message.msg_flags = 1; break; case 5: message.msg_iovlen = 0; break;
        }
        reset(); oneCall(YMA13TLSSendmsg(7, &message, 0), variant == 5 ? 0 : (ssize_t)hello.length, variant == 5 ? 0 : hello.length);
        CHECK(realPointer == &message && !probes);
    }
    /* Bad user pointers must reach the real syscall, which owns EFAULT. */
    reset(); fakeFaultAddress = (void *)(uintptr_t)1; capturePayload = false; realResult = -1; realErrno = EFAULT;
    oneCall(YMA13TLSWritev(7, fakeFaultAddress, 2), -1, 0); CHECK(realPointer == fakeFaultAddress && realCount == 2);
    reset(); fakeFaultAddress = (void *)(uintptr_t)1; capturePayload = false; realResult = -1; realErrno = EFAULT;
    oneCall(YMA13TLSSendmsg(7, fakeFaultAddress, 0), -1, 0); CHECK(realPointer == fakeFaultAddress);
    reset(); fakeFaultAddress = (void *)(uintptr_t)1; capturePayload = false; realResult = -1; realErrno = EFAULT;
    oneCall(YMA13TLSWrite(7, fakeFaultAddress, hello.length), -1, hello.length); CHECK(realPointer == fakeFaultAddress);
    reset(); capturePayload = false; realResult = -1; realErrno = EINVAL;
    oneCall(YMA13TLSWritev(7, iov, 65), -1, 0); CHECK(realPointer == iov && realCount == 65 && !copies);
    reset(); capturePayload = false; realResult = -1; realErrno = EINVAL;
    oneCall(YMA13TLSWritev(7, iov, -1), -1, 0); CHECK(realCount == -1 && !copies);
    reset(); iov[0].iov_len = SIZE_MAX; capturePayload = false; realResult = -1; realErrno = EINVAL;
    oneCall(YMA13TLSWritev(7, iov, 1), -1, 0); CHECK(realPointer == iov && realCount == 1 && !probes);
    reset(); hello = makeHello("accounts.google.com", true); expectUnchanged(&hello); CHECK(!probes);
    reset(); hello = before; hello.bytes[0] = 0x17; expectUnchanged(&hello); CHECK(!probes);
    reset(); hello = before; --hello.length; expectUnchanged(&hello); CHECK(!probes);

    /* NODELAY is enabled only after an eligible non-API ClientHello. A failed
     * read/set cannot turn a bypass into a transformed write or leak errno. */
    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        hello = before;
        reset(); fakeNoDelay = 1;
        oneCall(ordinaryCall(kind, &hello), (ssize_t)split, split);
        CHECK(noDelayGets == 1 && noDelaySets == 0 && fakeNoDelay == 1);
        reset(); fakeNoDelayGetError = ENOPROTOOPT;
        oneCall(ordinaryCall(kind, &hello), (ssize_t)hello.length, hello.length);
        CHECK(noDelayGets == 1 && noDelaySets == 0);
        CHECK(memcmp(captured, hello.bytes, hello.length) == 0);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountNoDelayFailed]) == 1);
        reset(); fakeNoDelaySetError = EACCES;
        oneCall(ordinaryCall(kind, &hello), (ssize_t)hello.length, hello.length);
        CHECK(noDelayGets == 1 && noDelaySets == 1 && fakeNoDelay == 0);
        CHECK(memcmp(captured, hello.bytes, hello.length) == 0);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountNoDelayFailed]) == 1);
        reset(); fakeNoDelayLength = 1;
        oneCall(ordinaryCall(kind, &hello), (ssize_t)hello.length, hello.length);
        CHECK(noDelayGets == 1 && noDelaySets == 0);
        reset(); atomic_store(&ymA13TLSMode, YMA13TLSModeOff);
        oneCall(ordinaryCall(kind, &hello), (ssize_t)hello.length, hello.length);
        CHECK(noDelayGets == 0 && noDelaySets == 0);
    }
    /* The exact API hostname uses the light policy: a short write without any
     * socket-option mutation. Its subdomains and unrelated Google APIs bypass. */
    hello = makeHello("youtubei.googleapis.com", true);
    CHECK(YMA13TLSParseClientHello(hello.bytes, hello.length, &parsed));
    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        reset();
        oneCall(ordinaryCall(kind, &hello), (ssize_t)parsed.splitOffset, parsed.splitOffset);
        CHECK(noDelayGets == 0 && noDelaySets == 0);
    }
    reset(); hello = makeHello("x.youtubei.googleapis.com", true); expectUnchanged(&hello);
    CHECK(noDelayGets == 0 && noDelaySets == 0);
    reset(); hello = makeHello("other.googleapis.com", true); expectUnchanged(&hello);
    CHECK(noDelayGets == 0 && noDelaySets == 0);

    /* Status counters describe ClientHello decisions, rather than counting
     * every established TLS application-data write as a skipped hello. */
    reset(); hello = before; addExtension(&hello, 0x1234, NULL, 0); finishHello(&hello);
    expectUnchanged(&hello);
    CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountUnknownExtension]) == 1);
    CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 0);
    reset(); hello = before; --hello.length; expectUnchanged(&hello);
    CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountPartial]) == 1);
    reset(); hello = makeHello("accounts.google.com", true); expectUnchanged(&hello);
    CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountNotAllowlisted]) == 1);
    reset(); hello = before; fakeInfo.tcpi_txbytes = 1; expectUnchanged(&hello);
    CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountNonFresh]) == 1);
    reset(); hello = before; hello.bytes[0] = 0x17; expectUnchanged(&hello);
    for (size_t i = 0; i < YMA13TLSCounterCount; ++i) CHECK(atomic_load(&ymA13TLSCounters[i]) == 0);

    /* Diagnostics observe the same syscall contract without leaking stale
     * errno on success, or adding rows for the unsplit remainder/bypass. */
    hello = before;
    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        reset(); realResult = 2;
        oneCall(ordinaryCall(kind, &hello), 2, split);
        checkHelloObservation(&hello, kind, 2, 0);
        realCalls = 0; realResult = -2; errno = EDOM;
        expectUnchanged(&hello);
        checkHelloObservation(&hello, kind, 2, 0);
        const int errors[] = {EAGAIN, EINTR, EPIPE};
        for (size_t e = 0; e < sizeof(errors) / sizeof(errors[0]); ++e) {
            reset(); realResult = -1; realErrno = errors[e];
            oneCall(ordinaryCall(kind, &hello), -1, split);
            checkHelloObservation(&hello, kind, -1, errors[e]);
        }
        reset(); realResult = 0;
        oneCall(ordinaryCall(kind, &hello), 0, split);
        checkHelloObservation(&hello, kind, 0, 0);
    }
    reset();
    for (int i = 0; i < 5; ++i) {
        char host[64]; snprintf(host, sizeof(host), "r%d---sn-long-prefix.googlevideo.com", i);
        hello = makeHello(host, true);
        CHECK(YMA13TLSParseClientHello(hello.bytes, hello.length, &parsed));
        fakeInfo.tcpi_txbytes = fakeInfo.tcpi_snd_sbbytes = 0;
        realCalls = 0; errno = EDOM;
        oneCall(ordinaryCall(REAL_SEND, &hello), (ssize_t)parsed.splitOffset, parsed.splitOffset);
    }
    YMA13TLSHelloObservation recent[YMA13TLSHelloHistoryCount];
    CHECK(YMA13TLSHelloSnapshot(recent) == 4 && errno == realErrno);
    for (int i = 0; i < 4; ++i) {
        char host[64]; snprintf(host, sizeof(host), "r%d---sn-long-prefix.googlevideo.com", i + 1);
        CHECK(strcmp(recent[i].hostname, host) == 0);
        CHECK(recent[i].splitInName == strlen(host) - strlen("googlevideo.com") + 6);
    }
    for (int variant = 0; variant < 4; ++variant) {
        reset(); hello = before;
        if (variant == 0) atomic_store(&ymA13TLSMode, YMA13TLSModeOff);
        if (variant == 1) hello = makeHello("accounts.google.com", true);
        if (variant == 2) hello.bytes[0] = 0x17;
        if (variant == 3) fakeInfo.tcpi_txbytes = 1;
        expectUnchanged(&hello);
        CHECK(YMA13TLSHelloSnapshot(recent) == 0 && errno == realErrno);
    }
    puts("PASS bounded SNI history, hostname-relative offsets, first syscall results/errno and bypass");
    printf("TLS splitter syscall contracts: %lu checks passed (platform stubs only)\n", checks - startChecks);
    return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', help='C compiler executable (clang, gcc, cc, or zig)')
    args = parser.parse_args()
    compiler = find_compiler(args.cc)
    root = Path(__file__).resolve().parent.parent
    source = (root / 'Files/A13TLSSplitter.x').read_text(encoding='utf-8')
    start = source.index('// One legal short stream write')
    end = source.index('%group YMA13EnvoyQUICOff', start)
    wrappers = source[start:end]
    fixture = (root / 'tools/test_a13_tls_client_hello.c').as_posix()
    header = (root / 'Files/Headers/YMA13TLSRecordPlan.h').as_posix()
    diagnostics = (root / 'Files/Headers/YMA13TLSDiagnostics.h').as_posix()
    translation_unit = '#define _CRT_SECURE_NO_WARNINGS 1\n' + PLATFORM + TCP_MODE_PLATFORM
    translation_unit += '\n#include "' + diagnostics + '"\n#include "' + header + '"\n'
    translation_unit += wrappers + '\n#define main parser_fixture_main\n#include "' + fixture + '"\n#undef main\n' + HARNESS
    command = [compiler] + (['cc'] if Path(compiler).stem.lower() == 'zig' else [])
    with tempfile.TemporaryDirectory(prefix='youmod-tls-contract-') as directory:
        directory = Path(directory)
        c_file = directory / 'splitter_contract.c'
        executable = directory / ('splitter_contract.exe' if os.name == 'nt' else 'splitter_contract')
        c_file.write_text(translation_unit, encoding='utf-8')
        subprocess.run(command + ['-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function', str(c_file), '-o', str(executable)], check=True)
        subprocess.run([str(executable)], check=True)


if __name__ == '__main__':
    main()
