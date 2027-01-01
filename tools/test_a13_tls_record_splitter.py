#!/usr/bin/env python3
"""Exercise record-mode wrappers and retry byte accounting with syscall stubs.

The real parser/record encoder and wrapper source are compiled together. These
tests verify byte streams and syscall contracts, not device hooking or routing.
"""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from test_a13_main_rebinder import find_compiler
from test_a13_tls_splitter import PLATFORM


ROOT = Path(__file__).resolve().parents[1]

EXTRA_PLATFORM = r'''
#ifndef SSIZE_MAX
#define SSIZE_MAX INTPTR_MAX
#endif
#define F_GETFL 3
#define O_NONBLOCK 4
#define EV_DISABLE 8
static int fakeFDFlags = O_NONBLOCK;
static int fakeGuardFail;
static bool guarded[256];
static int fcntl(int fd, int command, ...) {
    (void)fd; (void)command; return fakeFDFlags;
}
static void os_unfair_lock_lock(os_unfair_lock *lock) {
    if (*lock) abort();
    *lock = 1; ++locksTaken;
}
static bool YMA13TLSFDGuardInitialize(void) { return true; }
static bool YMA13TLSFDGuardRegister(int fd) {
    if (fakeGuardFail || fd < 0 || fd >= 256) return false;
    guarded[fd] = true; return true;
}
static bool YMA13TLSFDGuardValidate(int fd) {
    return !fakeGuardFail && fd >= 0 && fd < 256 && guarded[fd];
}
static int YMA13TLSFDGuardChange(int fd, uint16_t flags) {
    (void)flags;
    if (fakeGuardFail) return EIO;
    return fd >= 0 && fd < 256 && guarded[fd] ? 0 : ENOENT;
}
static bool YMA13TLSFDGuardRelease(int fd) {
    if (fd >= 0 && fd < 256) guarded[fd] = false;
    return true;
}
'''

HARNESS = r'''
enum { REAL_SEND, REAL_WRITE, REAL_SENDTO, REAL_WRITEV, REAL_SENDMSG };
typedef struct { ssize_t result; int error; } Step;
static Step script[32];
static size_t scriptLength, scriptOffset, acceptedLength;
static uint8_t accepted[50000];
static size_t requestedLength;
static size_t firstRequestedLength;
static unsigned realCalls;
static int realKind, realFlags, firstEntryErrno;

static ssize_t realWrite(int kind, int fd, const struct iovec *iov, int count, int flags) {
    (void)fd;
    size_t requested = 0;
    for (int i = 0; i < count; ++i) requested += iov[i].iov_len;
    if (!realCalls) { firstRequestedLength = requested; firstEntryErrno = errno; }
    ++realCalls; realKind = kind; realFlags = flags; requestedLength = requested;
    Step step = scriptOffset < scriptLength ? script[scriptOffset++] : (Step){-2, EDOM};
    ssize_t result = step.result == -2 ? (ssize_t)requested : step.result;
    if (result > 0) {
        CHECK((size_t)result <= requested);
        size_t remaining = (size_t)result;
        for (int i = 0; i < count && remaining; ++i) {
            size_t amount = iov[i].iov_len < remaining ? iov[i].iov_len : remaining;
            CHECK(amount <= sizeof(accepted) - acceptedLength);
            if (amount) memcpy(accepted + acceptedLength, iov[i].iov_base, amount);
            acceptedLength += amount; remaining -= amount;
        }
        fakeInfo.tcpi_txbytes += (uint64_t)result;
    }
    errno = step.error; return result;
}
static ssize_t mockSend(int fd, const void *bytes, size_t length, int flags) {
    struct iovec iov = {(void *)bytes, length};
    return realWrite(REAL_SEND, fd, &iov, 1, flags);
}
static ssize_t mockWrite(int fd, const void *bytes, size_t length) {
    struct iovec iov = {(void *)bytes, length};
    return realWrite(REAL_WRITE, fd, &iov, 1, 0);
}
static ssize_t mockSendto(int fd, const void *bytes, size_t length, int flags,
                        const struct sockaddr *address, socklen_t addressLength) {
    (void)address; (void)addressLength;
    struct iovec iov = {(void *)bytes, length};
    return realWrite(REAL_SENDTO, fd, &iov, 1, flags);
}
static ssize_t mockWritev(int fd, const struct iovec *iov, int count) {
    return realWrite(REAL_WRITEV, fd, iov, count, 0);
}
static ssize_t mockSendmsg(int fd, const struct msghdr *message, int flags) {
    return realWrite(REAL_SENDMSG, fd, message->msg_iov, message->msg_iovlen, flags);
}
static int mockClose(int fd) { guarded[fd] = false; errno = EDOM; return 0; }

static ssize_t callKind(int kind, int fd, const void *bytes, size_t length) {
    struct iovec iov[4] = {{NULL, 0}, {(void *)bytes, length / 2}, {NULL, 0},
                          {(void *)((uintptr_t)bytes + length / 2), length - length / 2}};
    struct msghdr message = {0}; message.msg_iov = iov; message.msg_iovlen = 4;
    switch (kind) {
        case REAL_SEND: return YMA13TLSSend(fd, bytes, length, MSG_DONTWAIT);
        case REAL_WRITE: return YMA13TLSWrite(fd, bytes, length);
        case REAL_SENDTO: return YMA13TLSSendto(fd, bytes, length, MSG_DONTWAIT, NULL, 0);
        case REAL_WRITEV: return YMA13TLSWritev(fd, iov, 4);
        default: return YMA13TLSSendmsg(fd, &message, MSG_DONTWAIT);
    }
}
static void resetRecord(void) {
    /* Close all table candidates through the actual cleanup wrapper. */
    for (int fd = 0; fd < 64; ++fd) YMA13TLSCloseNoCancel(fd);
    CHECK(locksTaken == locksReleased);
    memset(ymA13TLSHelloHistory, 0, sizeof(ymA13TLSHelloHistory));
    ymA13TLSHelloHistoryNext = ymA13TLSHelloHistorySize = 0;
    memset(guarded, 0, sizeof(guarded));
    memset(&fakeInfo, 0, sizeof(fakeInfo)); fakeInfo.tcpi_state = TCPS_ESTABLISHED;
    fakeType = SOCK_STREAM; fakeFamily = AF_INET; fakePort = 443; fakeProbeError = 0;
    fakeTypeLength = sizeof(fakeType); fakePeerLength = 0; fakeInfoLength = sizeof(fakeInfo);
    fakeNoDelay = fakeNoDelayGetError = fakeNoDelaySetError = 0;
    fakeNoDelayLength = sizeof(fakeNoDelay); noDelayGets = noDelaySets = 0;
    fakeBusy = fakeCopyFailure = fakeQueueAccepted = false; fakeFaultAddress = NULL;
    fakeFDFlags = O_NONBLOCK; fakeGuardFail = 0;
    scriptLength = scriptOffset = acceptedLength = requestedLength = firstRequestedLength = realCalls = 0;
    firstEntryErrno = 0;
    memset(script, 0, sizeof(script)); memset(accepted, 0, sizeof(accepted));
    for (size_t i = 0; i < YMA13TLSCounterCount; ++i) atomic_store(&ymA13TLSCounters[i], 0);
    atomic_store(&ymA13TCPSplitReady, true); atomic_store(&ymA13TLSMode, 2);
    errno = EDOM;
}
static void queueStep(ssize_t result, int error) {
    CHECK(scriptLength < sizeof(script) / sizeof(script[0]));
    script[scriptLength++] = (Step){result, error};
}
static void finishRecord(int kind, Hello *hello, size_t consumed, const uint8_t *wire,
                         size_t wireLength) {
    for (unsigned attempts = 0; consumed < hello->length && attempts < 64; ++attempts) {
        ssize_t result = callKind(kind, 7, hello->bytes + consumed, hello->length - consumed);
        CHECK(result > 0 && (size_t)result <= hello->length - consumed);
        consumed += (size_t)result;
    }
    CHECK(consumed == hello->length);
    CHECK(acceptedLength == wireLength && memcmp(accepted, wire, wireLength) == 0);
    CHECK(locksTaken == locksReleased);
}
static void pendingCleared(void) {
    for (size_t i = 0; i < YMA13TLSRecordSlots; ++i) {
        CHECK(atomic_load(&ymA13TLSPending[i].descriptorPlusOne) == 0);
        CHECK(ymA13TLSPending[i].sourceAccepted == 0 && ymA13TLSPending[i].wireAccepted == 0);
        for (size_t j = 0; j < sizeof(ymA13TLSPending[i].source); ++j)
            CHECK(ymA13TLSPending[i].source[j] == 0);
        for (size_t j = 0; j < sizeof(ymA13TLSPending[i].wire); ++j)
            CHECK(ymA13TLSPending[i].wire[j] == 0);
    }
}
int main(void) {
    ymA13RealSend = mockSend; ymA13RealWrite = mockWrite; ymA13RealSendto = mockSendto;
    ymA13RealWritev = mockWritev; ymA13RealSendmsg = mockSendmsg;
    ymA13RealCloseNoCancel = mockClose;
    Hello hello = makeHello("r1---sn-test.googlevideo.com", true);
    uint8_t wire[20005]; YMA13TLSRecordPlan plan;
    CHECK(YMA13TLSBuildRecordPlan(hello.bytes, hello.length, wire, sizeof(wire), &plan));

    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        resetRecord(); ssize_t result = callKind(kind, 7, hello.bytes, hello.length);
        CHECK(result == (ssize_t)hello.length && realKind == kind);
        CHECK(acceptedLength == plan.wireLength && memcmp(accepted, wire, acceptedLength) == 0);
        CHECK(noDelayGets == 0 && noDelaySets == 0 && firstEntryErrno == EDOM);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 1);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountRecord]) == 1);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountTCP]) == 0);
        unsigned calls = realCalls;
        unsigned completedLocks = locksTaken;
        maximumCopyLength = 0;
        CHECK(callKind(kind, 7, hello.bytes, hello.length) == (ssize_t)hello.length);
        CHECK(realCalls == calls + 1 && requestedLength == hello.length);
        CHECK(memcmp(accepted + plan.wireLength, hello.bytes, hello.length) == 0);
        CHECK(locksTaken == completedLocks);
        CHECK(maximumCopyLength <= 4 * sizeof(struct iovec) && maximumCopyLength < hello.length);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountNonFresh]) == 1);
        pendingCleared();
        calls = realCalls; size_t beforeLength = acceptedLength;
        CHECK(callKind(kind, 7, NULL, 0) == 0 && realCalls == calls + 1);
        CHECK(acceptedLength == beforeLength);
        const uint8_t payload[] = {0x17, 0x03, 0x03, 0, 3, 1, 2, 3};
        CHECK(callKind(kind, 7, payload, sizeof(payload)) == (ssize_t)sizeof(payload));
        CHECK(memcmp(accepted + beforeLength, payload, sizeof(payload)) == 0);
        CHECK(locksTaken == completedLocks);
        CHECK(maximumCopyLength <= 4 * sizeof(struct iovec));
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountNonFresh]) == 1);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 1);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountRecord]) == 1);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountTCP]) == 0);
    }
    puts("PASS record mode all five wrappers and complete-stream bypass");

    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        for (size_t prefix = 1; prefix < plan.wireLength; ++prefix) {
            resetRecord(); queueStep((ssize_t)prefix, EDOM);
            queueStep(-1, EAGAIN);
            ssize_t first = callKind(kind, 7, hello.bytes, hello.length);
            size_t consumed = YMA13TLSRecordSourceConsumed(&plan, prefix);
            CHECK(first == (ssize_t)consumed);
            CHECK(acceptedLength == prefix && memcmp(accepted, wire, prefix) == 0);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 1);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountRecord]) == 1);
            /* Header-only progress may already have used the queued EAGAIN. */
            if (scriptOffset < scriptLength) {
                ssize_t retry = callKind(kind, 7, hello.bytes + consumed, hello.length - consumed);
                CHECK(retry == -1 && errno == EAGAIN);
                CHECK(acceptedLength == prefix);
            }
            finishRecord(kind, &hello, consumed, wire, plan.wireLength);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 1);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountRecord]) == 1);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountSendErrors]) == 0);
        }
    }
    puts("PASS every partial wire offset, inserted-header accounting and EAGAIN retry");

    const int errors[] = {EAGAIN, EINTR};
    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        for (size_t e = 0; e < sizeof(errors) / sizeof(errors[0]); ++e) {
            resetRecord(); queueStep(-1, errors[e]);
            CHECK(callKind(kind, 7, hello.bytes, hello.length) == -1 && errno == errors[e]);
            CHECK(acceptedLength == 0);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 0);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountSendErrors]) == 0);
            finishRecord(kind, &hello, 0, wire, plan.wireLength);
        }
        resetRecord(); queueStep(0, EDOM);
        CHECK(callKind(kind, 7, hello.bytes, hello.length) == 0 && acceptedLength == 0);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 0);
        finishRecord(kind, &hello, 0, wire, plan.wireLength);
    }
    puts("PASS initial EAGAIN, EINTR and zero syscall progress");

    const int fatalErrors[] = {EPIPE, EBADF, EFAULT};
    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        for (size_t error = 0; error < sizeof(fatalErrors) / sizeof(fatalErrors[0]); ++error) {
            resetRecord(); queueStep(-1, fatalErrors[error]);
            CHECK(callKind(kind, 7, hello.bytes, hello.length) == -1 && errno == fatalErrors[error]);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 0);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountSendErrors]) == 1);
            finishRecord(kind, &hello, 0, wire, plan.wireLength);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 1);
            CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountSendErrors]) == 1);
        }
    }
    puts("PASS fatal syscall errors counted, retry errors excluded, processed increments once");

    for (int errorIndex = 0; errorIndex < 2; ++errorIndex) {
        resetRecord(); queueStep((ssize_t)plan.splitOffset, EDOM);
        CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == (ssize_t)plan.splitOffset);
        queueStep(1, EDOM); queueStep(-1, errors[errorIndex]);
        CHECK(callKind(REAL_SEND, 7, hello.bytes + plan.splitOffset,
                       hello.length - plan.splitOffset) == -1);
        CHECK(errno == errors[errorIndex] && acceptedLength == plan.splitOffset + 1);
        finishRecord(REAL_SEND, &hello, plan.splitOffset, wire, plan.wireLength);
    }
    resetRecord(); fakeBusy = true;
    CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == (ssize_t)hello.length);
    CHECK(acceptedLength == plan.wireLength && memcmp(accepted, wire, acceptedLength) == 0);
    puts("PASS header-only EINTR/EAGAIN retains progress; lock contention cannot invent EAGAIN");

    resetRecord(); queueStep((ssize_t)plan.splitOffset, EDOM);
    size_t consumed = (size_t)callKind(REAL_SEND, 7, hello.bytes, hello.length);
    CHECK(consumed == plan.splitOffset);
    unsigned before = realCalls;
    CHECK(YMA13TLSSend(7, NULL, 0, MSG_DONTWAIT) == 0);
    CHECK(realCalls <= before + 1 && acceptedLength == plan.splitOffset);
    while (consumed < hello.length) {
        CHECK(YMA13TLSSend(7, hello.bytes + consumed, 1, MSG_DONTWAIT) == 1);
        ++consumed;
    }
    CHECK(acceptedLength == plan.wireLength && memcmp(accepted, wire, acceptedLength) == 0);
    puts("PASS zero-length calls and one-byte source retries across inserted header");

    resetRecord(); queueStep(3, EDOM);
    CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == 3);
    uint8_t coalesced[20005];
    memcpy(coalesced, hello.bytes + 3, hello.length - 3);
    const uint8_t tail[] = {0x14, 0x03, 0x03, 0, 1, 1};
    memcpy(coalesced + hello.length - 3, tail, sizeof(tail));
    CHECK(callKind(REAL_SEND, 7, coalesced, hello.length - 3 + sizeof(tail)) == (ssize_t)(hello.length - 3));
    CHECK(acceptedLength == plan.wireLength && memcmp(accepted, wire, acceptedLength) == 0);
    pendingCleared();
    CHECK(callKind(REAL_SEND, 7, tail, sizeof(tail)) == (ssize_t)sizeof(tail));
    CHECK(memcmp(accepted + plan.wireLength, tail, sizeof(tail)) == 0);
    puts("PASS coalesced trailing data stays caller-owned until the handshake completes");

    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        resetRecord(); queueStep(3, EDOM);
        CHECK(callKind(kind, 7, hello.bytes, hello.length) == 3);
        before = realCalls;
        uint8_t bad[20000]; memcpy(bad, hello.bytes + 3, hello.length - 3); bad[0] ^= 1;
        CHECK(callKind(kind, 7, bad, hello.length - 3) == -1);
        CHECK(realCalls == before && acceptedLength == 3);
        finishRecord(kind, &hello, 3, wire, plan.wireLength);
    }
    puts("PASS changed retry bytes reject without corrupting pending stream");

    resetRecord(); queueStep(3, EDOM);
    CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == 3);
    atomic_store(&ymA13TLSMode, 0);
    finishRecord(REAL_SEND, &hello, 3, wire, plan.wireLength);
    puts("PASS pending transformation survives mode switch");

    resetRecord(); queueStep(3, EDOM);
    CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == 3);
    guarded[7] = false; fakeInfo.tcpi_txbytes = 0; acceptedLength = 0;
    CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == (ssize_t)hello.length);
    CHECK(acceptedLength == plan.wireLength && memcmp(accepted, wire, acceptedLength) == 0);
    puts("PASS reused fd never sends stale pending bytes");

    resetRecord(); queueStep(3, EDOM);
    CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == 3);
    before = realCalls; fakeGuardFail = 1;
    CHECK(callKind(REAL_SEND, 7, hello.bytes + 3, hello.length - 3) == -1);
    CHECK(realCalls == before && acceptedLength == 3);
    fakeGuardFail = 0;
    finishRecord(REAL_SEND, &hello, 3, wire, plan.wireLength);
    puts("PASS uncertain pending socket identity rejects without writing");

    resetRecord();
    for (int fd = 10; fd < 18; ++fd) {
        fakeInfo.tcpi_txbytes = 0; queueStep(3, EDOM);
        CHECK(callKind(REAL_SEND, fd, hello.bytes, hello.length) == 3);
    }
    fakeInfo.tcpi_txbytes = 0; acceptedLength = 0;
    CHECK(callKind(REAL_SEND, 18, hello.bytes, hello.length) == (ssize_t)hello.length);
    CHECK(acceptedLength == hello.length && memcmp(accepted, hello.bytes, acceptedLength) == 0);
    puts("PASS bounded pending table bypasses a new socket when full");

    resetRecord(); atomic_store(&ymA13TLSMode, 0);
    CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == (ssize_t)hello.length);
    CHECK(acceptedLength == hello.length && memcmp(accepted, hello.bytes, acceptedLength) == 0);
    resetRecord(); fakeGuardFail = 1;
    CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == (ssize_t)hello.length);
    CHECK(acceptedLength == hello.length && memcmp(accepted, hello.bytes, acceptedLength) == 0);
    resetRecord(); fakeFDFlags = 0;
    CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == (ssize_t)hello.length);
    CHECK(acceptedLength == hello.length && memcmp(accepted, hello.bytes, acceptedLength) == 0);
    resetRecord(); Hello unrelated = makeHello("accounts.google.com", true);
    CHECK(callKind(REAL_SEND, 7, unrelated.bytes, unrelated.length) == (ssize_t)unrelated.length);
    CHECK(acceptedLength == unrelated.length && memcmp(accepted, unrelated.bytes, acceptedLength) == 0);
    resetRecord(); hello.bytes[0] = 0x17;
    CHECK(callKind(REAL_SEND, 7, hello.bytes, hello.length) == (ssize_t)hello.length);
    CHECK(acceptedLength == hello.length && memcmp(accepted, hello.bytes, acceptedLength) == 0);
    puts("PASS off mode, unavailable guard, blocking fd, nonallowlisted and nonhandshake bypass");

    /* Combined mode keeps the exact same valid two-record wire stream but
     * caps the first real syscall at the first record boundary. All positive
     * results still acknowledge source bytes, never inserted header bytes. */
    hello = makeHello("r1---sn-test.googlevideo.com", true);
    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        resetRecord(); atomic_store(&ymA13TLSMode, YMA13TLSModeCombined);
        ssize_t first = callKind(kind, 7, hello.bytes, hello.length);
        CHECK(first == (ssize_t)plan.splitOffset);
        CHECK(realCalls == 1 && firstRequestedLength == plan.splitOffset);
        CHECK(acceptedLength == plan.splitOffset && memcmp(accepted, wire, acceptedLength) == 0);
        CHECK(noDelayGets == 1 && noDelaySets == 1 && fakeNoDelay == 1);
        CHECK(firstEntryErrno == EDOM);
        finishRecord(kind, &hello, (size_t)first, wire, plan.wireLength);
        CHECK(noDelayGets == 1 && noDelaySets == 1);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 1);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountRecord]) == 1);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountTCP]) == 1);
        pendingCleared();
        unsigned completedLocks = locksTaken;
        size_t completedLength = acceptedLength;
        maximumCopyLength = 0;
        CHECK(callKind(kind, 7, hello.bytes, hello.length) == (ssize_t)hello.length);
        CHECK(locksTaken == completedLocks && maximumCopyLength < hello.length);
        CHECK(memcmp(accepted + completedLength, hello.bytes, hello.length) == 0);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 1);
        CHECK(noDelayGets == 1 && noDelaySets == 1);
    }
    puts("PASS combined mode first-record boundary, NODELAY and exact source/wire accounting");

    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        resetRecord(); atomic_store(&ymA13TLSMode, YMA13TLSModeCombined);
        queueStep(3, EDOM);
        CHECK(callKind(kind, 7, hello.bytes, hello.length) == 3);
        CHECK(callKind(kind, 7, hello.bytes + 3, hello.length - 3) == (ssize_t)(plan.splitOffset - 3));
        CHECK(requestedLength == plan.splitOffset - 3 && acceptedLength == plan.splitOffset);
        CHECK(memcmp(accepted, wire, acceptedLength) == 0);
        finishRecord(kind, &hello, plan.splitOffset, wire, plan.wireLength);
        const int initialErrors[] = {EAGAIN, EINTR, EPIPE};
        for (size_t i = 0; i < sizeof(initialErrors) / sizeof(initialErrors[0]); ++i) {
            resetRecord(); atomic_store(&ymA13TLSMode, YMA13TLSModeCombined);
            queueStep(-1, initialErrors[i]);
            CHECK(callKind(kind, 7, hello.bytes, hello.length) == -1 && errno == initialErrors[i]);
            CHECK(acceptedLength == 0 && firstRequestedLength == plan.splitOffset);
            CHECK(callKind(kind, 7, hello.bytes, hello.length) == (ssize_t)plan.splitOffset);
            finishRecord(kind, &hello, plan.splitOffset, wire, plan.wireLength);
        }
    }
    puts("PASS combined mode retains boundary after short write and retries initial syscall errors");

    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        for (size_t prefix = 1; prefix < plan.wireLength; ++prefix) {
            resetRecord(); atomic_store(&ymA13TLSMode, YMA13TLSModeCombined);
            if (prefix > plan.splitOffset) {
                queueStep((ssize_t)plan.splitOffset, EDOM);
                queueStep((ssize_t)(prefix - plan.splitOffset), EDOM);
            } else {
                queueStep((ssize_t)prefix, EDOM);
            }
            queueStep(-1, EAGAIN);
            ssize_t first = callKind(kind, 7, hello.bytes, hello.length);
            CHECK(first > 0 && (size_t)first <= plan.splitOffset);
            size_t consumed = (size_t)first;
            if (prefix > plan.splitOffset) {
                ssize_t second = callKind(kind, 7, hello.bytes + consumed, hello.length - consumed);
                if (second > 0) consumed += (size_t)second;
                else CHECK(second == -1 && errno == EAGAIN);
            }
            CHECK(consumed == YMA13TLSRecordSourceConsumed(&plan, prefix));
            CHECK(acceptedLength == prefix && memcmp(accepted, wire, prefix) == 0);
            CHECK(firstRequestedLength == plan.splitOffset);
            if (scriptOffset < scriptLength) {
                CHECK(callKind(kind, 7, hello.bytes + consumed, hello.length - consumed) == -1);
                CHECK(errno == EAGAIN && acceptedLength == prefix);
            }
            finishRecord(kind, &hello, consumed, wire, plan.wireLength);
        }
    }
    puts("PASS combined mode every wire offset and EAGAIN across the inserted record header");

    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        resetRecord(); atomic_store(&ymA13TLSMode, YMA13TLSModeCombined);
        fakeNoDelayGetError = ENOPROTOOPT;
        CHECK(callKind(kind, 7, hello.bytes, hello.length) == (ssize_t)hello.length);
        CHECK(acceptedLength == hello.length && memcmp(accepted, hello.bytes, hello.length) == 0);
        CHECK(noDelayGets == 1 && noDelaySets == 0 && firstEntryErrno == EDOM);
        pendingCleared();
        resetRecord(); atomic_store(&ymA13TLSMode, YMA13TLSModeCombined);
        fakeNoDelaySetError = EACCES;
        CHECK(callKind(kind, 7, hello.bytes, hello.length) == (ssize_t)hello.length);
        CHECK(acceptedLength == hello.length && memcmp(accepted, hello.bytes, hello.length) == 0);
        CHECK(noDelayGets == 1 && noDelaySets == 1 && firstEntryErrno == EDOM);
        pendingCleared();
        resetRecord(); atomic_store(&ymA13TLSMode, YMA13TLSModeCombined);
        fakeNoDelay = 1;
        CHECK(callKind(kind, 7, hello.bytes, hello.length) == (ssize_t)plan.splitOffset);
        CHECK(noDelayGets == 1 && noDelaySets == 0);
        finishRecord(kind, &hello, plan.splitOffset, wire, plan.wireLength);
    }
    puts("PASS combined mode NODELAY failure is unchanged bypass; already enabled is preserved");

    Hello api = makeHello("youtubei.googleapis.com", true);
    uint8_t apiWire[20005]; YMA13TLSRecordPlan apiPlan;
    CHECK(YMA13TLSBuildRecordPlan(api.bytes, api.length, apiWire, sizeof(apiWire), &apiPlan));
    for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
        resetRecord(); atomic_store(&ymA13TLSMode, YMA13TLSModeCombined);
        CHECK(callKind(kind, 7, api.bytes, api.length) == (ssize_t)api.length);
        CHECK(realCalls == 1 && firstRequestedLength == apiPlan.wireLength);
        CHECK(acceptedLength == apiPlan.wireLength && memcmp(accepted, apiWire, acceptedLength) == 0);
        CHECK(noDelayGets == 0 && noDelaySets == 0);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountProcessed]) == 1);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountRecord]) == 1);
        CHECK(atomic_load(&ymA13TLSCounters[YMA13TLSCountTCP]) == 0);
        pendingCleared();
        resetRecord(); atomic_store(&ymA13TLSMode, YMA13TLSModeCombined);
        queueStep((ssize_t)apiPlan.splitOffset + 2, EDOM); queueStep(-1, EAGAIN);
        size_t consumedAPI = (size_t)callKind(kind, 7, api.bytes, api.length);
        CHECK(consumedAPI == apiPlan.splitOffset);
        CHECK(callKind(kind, 7, api.bytes + consumedAPI, api.length - consumedAPI) == -1 && errno == EAGAIN);
        finishRecord(kind, &api, consumedAPI, apiWire, apiPlan.wireLength);
        CHECK(noDelayGets == 0 && noDelaySets == 0);
    }
    puts("PASS exact API light policy uses records without forced short write or NODELAY");

    /* Record diagnostics report the first raw wire syscall, including the
     * inserted header; source-byte retry returns remain unchanged. */
    hello = makeHello("r1---sn-test.googlevideo.com", true);
    CHECK(YMA13TLSBuildRecordPlan(hello.bytes, hello.length, wire, sizeof(wire), &plan));
    YMA13TLSClientHelloInfo parsed;
    CHECK(YMA13TLSParseClientHello(hello.bytes, hello.length, &parsed));
    for (int mode = YMA13TLSModeRecordSplit; mode <= YMA13TLSModeCombined; ++mode) {
        for (int kind = REAL_SEND; kind <= REAL_SENDMSG; ++kind) {
            YMA13TLSHelloObservation recent[YMA13TLSHelloHistoryCount];
            resetRecord(); atomic_store(&ymA13TLSMode, mode);
            ssize_t first = callKind(kind, 7, hello.bytes, hello.length);
            size_t firstWire = mode == YMA13TLSModeCombined ? plan.splitOffset : plan.wireLength;
            CHECK(first == (ssize_t)YMA13TLSRecordSourceConsumed(&plan, firstWire));
            CHECK(YMA13TLSHelloSnapshot(recent) == 1 && errno == EDOM);
            CHECK(recent[0].firstResult == (ssize_t)firstWire && recent[0].firstErrno == 0);
            CHECK(recent[0].splitInName == parsed.splitOffset - parsed.serverNameOffset);
            CHECK(strcmp(recent[0].hostname, "r1---sn-test.googlevideo.com") == 0);
            CHECK(recent[0].mode == mode && recent[0].callKind == kind);
            finishRecord(kind, &hello, (size_t)first, wire, plan.wireLength);
            CHECK(YMA13TLSHelloSnapshot(recent) == 1 && recent[0].firstResult == (ssize_t)firstWire);

            resetRecord(); atomic_store(&ymA13TLSMode, mode);
            queueStep(3, EDOM); queueStep(-1, EAGAIN);
            CHECK(callKind(kind, 7, hello.bytes, hello.length) == 3);
            CHECK(callKind(kind, 7, hello.bytes + 3, hello.length - 3) == -1 && errno == EAGAIN);
            CHECK(YMA13TLSHelloSnapshot(recent) == 1 && errno == EAGAIN);
            CHECK(recent[0].firstResult == 3 && recent[0].firstErrno == 0);
            finishRecord(kind, &hello, 3, wire, plan.wireLength);
            CHECK(YMA13TLSHelloSnapshot(recent) == 1 && recent[0].firstResult == 3);

            const int firstErrors[] = {EAGAIN, EINTR, EPIPE};
            for (size_t e = 0; e < sizeof(firstErrors) / sizeof(firstErrors[0]); ++e) {
                resetRecord(); atomic_store(&ymA13TLSMode, mode);
                queueStep(-1, firstErrors[e]);
                CHECK(callKind(kind, 7, hello.bytes, hello.length) == -1 && errno == firstErrors[e]);
                CHECK(YMA13TLSHelloSnapshot(recent) == 1 && errno == firstErrors[e]);
                CHECK(recent[0].firstResult == -1 && recent[0].firstErrno == firstErrors[e]);
                finishRecord(kind, &hello, 0, wire, plan.wireLength);
                CHECK(YMA13TLSHelloSnapshot(recent) == 2);
                CHECK(recent[0].firstResult == -1 && recent[0].firstErrno == firstErrors[e]);
                CHECK(recent[1].firstResult == (ssize_t)firstWire && recent[1].firstErrno == 0);
            }
        }
    }
    puts("PASS first raw syscall diagnostics across record/combined short writes, errors and retries");
    printf("TLS record wrapper contracts: %lu checks passed (platform stubs only)\n", checks);
    return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', help='Host clang/gcc/zig executable')
    args = parser.parse_args()
    source = (ROOT / 'Files/A13TLSSplitter.x').read_text(encoding='utf-8')
    start = source.index('// One legal short stream write')
    end = source.index('%group YMA13EnvoyQUICOff', start)
    wrappers = source[start:end]
    header = (ROOT / 'Files/Headers/YMA13TLSRecordPlan.h').as_posix()
    diagnostics = (ROOT / 'Files/Headers/YMA13TLSDiagnostics.h').as_posix()
    fixture = (ROOT / 'tools/test_a13_tls_client_hello.c').as_posix()
    unit = '#define _CRT_SECURE_NO_WARNINGS 1\n' + PLATFORM + EXTRA_PLATFORM
    unit += '\n#include "' + diagnostics + '"\n#include "' + header + '"\n'
    unit += wrappers + '\n#define main parser_fixture_main\n#include "' + fixture + '"\n#undef main\n' + HARNESS
    with tempfile.TemporaryDirectory(prefix='youmod-record-contract-') as directory:
        directory = Path(directory)
        c_file = directory / 'record_contract.c'
        executable = directory / ('record_contract.exe' if os.name == 'nt' else 'record_contract')
        c_file.write_text(unit, encoding='utf-8')
        compiler = find_compiler(args.cc)
        command = [compiler] + (['cc'] if Path(compiler).stem.lower() == 'zig' else [])
        subprocess.run(command + ['-std=c11', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-function', str(c_file), '-o', str(executable)], check=True)
        subprocess.run([str(executable)], check=True)


if __name__ == '__main__':
    main()
