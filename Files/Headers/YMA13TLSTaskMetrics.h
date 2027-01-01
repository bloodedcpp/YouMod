#ifndef YM_A13_TLS_TASK_METRICS_H
#define YM_A13_TLS_TASK_METRICS_H

#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include <string.h>

/* Return only new bytes above this task's high-water mark. Concurrent/repeated
 * samples and decreasing or negative counters must never double-count bytes.
 * Pure C so the accounting contract can be tested independently of Foundation. */
static inline uint64_t YMA13TLSTaskAdvanceHighWater(_Atomic(uint64_t) *highWater,
                                                  int64_t count) {
    if (!highWater || count <= 0) return 0;
    uint64_t candidate = (uint64_t)count;
    uint64_t observed = atomic_load_explicit(highWater, memory_order_relaxed);
    while (candidate > observed) {
        if (atomic_compare_exchange_weak_explicit(highWater, &observed, candidate,
                memory_order_relaxed, memory_order_relaxed)) {
            return candidate - observed;
        }
    }
    return 0;
}

typedef struct {
    _Atomic(uint64_t) bytes;
    _Atomic(uint64_t) getterCalls;
    _Atomic(uint64_t) completions;
    _Atomic(uint64_t) errors;
} YMA13TLSTaskMetricCounters;

/* The global total eventually equals the sum of the observed task maxima.
 * A snapshot during simultaneous updates need not include the newest sample.
 * Relaxed operations suffice: these counters publish no other data. */
static inline void YMA13TLSTaskMetricRecord(YMA13TLSTaskMetricCounters *counters,
                                           _Atomic(uint64_t) *highWater,
                                           int64_t count) {
    if (!counters) return;
    atomic_fetch_add_explicit(&counters->getterCalls, 1, memory_order_relaxed);
    uint64_t delta = YMA13TLSTaskAdvanceHighWater(highWater, count);
    if (delta) atomic_fetch_add_explicit(&counters->bytes, delta, memory_order_relaxed);
}

/* Completion delegates can forward one task through multiple observers. The
 * flags belong to the task, so neither finished tasks nor task errors multiply.
 * Return true only for the first completion, which needs a final byte sample. */
static inline bool YMA13TLSTaskMetricComplete(YMA13TLSTaskMetricCounters *counters,
                                             _Atomic(bool) *finished,
                                             _Atomic(bool) *errorCounted,
                                             bool hasError) {
    if (!counters || !finished || !errorCounted) return false;
    bool firstCompletion = !atomic_exchange_explicit(finished, true, memory_order_relaxed);
    if (firstCompletion) atomic_fetch_add_explicit(&counters->completions, 1, memory_order_relaxed);
    if (hasError && !atomic_exchange_explicit(errorCounted, true, memory_order_relaxed)) {
        atomic_fetch_add_explicit(&counters->errors, 1, memory_order_relaxed);
    }
    return firstCompletion;
}

/* A bounded diagnostic snapshot, never an NSError/task reference. The source
 * is Foundation's UTF-8 domain string. Truncation keeps a complete UTF-8 prefix. */
typedef struct {
    char domain[128];
    int64_t code;
    bool present, truncated;
} YMA13TLSTaskErrorSnapshot;

static inline YMA13TLSTaskErrorSnapshot YMA13TLSTaskErrorMake(const char *domain, int64_t code) {
    YMA13TLSTaskErrorSnapshot snapshot = {.code = code, .present = true};
    if (!domain) domain = "<unavailable>";
    size_t length = 0;
    while (length < sizeof(snapshot.domain) - 1 && domain[length]) {
        snapshot.domain[length] = domain[length];
        ++length;
    }
    snapshot.truncated = domain[length] != '\0';
    if (snapshot.truncated && length) {
        size_t start = length - 1;
        while (start && ((unsigned char)snapshot.domain[start] & 0xc0) == 0x80) --start;
        unsigned char lead = (unsigned char)snapshot.domain[start];
        size_t width = lead < 0x80 ? 1 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
        if (length - start < width) length = start;
    }
    snapshot.domain[length] = '\0';
    return snapshot;
}

#ifdef __OBJC__
#include <errno.h>
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/lock.h>

/* One tiny object per observed task; released with the task. No task registry,
 * timers, polling, retained tasks or filesystem logging. */
@interface YMA13TLSTaskMetricSample : NSObject {
@public
    _Atomic(uint64_t) highWater;
    _Atomic(bool) finished;
    _Atomic(bool) errorCounted;
}
@end

@implementation YMA13TLSTaskMetricSample
- (instancetype)init {
    self = [super init];
    if (self) {
        atomic_init(&highWater, 0);
        atomic_init(&finished, false);
        atomic_init(&errorCounted, false);
    }
    return self;
}
@end

static YMA13TLSTaskMetricCounters ymA13TLSTaskMetrics[2];
static Class ymA13TLSEnvoyTaskClass;
static Class ymA13TLSURLSessionTaskClass;
static char ymA13TLSTaskMetricKey;
static os_unfair_lock ymA13TLSTaskMetricCreationLock = OS_UNFAIR_LOCK_INIT;
static os_unfair_lock ymA13TLSTaskErrorLock = OS_UNFAIR_LOCK_INIT;
static YMA13TLSTaskErrorSnapshot ymA13TLSTaskLastErrors[2];

static void YMA13TLSTaskRememberError(int index, NSError *error) {
    if (index < 0 || index >= 2 || !error) return;
    int savedErrno = errno;
    YMA13TLSTaskErrorSnapshot snapshot = YMA13TLSTaskErrorMake(error.domain.UTF8String, (int64_t)error.code);
    os_unfair_lock_lock(&ymA13TLSTaskErrorLock);
    ymA13TLSTaskLastErrors[index] = snapshot;
    os_unfair_lock_unlock(&ymA13TLSTaskErrorLock);
    errno = savedErrno;
}

/* Call once during startup, before installing the corresponding getter hooks. */
static void YMA13TLSTaskMetricsInitialize(void) {
    ymA13TLSEnvoyTaskClass = NSClassFromString(@"HAMEnvoyDataLoadTask");
    ymA13TLSURLSessionTaskClass = NSClassFromString(@"HAMURLSessionDataLoadTask");
}

static int YMA13TLSTaskMetricIndex(id task) {
    if (!task) return -1;
    if (ymA13TLSEnvoyTaskClass && [task isKindOfClass:ymA13TLSEnvoyTaskClass]) return 0;
    if (ymA13TLSURLSessionTaskClass && [task isKindOfClass:ymA13TLSURLSessionTaskClass]) return 1;
    return -1;
}

static YMA13TLSTaskMetricSample *YMA13TLSTaskMetricState(id task) {
    if (!task) return nil;
    YMA13TLSTaskMetricSample *sample = objc_getAssociatedObject(task, &ymA13TLSTaskMetricKey);
    if (sample) return sample;
    /* Allocate outside the creation lock; only the first attachment is locked.
     * The second lookup handles a simultaneous first sample of the same task. */
    YMA13TLSTaskMetricSample *candidate = [YMA13TLSTaskMetricSample new];
    if (!candidate) return nil;
    os_unfair_lock_lock(&ymA13TLSTaskMetricCreationLock);
    sample = objc_getAssociatedObject(task, &ymA13TLSTaskMetricKey);
    if (!sample) {
        sample = candidate;
        objc_setAssociatedObject(task, &ymA13TLSTaskMetricKey, sample, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    os_unfair_lock_unlock(&ymA13TLSTaskMetricCreationLock);
    return sample;
}

/* Invoked by each hooked countOfBytesReceived getter, preserving its result. */
static void YMA13TLSObserveTask(id task, int64_t count) {
    int index = YMA13TLSTaskMetricIndex(task);
    if (index < 0) return;
    /* Zero and negative samples need no associated-object allocation. */
    YMA13TLSTaskMetricSample *sample = count > 0 ? YMA13TLSTaskMetricState(task) : nil;
    YMA13TLSTaskMetricRecord(&ymA13TLSTaskMetrics[index], sample ? &sample->highWater : NULL, count);
}

/* A completion observer can still run when its getter hook was skipped. Check
 * the actual task class before making a typed objc_msgSend, including overrides. */
static bool YMA13TLSTaskGetterABI(Class taskClass, SEL selector) {
    Method method = taskClass ? class_getInstanceMethod(taskClass, selector) : NULL;
    if (!method || method_getNumberOfArguments(method) != 2 || !method_getImplementation(method)) return false;
    char result[16] = {0}, receiver[16] = {0}, command[16] = {0};
    method_getReturnType(method, result, sizeof(result));
    method_getArgumentType(method, 0, receiver, sizeof(receiver));
    method_getArgumentType(method, 1, command, sizeof(command));
    return strcmp(result, "q") == 0 && strcmp(receiver, "@") == 0 && strcmp(command, ":") == 0;
}

/* Count completion/errors once and sample the task's final getter value. A
 * hooked getter already increments getterCalls; adding its high-water delta
 * again is harmless and also supports the fallback when its hook was skipped. */
static void YMA13TLSObserveTaskError(id task, NSError *error) {
    int index = YMA13TLSTaskMetricIndex(task);
    if (index < 0) return;
    // A later observer may supply an error after the first completion had nil.
    YMA13TLSTaskRememberError(index, error);
    YMA13TLSTaskMetricSample *sample = YMA13TLSTaskMetricState(task);
    if (!sample) return;
    if (!YMA13TLSTaskMetricComplete(&ymA13TLSTaskMetrics[index],
            &sample->finished, &sample->errorCounted, error != nil)) return;
    SEL selector = sel_registerName("countOfBytesReceived");
    if (YMA13TLSTaskGetterABI(object_getClass(task), selector)) {
        int64_t count = ((int64_t (*)(id, SEL))objc_msgSend)(task, selector);
        uint64_t delta = YMA13TLSTaskAdvanceHighWater(&sample->highWater, count);
        if (delta) atomic_fetch_add_explicit(&ymA13TLSTaskMetrics[index].bytes, delta, memory_order_relaxed);
    }
}

static NSString *YMA13TLSTaskMetricsDescription(void) {
    uint64_t values[2][4];
    YMA13TLSTaskErrorSnapshot errors[2];
    int savedErrno = errno;
    os_unfair_lock_lock(&ymA13TLSTaskErrorLock);
    memcpy(errors, ymA13TLSTaskLastErrors, sizeof(errors));
    os_unfair_lock_unlock(&ymA13TLSTaskErrorLock);
    errno = savedErrno;
    NSString *lastErrors[2];
    for (int i = 0; i < 2; ++i) {
        values[i][0] = atomic_load_explicit(&ymA13TLSTaskMetrics[i].bytes, memory_order_relaxed);
        values[i][1] = atomic_load_explicit(&ymA13TLSTaskMetrics[i].getterCalls, memory_order_relaxed);
        values[i][2] = atomic_load_explicit(&ymA13TLSTaskMetrics[i].completions, memory_order_relaxed);
        values[i][3] = atomic_load_explicit(&ymA13TLSTaskMetrics[i].errors, memory_order_relaxed);
        lastErrors[i] = errors[i].present ? [NSString stringWithFormat:@"%@%s %lld",
            [NSString stringWithUTF8String:errors[i].domain] ?: @"<unavailable>",
            errors[i].truncated ? "..." : "", (long long)errors[i].code] : @"none";
    }
    return [NSString stringWithFormat:
        @"HAM sampled bytes (these two task classes only; no domain attribution):\n"
         "Envoy: %llu B, getter samples %llu, finished %llu, errors %llu\n"
         "Last NSError: %@\n"
         "URLSession: %llu B, getter samples %llu, finished %llu, errors %llu\n"
         "Last NSError: %@\n"
         "Sum of each observed task's maximum received-byte count. Unsampled bytes are absent. "
         "Errors count unique tasks, including cancellation. "
         "Negative/decreasing samples ignored. Since process start; no polling.",
        (unsigned long long)values[0][0], (unsigned long long)values[0][1],
        (unsigned long long)values[0][2], (unsigned long long)values[0][3],
        lastErrors[0],
        (unsigned long long)values[1][0], (unsigned long long)values[1][1],
        (unsigned long long)values[1][2], (unsigned long long)values[1][3], lastErrors[1]];
}
#endif /* __OBJC__ */

#endif /* YM_A13_TLS_TASK_METRICS_H */
