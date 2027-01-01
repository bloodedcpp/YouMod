/* Host contracts for sampled task accounting, including real concurrent calls. */
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include "../Files/Headers/YMA13TLSTaskMetrics.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

static unsigned checks;
#define CHECK(expression) do { \
    ++checks; \
    if (!(expression)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #expression); \
        exit(1); \
    } \
} while (0)

static void checkSequential(void) {
    YMA13TLSTaskMetricCounters counters = {0};
    _Atomic(uint64_t) first = 0, second = 0;
    _Atomic(bool) finished = false, failed = false;
    CHECK(YMA13TLSTaskAdvanceHighWater(NULL, 100) == 0);
    CHECK(YMA13TLSTaskAdvanceHighWater(&first, -1) == 0);
    CHECK(YMA13TLSTaskAdvanceHighWater(&first, 0) == 0);
    CHECK(YMA13TLSTaskAdvanceHighWater(&first, 100) == 100);
    CHECK(YMA13TLSTaskAdvanceHighWater(&first, 120) == 20);
    CHECK(YMA13TLSTaskAdvanceHighWater(&first, 120) == 0);
    CHECK(YMA13TLSTaskAdvanceHighWater(&first, 119) == 0);
    CHECK(YMA13TLSTaskAdvanceHighWater(&first, -100) == 0);
    CHECK(atomic_load(&first) == 120);
    atomic_store(&first, 0);

    YMA13TLSTaskMetricRecord(&counters, &first, 100);
    YMA13TLSTaskMetricRecord(&counters, &first, 120);
    YMA13TLSTaskMetricRecord(&counters, &first, 120);
    YMA13TLSTaskMetricRecord(&counters, &first, 119);
    YMA13TLSTaskMetricRecord(&counters, &first, -1);
    YMA13TLSTaskMetricRecord(&counters, &first, 0);
    YMA13TLSTaskMetricRecord(&counters, &second, 200);
    YMA13TLSTaskMetricRecord(&counters, &second, 200);
    CHECK(atomic_load(&counters.bytes) == 320);
    CHECK(atomic_load(&counters.getterCalls) == 8);
    CHECK(atomic_load(&first) == 120 && atomic_load(&second) == 200);
    YMA13TLSTaskMetricRecord(NULL, &first, 999);
    CHECK(atomic_load(&first) == 120);
    YMA13TLSTaskMetricRecord(&counters, NULL, 999);
    CHECK(atomic_load(&counters.bytes) == 320);
    CHECK(atomic_load(&counters.getterCalls) == 9);

    CHECK(!YMA13TLSTaskMetricComplete(NULL, &finished, &failed, true));
    CHECK(!YMA13TLSTaskMetricComplete(&counters, NULL, &failed, true));
    CHECK(!YMA13TLSTaskMetricComplete(&counters, &finished, NULL, true));
    CHECK(!atomic_load(&finished) && !atomic_load(&failed));
    CHECK(YMA13TLSTaskMetricComplete(&counters, &finished, &failed, false));
    CHECK(atomic_load(&counters.completions) == 1);
    CHECK(atomic_load(&counters.errors) == 0);
    CHECK(!YMA13TLSTaskMetricComplete(&counters, &finished, &failed, true));
    CHECK(!YMA13TLSTaskMetricComplete(&counters, &finished, &failed, true));
    CHECK(atomic_load(&counters.completions) == 1);
    CHECK(atomic_load(&counters.errors) == 1);
    CHECK(atomic_load(&finished) && atomic_load(&failed));
    CHECK(YMA13TLSTaskAdvanceHighWater(&first, INT64_MAX) == (uint64_t)INT64_MAX - 120);
    CHECK(atomic_load(&first) == (uint64_t)INT64_MAX);
    CHECK(YMA13TLSTaskAdvanceHighWater(&first, INT64_MAX) == 0);
}

static void checkErrorSnapshots(void) {
    YMA13TLSTaskErrorSnapshot snapshot = YMA13TLSTaskErrorMake("NSURLErrorDomain", -1001);
    CHECK(snapshot.present && !snapshot.truncated);
    CHECK(strcmp(snapshot.domain, "NSURLErrorDomain") == 0 && snapshot.code == -1001);
    YMA13TLSTaskErrorSnapshot other = YMA13TLSTaskErrorMake("EnvoyErrorDomain", -1200);
    CHECK(strcmp(snapshot.domain, "NSURLErrorDomain") == 0 && snapshot.code == -1001);
    CHECK(strcmp(other.domain, "EnvoyErrorDomain") == 0 && other.code == -1200);
    snapshot = YMA13TLSTaskErrorMake(NULL, INT64_MIN);
    CHECK(snapshot.present && !snapshot.truncated && snapshot.code == INT64_MIN);
    CHECK(strcmp(snapshot.domain, "<unavailable>") == 0);
    snapshot = YMA13TLSTaskErrorMake("", INT64_MAX);
    CHECK(snapshot.domain[0] == '\0' && snapshot.code == INT64_MAX && !snapshot.truncated);

    char domain[200];
    memset(domain, 'a', sizeof(domain));
    domain[127] = '\0';
    snapshot = YMA13TLSTaskErrorMake(domain, 0);
    CHECK(strlen(snapshot.domain) == 127 && !snapshot.truncated);
    domain[127] = 'a'; domain[sizeof(domain) - 1] = '\0';
    snapshot = YMA13TLSTaskErrorMake(domain, -1005);
    CHECK(strlen(snapshot.domain) == 127 && snapshot.truncated && snapshot.code == -1005);

    const char *characters[] = {"\xc2\xa2", "\xe2\x82\xac", "\xf0\x9f\x98\x80"};
    for (size_t c = 0; c < sizeof(characters) / sizeof(characters[0]); ++c) {
        size_t width = strlen(characters[c]);
        for (size_t prefix = 122; prefix <= 128; ++prefix) {
            memset(domain, 'a', sizeof(domain));
            memcpy(domain + prefix, characters[c], width);
            domain[prefix + width + 2] = '\0';
            snapshot = YMA13TLSTaskErrorMake(domain, -1);
            size_t expected = prefix + width <= 127 || prefix >= 127 ? 127 : prefix;
            if (prefix + width + 2 <= 127) expected = prefix + width + 2;
            CHECK(strlen(snapshot.domain) == expected);
            CHECK(snapshot.truncated == (prefix + width + 2 > 127));
            CHECK(memcmp(snapshot.domain, domain, expected) == 0);
            CHECK(snapshot.domain[expected] == '\0');
        }
    }
}

static YMA13TLSTaskMetricCounters concurrent;
static _Atomic(uint64_t) concurrentHighWater;
static _Atomic(bool) concurrentFinished, concurrentFailed;
static _Atomic(unsigned) completionWinners;

#ifdef _WIN32
static DWORD WINAPI sampleThread(LPVOID pointer) {
#else
static void *sampleThread(void *pointer) {
#endif
    uint64_t index = (uintptr_t)pointer;
    for (uint64_t i = 1; i <= 10000; ++i) {
        YMA13TLSTaskMetricRecord(&concurrent, &concurrentHighWater, (int64_t)(i * 4 + index));
        if (YMA13TLSTaskMetricComplete(&concurrent, &concurrentFinished, &concurrentFailed, true)) {
            atomic_fetch_add_explicit(&completionWinners, 1, memory_order_relaxed);
        }
    }
    return 0;
}

static void checkConcurrent(void) {
    for (unsigned round = 0; round < 50; ++round) {
        atomic_store(&concurrent.bytes, 0);
        atomic_store(&concurrent.getterCalls, 0);
        atomic_store(&concurrent.completions, 0);
        atomic_store(&concurrent.errors, 0);
        atomic_store(&concurrentHighWater, 0);
        atomic_store(&concurrentFinished, false);
        atomic_store(&concurrentFailed, false);
        atomic_store(&completionWinners, 0);
#ifdef _WIN32
        HANDLE threads[4];
        for (uintptr_t i = 0; i < 4; ++i) {
            threads[i] = CreateThread(NULL, 0, sampleThread, (void *)i, 0, NULL);
            CHECK(threads[i] != NULL);
        }
        CHECK(WaitForMultipleObjects(4, threads, TRUE, INFINITE) == WAIT_OBJECT_0);
        for (unsigned i = 0; i < 4; ++i) CHECK(CloseHandle(threads[i]));
#else
        pthread_t threads[4];
        for (uintptr_t i = 0; i < 4; ++i) CHECK(pthread_create(&threads[i], NULL, sampleThread, (void *)i) == 0);
        for (unsigned i = 0; i < 4; ++i) CHECK(pthread_join(threads[i], NULL) == 0);
#endif
        CHECK(atomic_load(&concurrentHighWater) == 40003);
        CHECK(atomic_load(&concurrent.bytes) == 40003);
        CHECK(atomic_load(&concurrent.getterCalls) == 40000);
        CHECK(atomic_load(&concurrent.completions) == 1);
        CHECK(atomic_load(&concurrent.errors) == 1);
        CHECK(atomic_load(&completionWinners) == 1);
    }
}

int main(void) {
    checkSequential();
    checkErrorSnapshots();
    checkConcurrent();
    printf("TLS task metrics: %u checks passed (2,000,000 concurrent samples)\n", checks);
    return 0;
}
