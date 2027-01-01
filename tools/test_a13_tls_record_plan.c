#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../Files/Headers/YMA13TLSRecordPlan.h"

static unsigned long checks;

#define CHECK(expression) do { \
    ++checks; \
    if (!(expression)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #expression); \
        exit(1); \
    } \
} while (0)

static void put16(uint8_t *p, size_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static size_t makeHello(uint8_t *bytes, const char *host) {
    size_t hostLength = strlen(host);
    size_t length = 61 + hostLength;
    memset(bytes, 0, length);
    bytes[0] = 0x16; bytes[1] = 3; bytes[2] = 1;
    put16(bytes + 3, length - 5);
    bytes[5] = 1;
    bytes[6] = (uint8_t)((length - 9) >> 16);
    bytes[7] = (uint8_t)((length - 9) >> 8);
    bytes[8] = (uint8_t)(length - 9);
    bytes[9] = 3; bytes[10] = 3;
    memset(bytes + 11, 0x55, 32);
    bytes[43] = 0;
    put16(bytes + 44, 2);
    bytes[46] = 0xc0; bytes[47] = 0x2f;
    bytes[48] = 1; bytes[49] = 0;
    put16(bytes + 50, hostLength + 9);
    put16(bytes + 52, 0);
    put16(bytes + 54, hostLength + 5);
    put16(bytes + 56, hostLength + 3);
    bytes[58] = 0;
    put16(bytes + 59, hostLength);
    memcpy(bytes + 61, host, hostLength);
    return length;
}

static void checkPlan(const char *host, uint8_t legacyMinor) {
    uint8_t source[1024];
    uint8_t sourceBefore[1024];
    uint8_t wire[1030];
    uint8_t restored[1024];
    size_t sourceLength = makeHello(source, host);
    size_t i;
    size_t firstLength;
    size_t secondLength;
    size_t sourceBeforeCount = 0;
    YMA13TLSClientHelloInfo hello;
    YMA13TLSRecordPlan plan;
    source[2] = legacyMinor;
    memcpy(sourceBefore, source, sourceLength);
    memset(wire, 0xef, sizeof(wire));
    CHECK(YMA13TLSParseClientHello(source, sourceLength, &hello));
    CHECK(YMA13TLSBuildRecordPlan(source, sourceLength, wire, sizeof(wire), &plan));
    CHECK(memcmp(source, sourceBefore, sourceLength) == 0);
    CHECK(plan.sourceLength == sourceLength && plan.wireLength == sourceLength + 5);
    CHECK(plan.splitOffset == hello.splitOffset);
    /* The blocked suffix must be split even when a long CDN label precedes it. */
    size_t remaining = strstr(host, "googlevideo.com") ? 9 :
                       strstr(host, "googleapis.com") ? 19 :
                       (strstr(host, "youtube.com") || strstr(host, "YouTube.com")) ? 8 :
                       strstr(host, "ytimg.com") ? 6 :
                       strstr(host, "youtu.be") ? 5 : 6;
    CHECK(plan.splitOffset == 61 + strlen(host) - remaining);
    CHECK(wire[plan.wireLength] == 0xef);
    CHECK(wire[0] == 0x16 && wire[1] == 3 && wire[2] == legacyMinor);
    CHECK(wire[plan.splitOffset] == 0x16 && wire[plan.splitOffset + 1] == 3 &&
          wire[plan.splitOffset + 2] == legacyMinor);
    firstLength = YMA13TLSReadU16(wire + 3);
    secondLength = YMA13TLSReadU16(wire + plan.splitOffset + 3);
    CHECK(firstLength == plan.splitOffset - 5);
    CHECK(secondLength == sourceLength - plan.splitOffset);
    CHECK(firstLength + secondLength == sourceLength - 5);
    CHECK(firstLength && secondLength && firstLength <= 16384 && secondLength <= 16384);
    memcpy(restored, wire + 5, firstLength);
    memcpy(restored + firstLength, wire + plan.splitOffset + 5, secondLength);
    CHECK(memcmp(restored, source + 5, sourceLength - 5) == 0);

    for (i = 0; i <= plan.wireLength; ++i) {
        size_t expected = i <= plan.splitOffset ? i :
                          i <= plan.splitOffset + 5 ? plan.splitOffset : i - 5;
        size_t consumed = YMA13TLSRecordSourceConsumed(&plan, i);
        size_t canonicalWire = YMA13TLSRecordWireOffset(&plan, consumed);
        CHECK(consumed == expected);
        CHECK(consumed >= sourceBeforeCount && consumed - sourceBeforeCount <= 1);
        CHECK(consumed <= sourceLength);
        CHECK(canonicalWire <= i);
        CHECK(YMA13TLSRecordSourceConsumed(&plan, canonicalWire) == consumed);
        if (i < plan.wireLength) CHECK(consumed < sourceLength);
        sourceBeforeCount = consumed;
    }
    CHECK(sourceBeforeCount == sourceLength);
    for (i = 0; i <= sourceLength; ++i) {
        size_t wireOffset = YMA13TLSRecordWireOffset(&plan, i);
        CHECK(YMA13TLSRecordSourceConsumed(&plan, wireOffset) == i);
    }
    CHECK(YMA13TLSRecordSourceConsumed(&plan, (size_t)-1) == sourceLength);
    CHECK(YMA13TLSRecordWireOffset(&plan, (size_t)-1) == plan.wireLength);
    CHECK(YMA13TLSRecordSourceConsumed(&plan, plan.splitOffset + 5) == plan.splitOffset);
    CHECK(YMA13TLSRecordSourceConsumed(&plan, plan.splitOffset + 6) == plan.splitOffset + 1);

    /* Model every short-write size, including writes containing only inserted
     * header bytes: accounting must return only original source byte deltas. */
    for (i = 1; i <= plan.wireLength; ++i) {
        size_t accepted = 0;
        size_t acknowledged = 0;
        while (accepted < plan.wireLength) {
            size_t previousSource = YMA13TLSRecordSourceConsumed(&plan, accepted);
            size_t amount = plan.wireLength - accepted;
            size_t currentSource;
            if (amount > i) amount = i;
            accepted += amount;
            currentSource = YMA13TLSRecordSourceConsumed(&plan, accepted);
            CHECK(currentSource >= previousSource);
            CHECK(currentSource - previousSource <= amount);
            acknowledged += currentSource - previousSource;
        }
        CHECK(acknowledged == sourceLength);
    }
}

static void checkRejections(void) {
    uint8_t source[1024];
    uint8_t destination[1030];
    uint8_t before[1030];
    size_t length = makeHello(source, "r1.googlevideo.com");
    size_t i;
    YMA13TLSRecordPlan plan;
    YMA13TLSRecordPlan invalid = {0, 0, 0};
    memset(destination, 0xa5, sizeof(destination));
    memcpy(before, destination, sizeof(before));
    for (i = 0; i < length; ++i) {
        plan.sourceLength = plan.wireLength = plan.splitOffset = 999;
        CHECK(!YMA13TLSBuildRecordPlan(source, i, destination, sizeof(destination), &plan));
        CHECK(!plan.sourceLength && !plan.wireLength && !plan.splitOffset);
        CHECK(memcmp(destination, before, sizeof(before)) == 0);
    }
    for (i = 0; i < length + 5; ++i) {
        CHECK(!YMA13TLSBuildRecordPlan(source, length, destination, i, &plan));
        CHECK(memcmp(destination, before, sizeof(before)) == 0);
    }
    CHECK(!YMA13TLSBuildRecordPlan(NULL, length, destination, sizeof(destination), &plan));
    CHECK(!YMA13TLSBuildRecordPlan(source, length, NULL, sizeof(destination), &plan));
    CHECK(!YMA13TLSBuildRecordPlan(source, length, destination, sizeof(destination), NULL));
    CHECK(!YMA13TLSBuildRecordPlan(source, length, source, sizeof(source), &plan));
    CHECK(!YMA13TLSBuildRecordPlan(source, length, source + 1, sizeof(source) - 1, &plan));
    memcpy(destination + 1, source, length);
    memcpy(before, destination, sizeof(before));
    CHECK(!YMA13TLSBuildRecordPlan(destination + 1, length, destination, sizeof(destination), &plan));
    CHECK(memcmp(destination, before, sizeof(before)) == 0);
    length = makeHello(source, "youtube.com.evil.org");
    CHECK(!YMA13TLSBuildRecordPlan(source, length, destination, sizeof(destination), &plan));
    CHECK(YMA13TLSRecordSourceConsumed(NULL, 5) == 0);
    CHECK(YMA13TLSRecordWireOffset(NULL, 5) == 0);
    CHECK(YMA13TLSRecordSourceConsumed(&invalid, 5) == 0);
    CHECK(YMA13TLSRecordWireOffset(&invalid, 5) == 0);
    invalid.sourceLength = 100; invalid.wireLength = 105; invalid.splitOffset = 100;
    CHECK(YMA13TLSRecordSourceConsumed(&invalid, 105) == 0);
    invalid.splitOffset = 5;
    CHECK(YMA13TLSRecordWireOffset(&invalid, 5) == 0);
    invalid.splitOffset = 50; invalid.wireLength = 104;
    CHECK(YMA13TLSRecordSourceConsumed(&invalid, 100) == 0);
}

static void checkMaximumRecord(void) {
    uint8_t source[16390];
    uint8_t wire[16395];
    size_t originalLength = makeHello(source, "r1.googlevideo.com");
    size_t paddingLength = 16389 - originalLength - 4;
    size_t i;
    YMA13TLSRecordPlan plan;
    put16(source + originalLength, 21);
    put16(source + originalLength + 2, paddingLength);
    memset(source + originalLength + 4, 0, paddingLength);
    put16(source + 3, 16384);
    source[6] = 0; source[7] = (uint8_t)(16380 >> 8); source[8] = (uint8_t)16380;
    put16(source + 50, 16389 - 52);
    CHECK(YMA13TLSBuildRecordPlan(source, 16389, wire, sizeof(wire), &plan));
    CHECK(plan.sourceLength == 16389 && plan.wireLength == 16394);
    CHECK(memcmp(wire + 5, source + 5, plan.splitOffset - 5) == 0);
    CHECK(memcmp(wire + plan.splitOffset + 5, source + plan.splitOffset,
                 plan.sourceLength - plan.splitOffset) == 0);
    for (i = 0; i < plan.wireLength; ++i) {
        CHECK(YMA13TLSRecordSourceConsumed(&plan, i) < plan.sourceLength);
    }
    CHECK(YMA13TLSRecordSourceConsumed(&plan, plan.wireLength) == plan.sourceLength);
    source[16389] = 0;
    put16(source + 3, 16385);
    CHECK(!YMA13TLSBuildRecordPlan(source, 16390, wire, sizeof(wire), &plan));
}

int main(void) {
    static const char *const hosts[] = {
        "googlevideo.com", "r1---sn-123.googlevideo.com", "youtube.com",
        "m.YouTube.com", "ytimg.com", "youtu.be", "lh3.ggpht.com",
        "rr1---sn-abcdefghijklmnopqrstuvwxyz.googlevideo.com",
        "youtubei.googleapis.com"
    };
    size_t i;
    unsigned minor;
    for (i = 0; i < sizeof(hosts) / sizeof(hosts[0]); ++i) {
        for (minor = 1; minor <= 3; ++minor) checkPlan(hosts[i], (uint8_t)minor);
    }
    checkRejections();
    checkMaximumRecord();
    printf("TLS record fragmentation plan: %lu checks passed\n", checks);
    return 0;
}
