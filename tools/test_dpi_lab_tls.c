#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "../Files/Headers/YMDPILabTLS.h"

static unsigned long checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
static uint8_t source[YMDPILabMaxInput], flat[YMDPILabMaxHandshake];
static uint8_t payload[YMDPILabMaxHandshake], wire[YMDPILabMaxWire];
static uint8_t copy[YMDPILabMaxInput], rebuilt[YMDPILabMaxHandshake];

static size_t extension(uint8_t *p, unsigned type, const void *value, size_t length) {
    YMDPILabPut16(p, type); YMDPILabPut16(p + 2, length);
    if (length) memcpy(p + 4, value, length);
    return length + 4;
}
static size_t makeHello(const char *host, size_t padding, bool ech, bool cookie) {
    memset(payload, 0, sizeof(payload));
    payload[0] = 1; payload[4] = 3; payload[5] = 3;
    memset(payload + 6, 0x73, 32);
    payload[38] = 0; payload[39] = 0; payload[40] = 2;
    payload[41] = 0x13; payload[42] = 1; payload[43] = 1; payload[44] = 0;
    size_t p = 47;
    if (host) {
        uint8_t sni[260]; size_t n = strlen(host); CHECK(n <= 253);
        YMDPILabPut16(sni, n + 3); sni[2] = 0; YMDPILabPut16(sni + 3, n);
        memcpy(sni + 5, host, n); p += extension(payload + p, 0, sni, n + 5);
    }
    if (padding) {
        CHECK(padding <= 64000);
        /* A future/PQ extension is opaque; nonzero bytes are intentional. */
        YMDPILabPut16(payload + p, 0xabce); YMDPILabPut16(payload + p + 2, padding);
        memset(payload + p + 4, 0xa7, padding); p += padding + 4;
    }
    const uint8_t versions[] = {2, 3, 4};
    p += extension(payload + p, 43, versions, sizeof(versions));
    if (ech) { const uint8_t opaque[] = {0, 1, 2, 3, 4}; p += extension(payload + p, 0xfe0d, opaque, sizeof(opaque)); }
    if (cookie) { const uint8_t value[] = {0, 2, 0xa5, 0x5a}; p += extension(payload + p, 44, value, sizeof(value)); }
    YMDPILabPut16(payload + 45, p - 47);
    size_t n = p - 4; payload[1] = (uint8_t)(n >> 16); payload[2] = (uint8_t)(n >> 8); payload[3] = (uint8_t)n;
    return p;
}
static size_t frame(const uint8_t *data, size_t length, size_t fragment, uint8_t minor) {
    size_t p = 0, f = 0;
    while (p < length) {
        size_t n = length - p; if (n > fragment) n = fragment;
        CHECK(f + n + 5 <= sizeof(source));
        source[f] = 0x16; source[f + 1] = 3; source[f + 2] = minor;
        YMDPILabPut16(source + f + 3, n); memcpy(source + f + 5, data + p, n);
        p += n; f += n + 5;
    }
    return f;
}
static size_t unframe(const uint8_t *data, size_t length, uint8_t minor, size_t *recordCount) {
    size_t p = 0, f = 0; *recordCount = 0;
    while (p < length) {
        CHECK(length - p >= 5); CHECK(data[p] == 0x16); CHECK(data[p + 1] == 3); CHECK(data[p + 2] == minor);
        size_t n = YMA13TLSReadU16(data + p + 3); CHECK(n && n <= 16384); CHECK(n <= length - p - 5);
        CHECK(f + n <= sizeof(rebuilt)); memcpy(rebuilt + f, data + p + 5, n);
        p += n + 5; f += n; ++*recordCount;
    }
    CHECK(p == length); return f;
}
static YMDPILabHello parseReady(size_t length, YMDPILabConfig config) {
    YMDPILabHello h; CHECK(length <= sizeof(copy)); memcpy(copy, source, length);
    CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &config) == YMDPILabReady);
    CHECK(memcmp(source, copy, length) == 0);
    CHECK(h.inputLength <= length && h.flatLength >= h.handshakeLength);
    CHECK(memcmp(flat, payload, h.flatLength) == 0);
    CHECK(h.hostname[253] == 0);
    if (h.nameOffset) {
        CHECK(h.suffixOffset >= h.nameOffset && h.splitOffset > h.suffixOffset);
        CHECK(h.splitOffset < h.nameOffset + h.nameLength);
        CHECK(strlen(h.hostname) == h.nameLength);
    }
    return h;
}
static void verifyPlan(size_t length, YMDPILabHello h, YMDPILabConfig c, uint8_t minor) {
    YMDPILabPlan p;
    CHECK(YMDPILabBuild(source, flat, &h, &c, wire, sizeof(wire), &p));
    CHECK(memcmp(source, copy, length) == 0); CHECK(p.wireLength <= sizeof(wire));
    size_t count; CHECK(unframe(wire, p.wireLength, minor, &count) == h.flatLength);
    CHECK(memcmp(rebuilt, payload, h.flatLength) == 0);
    CHECK(p.helloEnd <= p.wireLength && p.splitOffset > 0 && p.splitOffset < p.helloEnd);
    if (h.nameOffset) CHECK(wire[p.splitOffset] == flat[h.splitOffset]);
    CHECK(p.cutCount <= YMDPILabMaxCuts);
    size_t prior = 0;
    for (size_t i = 0; i < p.cutCount; ++i) { CHECK(p.cuts[i] > prior && p.cuts[i] < p.wireLength); prior = p.cuts[i]; }
    bool light = h.policy == YMA13TLSHostPolicyAPI || (h.policy == YMA13TLSHostPolicyLight && c.otherPolicy == 1);
    CHECK(p.light == light);
    if (light || !c.disorder) CHECK(!p.disorderEnd);
    else {
        CHECK(p.disorderEnd > 0 && p.disorderEnd < p.wireLength);
        bool found = false; for (size_t i = 0; i < p.cutCount; ++i) if (p.cuts[i] == p.disorderEnd) found = true; CHECK(found);
    }
    if (!c.tlsrec) CHECK(p.wireLength == h.inputLength && memcmp(wire, source, p.wireLength) == 0);
    else if (h.flatLength < 16384 && h.nameOffset) {
        const unsigned expected[] = {0, 2, 2, 2, 3, 5, 8}; CHECK(count == expected[c.tlsrec]);
    }
}
static void testHosts(void) {
    const char *const hosts[] = {
        "googlevideo.com", "rr1---sn-b8u-b03e.googlevideo.com",
        "YouTube.COM", "i.ytimg.com", "youtu.be", "yt3.ggpht.com",
        "youtubei.googleapis.com"
    };
    const char *const bad[] = {
        "evilgooglevideo.com", "googlevideo.com.evil.ru", "example.com",
        "www.youtubei.googleapis.com", "other.googleapis.com", "googleapis.com"
    };
    YMDPILabConfig c = YMDPILabConfigPreset(1); YMDPILabHello h;
    for (size_t i = 0; i < sizeof(hosts) / sizeof(hosts[0]); ++i) {
        size_t n = makeHello(hosts[i], 0, false, false); size_t length = frame(payload, n, 16384, 1);
        if (i == 6) { CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabNotAllowed); c.api = true; }
        h = parseReady(length, c); CHECK(strcmp(h.hostname, hosts[i]) == 0); verifyPlan(length, h, c, 1);
    }
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        size_t n = makeHello(bad[i], 0, false, false); size_t length = frame(payload, n, 16384, 1);
        CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabNotAllowed);
        c.generic = true; CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabNotAllowed); c.generic = false;
    }
    size_t n = makeHello("www.youtube.com", 0, false, false), length = frame(payload, n, 16384, 1);
    c.otherPolicy = 2; CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabNotAllowed);
    c.otherPolicy = 0; h = parseReady(length, c); verifyPlan(length, h, c, 1);
    char longHost[254];
    memset(longHost, 'a', sizeof(longHost));
    longHost[63] = '.'; longHost[127] = '.'; longHost[191] = '.';
    memset(longHost + 192, 'b', 45); longHost[237] = '.'; memcpy(longHost + 238, "googlevideo.com", 16);
    CHECK(strlen(longHost) == 253); n = makeHello(longHost, 0, false, false); length = frame(payload, n, 1, 3);
    h = parseReady(length, c); CHECK(h.splitOffset == h.nameOffset + 244);
    c.split = YMDPILabSplitStep; c.step = 1; c.tlsrec = 0; verifyPlan(length, h, c, 3);
}
static void testPlans(void) {
    const size_t fragments[] = {1, 2, 5, 19, 16384};
    YMDPILabConfig c = YMDPILabConfigPreset(1);
    for (unsigned minor = 1; minor <= 3; ++minor) for (size_t f = 0; f < sizeof(fragments) / sizeof(fragments[0]); ++f) {
        size_t n = makeHello("rr2---sn-test.googlevideo.com", 5, true, true);
        size_t length = frame(payload, n, fragments[f], (uint8_t)minor);
        YMDPILabHello h = parseReady(length, c); CHECK(h.ech);
        for (int record = 0; record <= 6; ++record) for (int split = 0; split <= 6; ++split) for (int d = 0; d <= 4; ++d) {
            c.tlsrec = record; c.split = split; c.disorderPoint = d;
            verifyPlan(length, h, c, (uint8_t)minor);
        }
    }
    /* Large unknown/PQ extension, spanning 4 source records. */
    size_t n = makeHello("rr3.googlevideo.com", 60000, false, true);
    size_t length = frame(payload, n, 16384, 3); YMDPILabHello h = parseReady(length, c);
    CHECK(h.flatLength > 60000);
    for (int record = 0; record <= 6; ++record) { c.tlsrec = record; verifyPlan(length, h, c, 3); }
    /* Near the first-flight cap: large cipher vector + opaque PQ extension. */
    n = makeHello("rr3.googlevideo.com", 63000, false, true);
    memmove(payload + 43 + 64000, payload + 43, n - 43);
    memset(payload + 43, 0x13, 64000); YMDPILabPut16(payload + 39, 64002);
    n += 64000; size_t bodyLength = n - 4;
    payload[1] = (uint8_t)(bodyLength >> 16); payload[2] = (uint8_t)(bodyLength >> 8); payload[3] = (uint8_t)bodyLength;
    length = frame(payload, n, 16384, 3); h = parseReady(length, c); CHECK(h.flatLength > 127000);
    for (int record = 0; record <= 6; ++record) { c.tlsrec = record; verifyPlan(length, h, c, 3); }
    /* Coalesced tail in last handshake record and independent next record. */
    n = makeHello("googlevideo.com", 0, false, false);
    payload[n] = 11; payload[n + 1] = 0; payload[n + 2] = 0; payload[n + 3] = 1; payload[n + 4] = 0;
    length = frame(payload, n + 5, 16384, 1); size_t consumed = length;
    source[length++] = 23; source[length++] = 3; source[length++] = 3; source[length++] = 0; source[length++] = 1; source[length++] = 0xa5;
    h = parseReady(length, c); CHECK(h.inputLength == consumed && h.flatLength == n + 5 && h.handshakeLength == n);
    for (int record = 0; record <= 6; ++record) { c.tlsrec = record; verifyPlan(length, h, c, 1); }
}
static void testPartialAndInvalid(void) {
    YMDPILabConfig c = YMDPILabConfigPreset(4); YMDPILabHello h;
    size_t n = makeHello("rr3.googlevideo.com", 100, false, false);
    size_t length = frame(payload, n, 7, 1);
    for (size_t i = 0; i < length; ++i) {
        memset(&h, 0xa5, sizeof(h)); CHECK(YMDPILabParse(source, i, flat, sizeof(flat), &h, &c) == YMDPILabPartial);
        CHECK(!h.inputLength && !h.nameOffset && !h.hostname[0]);
    }
    CHECK(YMDPILabParse(source, length, flat, 1, &h, &c) == YMDPILabTooLarge);
    CHECK(YMDPILabParse(source, YMDPILabMaxInput + 1, flat, sizeof(flat), &h, &c) == YMDPILabTooLarge);
    source[0] = 23; CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabBypass); source[0] = 22;
    source[3] = 0; source[4] = 0; CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabInvalid);
    length = frame(payload, n, 7, 1); source[14] = 3; /* second record version differs */
    CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabBypass);
    n = makeHello(NULL, 0, true, false); length = frame(payload, n, 16384, 1);
    CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabNoSNI);
    c.generic = true; h = parseReady(length, c); CHECK(!strcmp(h.hostname, "no-sni") && h.ech);
    for (int record = 0; record <= 6; ++record) { c.tlsrec = record; verifyPlan(length, h, c, 1); }
    n = makeHello("googlevideo.com", 0, false, false); payload[0] = 2; length = frame(payload, n, 16384, 1);
    CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabBypass);
    n = makeHello("googlevideo.com", 0, false, false); payload[46] ^= 1; length = frame(payload, n, 16384, 1);
    CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabInvalid);
    n = makeHello("googlevideo.com", 0, false, false); payload[53] = 0xff; payload[54] = 0xff; length = frame(payload, n, 16384, 1);
    CHECK(YMDPILabParse(source, length, flat, sizeof(flat), &h, &c) == YMDPILabInvalid);
    CHECK(!YMDPILabBuild(NULL, flat, &h, &c, wire, sizeof(wire), &(YMDPILabPlan){0}));
    n = makeHello("googlevideo.com", 0, false, false); length = frame(payload, n, 16384, 1); h = parseReady(length, c);
    YMDPILabPlan p; memset(wire, 0xa5, sizeof(wire));
    CHECK(!YMDPILabBuild(source, flat, &h, &c, wire, 1, &p)); CHECK(!p.wireLength && wire[0] == 0xa5);
    CHECK(!YMDPILabBuild(source, flat, &h, &c, flat, sizeof(flat), &p)); CHECK(!p.wireLength);
}
static void testConfigAndFuzz(void) {
    YMDPILabConfig c;
    for (int p = -2; p < 11; ++p) { c = YMDPILabConfigPreset(p); YMDPILabConfigClamp(&c); CHECK(c.preset >= 0 && c.preset <= 8); CHECK(!c.api && !c.rotator && !c.generic); }
    c = YMDPILabConfigPreset(0); CHECK(!c.engine && !c.diagnostics && !c.udpMode);
    c = YMDPILabConfigPreset(1); CHECK(c.tlsrec == 5 && c.ttl == 1 && c.drainMs == 20 && c.fastTail == 3 && c.pauseMs == 15);
    c = YMDPILabConfigPreset(2); CHECK(c.tlsrec == 3 && c.ttl == 2 && c.drainMs == 30 && c.pauseMs == 20);
    c = YMDPILabConfigPreset(3); CHECK(c.tlsrec == 6 && c.split == 6 && c.step == 2 && c.fastTail == 4);
    c = YMDPILabConfigPreset(4); CHECK(!c.disorder && c.tlsrec == 2 && c.multiCount == 4);
    c = YMDPILabConfigPreset(5); CHECK(c.udpMode == 1 && !c.engine);
    c = YMDPILabConfigPreset(8);
    c.ttl = -1; c.udpTTL = 999; c.multiCount = INT_MAX; c.step = 0; c.pauseMs = 999; c.fastTail = 2; c.udpPauseMs = 300;
    YMDPILabConfigClamp(&c); CHECK(c.ttl == 1 && c.udpTTL == 8 && c.multiCount == 12 && c.step == 1 && c.pauseMs == 100 && !c.fastTail && c.udpPauseMs == 10);
    unsigned state = 0xa13a13; YMDPILabHello h;
    for (size_t trial = 0; trial < 20000; ++trial) {
        size_t length = trial % 512;
        for (size_t i = 0; i < length; ++i) { state = state * 1664525u + 1013904223u; source[i] = (uint8_t)(state >> 24); }
        if (length) source[0] = 22;
        YMDPILabParseResult result = YMDPILabParse(source, length, flat, sizeof(flat), &h, &c);
        CHECK(result >= YMDPILabReady && result <= YMDPILabNotAllowed);
        if (result != YMDPILabReady) CHECK(h.inputLength == 0 && h.flatLength == 0 && h.hostname[0] == 0);
    }
    /* Mutate a valid Hello to exercise nested vector lengths and valid prefixes. */
    c = YMDPILabConfigPreset(1);
    size_t n = makeHello("rr3.googlevideo.com", 29, true, true);
    size_t length = frame(payload, n, 16384, 1);
    memcpy(copy, source, length);
    for (size_t trial = 0; trial < 12000; ++trial) {
        memcpy(source, copy, length); state = state * 1664525u + 1013904223u;
        size_t position = state % length; state = state * 1664525u + 1013904223u;
        source[position] = (uint8_t)(state >> 24);
        YMDPILabParseResult result = YMDPILabParse(source, length, flat, sizeof(flat), &h, &c);
        CHECK(result >= YMDPILabReady && result <= YMDPILabNotAllowed);
        if (result == YMDPILabReady) {
            CHECK(h.inputLength <= length && h.flatLength <= sizeof(flat) && h.handshakeLength <= h.flatLength);
            YMDPILabPlan plan; CHECK(YMDPILabBuild(source, flat, &h, &c, wire, sizeof(wire), &plan));
            size_t records; CHECK(unframe(wire, plan.wireLength, h.version[1], &records) == h.flatLength);
            CHECK(memcmp(rebuilt, flat, h.flatLength) == 0);
        } else CHECK(!h.inputLength && !h.flatLength && !h.hostname[0]);
    }
}
int main(void) {
    testConfigAndFuzz(); testHosts(); testPlans(); testPartialAndInvalid();
    printf("DPI Lab TLS/config: PASS (%lu checks)\n", checks); return 0;
}
