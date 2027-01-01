#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../Files/Headers/YMA13TLSClientHello.h"

typedef struct {
    uint8_t bytes[20000];
    size_t length;
    size_t extensionsLengthOffset;
    size_t serverNameOffset;
} Hello;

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

static void addExtension(Hello *hello, uint16_t type, const uint8_t *data, size_t length) {
    CHECK(length <= 65535 && hello->length + 4 + length <= sizeof(hello->bytes));
    put16(hello->bytes + hello->length, type);
    put16(hello->bytes + hello->length + 2, length);
    hello->length += 4;
    if (length) memcpy(hello->bytes + hello->length, data, length);
    hello->length += length;
}

static void finishHello(Hello *hello) {
    size_t handshakeLength = hello->length - 9;
    put16(hello->bytes + 3, hello->length - 5);
    hello->bytes[6] = (uint8_t)(handshakeLength >> 16);
    hello->bytes[7] = (uint8_t)(handshakeLength >> 8);
    hello->bytes[8] = (uint8_t)handshakeLength;
    put16(hello->bytes + hello->extensionsLengthOffset,
          hello->length - hello->extensionsLengthOffset - 2);
}

static Hello makeHello(const char *host, bool tls13) {
    Hello hello;
    uint8_t sni[1024];
    const uint8_t versions[] = {4, 3, 4, 3, 3};
    const uint8_t pskModes[] = {1, 1};
    const uint8_t groups[] = {0, 2, 0, 29};
    const uint8_t signatures[] = {0, 4, 8, 4, 4, 3};
    const uint8_t alpn[] = {0, 3, 2, 'h', '2'};
    uint8_t keyShares[38] = {0, 36, 0, 29, 0, 32};
    size_t hostLength = strlen(host);
    memset(&hello, 0, sizeof(hello));
    CHECK(hostLength + 5 <= sizeof(sni));
    hello.bytes[0] = 22;
    hello.bytes[1] = 3;
    hello.bytes[2] = 1;
    hello.bytes[5] = 1;
    hello.bytes[9] = 3;
    hello.bytes[10] = 3;
    memset(hello.bytes + 11, 0x55, 32);
    hello.bytes[43] = 0; /* Empty legacy session ID. */
    put16(hello.bytes + 44, 4);
    hello.bytes[46] = 0x13; hello.bytes[47] = 1;
    hello.bytes[48] = 0xc0; hello.bytes[49] = 0x2f;
    hello.bytes[50] = 1; hello.bytes[51] = 0;
    hello.extensionsLengthOffset = 52;
    hello.length = 54;
    put16(sni, hostLength + 3);
    sni[2] = 0;
    put16(sni + 3, hostLength);
    memcpy(sni + 5, host, hostLength);
    hello.serverNameOffset = hello.length + 9;
    addExtension(&hello, 0, sni, hostLength + 5);
    addExtension(&hello, 10, groups, sizeof(groups));
    addExtension(&hello, 13, signatures, sizeof(signatures));
    addExtension(&hello, 16, alpn, sizeof(alpn));
    if (tls13) {
        addExtension(&hello, 43, versions, sizeof(versions));
        addExtension(&hello, 45, pskModes, sizeof(pskModes));
        memset(keyShares + 6, 0x42, 32);
        addExtension(&hello, 51, keyShares, sizeof(keyShares));
    }
    finishHello(&hello);
    return hello;
}

static bool parseUnchanged(const uint8_t *bytes, size_t length, YMA13TLSClientHelloInfo *out) {
    uint8_t before[20000];
    bool parsed;
    CHECK(length <= sizeof(before));
    memcpy(before, bytes, length);
    out->splitOffset = 999;
    out->clientHelloEnd = 999;
    out->serverNameOffset = 999;
    out->serverNameLength = 999;
    parsed = YMA13TLSParseClientHello(bytes, length, out);
    CHECK(memcmp(before, bytes, length) == 0);
    if (!parsed) {
        CHECK(!out->splitOffset && !out->clientHelloEnd &&
              !out->serverNameOffset && !out->serverNameLength);
    } else {
        CHECK(out->clientHelloEnd == length);
        CHECK(out->serverNameOffset < out->splitOffset);
        CHECK(out->splitOffset < out->serverNameOffset + out->serverNameLength);
        CHECK(out->serverNameLength <= length - out->serverNameOffset);
        CHECK(YMA13TLSHostIsAllowed(bytes + out->serverNameOffset, out->serverNameLength));
    }
    return parsed;
}

static void expectValid(const char *host, bool tls13) {
    static const struct {
        const char *suffix;
        const char *right;
        YMA13TLSHostPolicyKind policy;
    } fragments[] = {
        {"googlevideo.com", "video.com", YMA13TLSHostPolicyMedia},
        {"youtube.com", "tube.com", YMA13TLSHostPolicyLight},
        {"ytimg.com", "mg.com", YMA13TLSHostPolicyLight},
        {"youtu.be", "tu.be", YMA13TLSHostPolicyLight},
        {"ggpht.com", "ht.com", YMA13TLSHostPolicyLight},
        {"youtubei.googleapis.com", "ubei.googleapis.com", YMA13TLSHostPolicyAPI}
    };
    Hello hello = makeHello(host, tls13);
    YMA13TLSClientHelloInfo info;
    YMA13TLSHostMatch match;
    CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    CHECK(info.serverNameOffset == hello.serverNameOffset);
    CHECK(info.serverNameLength == strlen(host));
    /* Verify literal suffix fragments, including long and mixed-case hosts. */
    char lower[256];
    size_t i;
    size_t hostLength = strlen(host);
    size_t suffixOffset = 0;
    const char *right = NULL;
    YMA13TLSHostPolicyKind expectedPolicy = YMA13TLSHostPolicyNone;
    CHECK(hostLength < sizeof(lower));
    for (i = 0; i <= hostLength; ++i) lower[i] = (char)YMA13TLSASCIILower((uint8_t)host[i]);
    for (i = 0; i < sizeof(fragments) / sizeof(fragments[0]); ++i) {
        size_t suffixLength = strlen(fragments[i].suffix);
        if (hostLength < suffixLength) continue;
        suffixOffset = hostLength - suffixLength;
        if (strcmp(lower + suffixOffset, fragments[i].suffix) != 0) continue;
        if (suffixOffset && lower[suffixOffset - 1] != '.') continue;
        right = fragments[i].right;
        expectedPolicy = fragments[i].policy;
        break;
    }
    CHECK(right != NULL);
    CHECK(info.splitOffset == hello.serverNameOffset + hostLength - strlen(right));
    CHECK(info.splitOffset > hello.serverNameOffset + suffixOffset);
    CHECK(strcmp(lower + (info.splitOffset - hello.serverNameOffset), right) == 0);
    CHECK(YMA13TLSMatchHost((const uint8_t *)host, hostLength, &match));
    CHECK(match.policy == expectedPolicy);
    CHECK(hello.serverNameOffset + match.splitOffset == info.splitOffset);
}

static void expectInvalid(Hello *hello) {
    YMA13TLSClientHelloInfo info;
    CHECK(!parseUnchanged(hello->bytes, hello->length, &info));
}

static size_t extensionOffset(const Hello *hello, uint16_t type) {
    size_t offset = hello->extensionsLengthOffset + 2;
    while (offset + 4 <= hello->length) {
        if (YMA13TLSReadU16(hello->bytes + offset) == type) return offset;
        offset += 4 + YMA13TLSReadU16(hello->bytes + offset + 2);
    }
    CHECK(false);
    return 0;
}

int main(void) {
    static const char *const valid[] = {
        "googlevideo.com", "r1---sn-123.googlevideo.com", "youtube.com",
        "m.YoUtUbE.CoM", "ytimg.com", "i.ytimg.com", "youtu.be",
        "a.youtu.be", "ggpht.com", "lh3.ggpht.com",
        "rr1---sn-abcdefghijklmnopqrstuvwxyz.GoogleVideo.Com",
        "youtubei.googleapis.com", "YouTubeI.GoogleAPIs.Com",
        "googlevideo.com.youtube.com", "youtube.com.googlevideo.com",
        "youtubei.googleapis.com.googlevideo.com"
    };
    static const char *const invalid[] = {
        "evilgooglevideo.com", "youtube.com.evil.org", "notyoutube.com",
        ".youtube.com", "a..youtube.com", "-a.youtube.com",
        "a-.youtube.com", "a_.youtube.com", "a.youtube.com.",
        "youtube.comm", "127.0.0.1", "", "googleapis.com", "other.googleapis.com",
        "foo.youtubei.googleapis.com", "notyoutubei.googleapis.com",
        "youtubei.googleapis.com.evil.org", "youtubei.googleapis.comm",
        "youtubei.googleapis.com.", "accounts.google.com",
        "oauth2.googleapis.com", "www.googleapis.com"
    };
    const uint16_t echTypes[] = {0xfe0d, 0xffce, 0xfd00};
    Hello base = makeHello("r1---sn-123.googlevideo.com", true);
    Hello hello;
    YMA13TLSClientHelloInfo info;
    size_t i;
    size_t offset;
    uint32_t randomState = 0x7ca43d21U;
    uint8_t zeros[17000] = {0};
    uint8_t psk[44] = {0, 7, 0, 1, 't', 0, 0, 0, 0, 0, 33, 32};
    uint8_t statusRequest[5] = {1, 0, 0, 0, 0};
    uint8_t recordLimit[2] = {0, 64};
    uint8_t alps[5] = {0, 3, 2, 'h', '2'};
    char longHost[256];

    CHECK(!YMA13TLSParseClientHello(NULL, 0, &info));
    CHECK(!info.splitOffset && !info.clientHelloEnd);
    CHECK(!YMA13TLSParseClientHello(base.bytes, base.length, NULL));
    CHECK(YMA13TLSInteriorSplit(15, 0) == 7);
    CHECK(YMA13TLSInteriorSplit(15, 15) == 7);
    CHECK(YMA13TLSInteriorSplit(15, (size_t)-1) == 7);
    CHECK(YMA13TLSInteriorSplit(15, 6) == 6);
    CHECK(YMA13TLSInteriorSplit(1, 0) == 0);
    CHECK(YMA13TLSInteriorSplit(0, 0) == 0);
    CHECK(YMA13TLSHostPolicy((const uint8_t *)"r1.googlevideo.com", 18) == YMA13TLSHostPolicyMedia);
    CHECK(YMA13TLSHostPolicy((const uint8_t *)"i.ytimg.com", 11) == YMA13TLSHostPolicyLight);
    CHECK(YMA13TLSHostPolicy((const uint8_t *)"youtubei.googleapis.com", 23) == YMA13TLSHostPolicyAPI);
    CHECK(YMA13TLSHostPolicy((const uint8_t *)"x.youtubei.googleapis.com", 25) == YMA13TLSHostPolicyNone);
    CHECK(YMA13TLSHostSplitOffset((const uint8_t *)"youtube.com", 11) == 3);
    CHECK(YMA13TLSHostSplitOffset((const uint8_t *)"notyoutube.com", 14) == 0);
    {
        YMA13TLSHostMatch match = {999, YMA13TLSHostPolicyMedia};
        CHECK(!YMA13TLSMatchHost((const uint8_t *)"accounts.google.com", 19, &match));
        CHECK(!match.splitOffset && match.policy == YMA13TLSHostPolicyNone);
        CHECK(!YMA13TLSMatchHost((const uint8_t *)"youtube.com", 11, NULL));
        CHECK(!YMA13TLSValidDNSHost(NULL, 11));
        CHECK(!YMA13TLSValidDNSHost((const uint8_t *)"", 0));
    }
    CHECK(YMA13TLSParseClientHelloDetailed(base.bytes, base.length, &info) == YMA13TLSParseOK);
    CHECK(YMA13TLSParseClientHelloDetailed(NULL, 0, &info) == YMA13TLSParseNotClientHello);
    CHECK(!info.splitOffset && !info.serverNameOffset);
    for (i = 1; i < base.length; ++i) {
        CHECK(YMA13TLSParseClientHelloDetailed(base.bytes, i, &info) == YMA13TLSParsePartial);
        CHECK(!info.splitOffset && !info.serverNameLength);
    }
    hello = base; hello.bytes[0] = 0x17;
    CHECK(YMA13TLSParseClientHelloDetailed(hello.bytes, hello.length, &info) == YMA13TLSParseNotClientHello);
    hello = makeHello("accounts.google.com", true);
    CHECK(YMA13TLSParseClientHelloDetailed(hello.bytes, hello.length, &info) == YMA13TLSParseNotAllowlisted);
    CHECK(!info.splitOffset && !info.clientHelloEnd);
    hello = base; addExtension(&hello, 0x1234, NULL, 0); finishHello(&hello);
    CHECK(YMA13TLSParseClientHelloDetailed(hello.bytes, hello.length, &info) == YMA13TLSParseUnknownExtension);
    CHECK(!info.splitOffset && !info.serverNameOffset);
    hello = base; addExtension(&hello, 0xfe0d, NULL, 0); finishHello(&hello);
    CHECK(YMA13TLSParseClientHelloDetailed(hello.bytes, hello.length, &info) == YMA13TLSParseUnsupported);
    CHECK(!info.splitOffset && !info.serverNameLength);
    hello = base; hello.bytes[hello.serverNameOffset] = '-';
    CHECK(YMA13TLSParseClientHelloDetailed(hello.bytes, hello.length, &info) == YMA13TLSParseUnsupported);
    CHECK(!info.splitOffset && !info.clientHelloEnd);
    /* One complete TLS record carrying only a fragment of a larger CH. */
    hello = base; hello.length = 32; put16(hello.bytes + 3, hello.length - 5);
    CHECK(YMA13TLSParseClientHelloDetailed(hello.bytes, hello.length, &info) == YMA13TLSParsePartial);
    CHECK(!info.splitOffset && !info.serverNameLength);
    hello = base; memcpy(hello.bytes + hello.length, base.bytes, base.length); hello.length *= 2;
    CHECK(YMA13TLSParseClientHelloDetailed(hello.bytes, hello.length, &info) == YMA13TLSParseUnsupported);
    for (i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
        expectValid(valid[i], false);
        expectValid(valid[i], true);
    }
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        hello = makeHello(invalid[i], true);
        expectInvalid(&hello);
    }
    memset(longHost, 'a', 63);
    strcpy(longHost + 63, ".youtube.com");
    expectValid(longHost, true);
    memset(longHost, 'a', 64);
    strcpy(longHost + 64, ".youtube.com");
    hello = makeHello(longHost, true);
    expectInvalid(&hello);
    /* Maximum legal DNS length: the split stays within google|video.com
     * despite 238 bytes preceding the suffix. */
    memset(longHost, 'a', 253);
    longHost[63] = longHost[127] = longHost[191] = longHost[237] = '.';
    memcpy(longHost + 238, "googlevideo.com", 15);
    longHost[253] = 0;
    expectValid(longHost, false);
    expectValid(longHost, true);
    memset(longHost, 'a', 254); longHost[254] = 0;
    CHECK(!YMA13TLSHostIsAllowed((const uint8_t *)longHost, 254));

    for (i = 0; i < base.length; ++i) CHECK(!parseUnchanged(base.bytes, i, &info));
    hello = base; hello.bytes[hello.length++] = 0; expectInvalid(&hello);
    hello = base; memcpy(hello.bytes + hello.length, base.bytes, base.length);
    hello.length *= 2; expectInvalid(&hello);
    for (i = 0; i < 11; ++i) {
        hello = base; hello.bytes[i] ^= 1; expectInvalid(&hello);
    }
    hello = base; hello.bytes[2] = 4; expectInvalid(&hello);
    hello = base; hello.bytes[43] = 33; expectInvalid(&hello);
    hello = base; hello.bytes[45] = 3; expectInvalid(&hello);
    hello = base; hello.bytes[50] = 2; expectInvalid(&hello);
    hello = base; hello.bytes[51] = 1; expectInvalid(&hello);
    hello = base; ++hello.bytes[53]; expectInvalid(&hello);
    hello = base; hello.bytes[hello.serverNameOffset + 2] = 0; expectInvalid(&hello);
    hello = base; hello.bytes[hello.serverNameOffset + 2] = 0x80; expectInvalid(&hello);
    hello = base; ++hello.bytes[hello.serverNameOffset - 4]; expectInvalid(&hello);
    hello = base; ++hello.bytes[hello.serverNameOffset - 1]; expectInvalid(&hello);
    hello = base; hello.bytes[hello.serverNameOffset - 3] = 1; expectInvalid(&hello);
    hello = base; put16(hello.bytes + 56, 65535); expectInvalid(&hello);

    for (i = 0; i < sizeof(echTypes) / sizeof(echTypes[0]); ++i) {
        hello = base; addExtension(&hello, echTypes[i], NULL, 0);
        finishHello(&hello); expectInvalid(&hello);
    }
    hello = base; offset = extensionOffset(&hello, 0);
    addExtension(&hello, 0, hello.bytes + offset + 4, YMA13TLSReadU16(hello.bytes + offset + 2));
    finishHello(&hello); expectInvalid(&hello);
    hello = base; addExtension(&hello, 0x0a0a, NULL, 0); addExtension(&hello, 0x0a0a, NULL, 0);
    finishHello(&hello); expectInvalid(&hello);
    hello = base; hello.bytes[hello.length++] = 0; hello.bytes[hello.length++] = 1;
    finishHello(&hello); expectInvalid(&hello);
    hello = base; offset = extensionOffset(&hello, 43); hello.bytes[offset + 6] = 5; expectInvalid(&hello);
    hello = base; offset = extensionOffset(&hello, 43); hello.bytes[offset + 8] = 4; expectInvalid(&hello);
    hello = base; offset = extensionOffset(&hello, 43); hello.bytes[offset + 4] = 3; expectInvalid(&hello);
    hello = base; offset = extensionOffset(&hello, 43);
    hello.bytes[offset + 5] = 0x0a; hello.bytes[offset + 6] = 0x0a;
    hello.bytes[offset + 8] = 4;
    CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    hello = base; offset = extensionOffset(&hello, 51); ++hello.bytes[offset + 5]; expectInvalid(&hello);
    hello = base; offset = extensionOffset(&hello, 51); ++hello.bytes[offset + 7]; expectInvalid(&hello);
    hello = base; offset = extensionOffset(&hello, 16); hello.bytes[offset + 6] = 0; expectInvalid(&hello);
    hello = base; addExtension(&hello, 0xaaaa, zeros, 2); finishHello(&hello);
    CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    hello = base; addExtension(&hello, 21, zeros, 10); finishHello(&hello);
    CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    hello.bytes[hello.length - 1] = 1; expectInvalid(&hello);
    hello = base; addExtension(&hello, 41, psk, sizeof(psk)); finishHello(&hello);
    CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    hello.bytes[hello.length - 33] = 31; expectInvalid(&hello);
    hello = base; psk[3] = 2; addExtension(&hello, 41, psk, sizeof(psk));
    finishHello(&hello); expectInvalid(&hello); psk[3] = 1;
    hello = base; addExtension(&hello, 41, psk, sizeof(psk));
    addExtension(&hello, 0xaaaa, NULL, 0); finishHello(&hello); expectInvalid(&hello);
    hello = base;
    for (i = 0; i < 16; ++i) addExtension(&hello, (uint16_t)(0x0a0a + i * 0x1010), zeros, 1);
    finishHello(&hello); CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    addExtension(&hello, 0x1234, NULL, 0); finishHello(&hello); expectInvalid(&hello);
    hello = base; addExtension(&hello, 5, statusRequest, sizeof(statusRequest));
    finishHello(&hello); CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    hello.bytes[hello.length - 3] = 1; expectInvalid(&hello);
    hello = base; addExtension(&hello, 28, recordLimit, sizeof(recordLimit));
    finishHello(&hello); CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    hello.bytes[hello.length - 1] = 63; expectInvalid(&hello);
    hello = base; addExtension(&hello, 35, zeros, 3);
    finishHello(&hello); CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    hello = base; addExtension(&hello, 17513, alps, sizeof(alps));
    finishHello(&hello); CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    hello.bytes[hello.length - 3] = 0; expectInvalid(&hello);
    hello = base; addExtension(&hello, 17613, alps, sizeof(alps));
    finishHello(&hello); CHECK(parseUnchanged(hello.bytes, hello.length, &info));

    hello = base;
    addExtension(&hello, 21, zeros, 16389 - hello.length - 4);
    finishHello(&hello);
    CHECK(parseUnchanged(hello.bytes, hello.length, &info));
    hello = base;
    addExtension(&hello, 21, zeros, 16390 - hello.length - 4);
    finishHello(&hello); expectInvalid(&hello);

    /* Mutation fuzzing checks that all successful offsets remain bounded, the
     * input remains byte-identical, and every rejection clears the output. */
    for (i = 0; i < 10000; ++i) {
        size_t changes;
        size_t j;
        hello = base;
        randomState = randomState * 1664525U + 1013904223U;
        changes = 1 + randomState % 4;
        for (j = 0; j < changes; ++j) {
            randomState = randomState * 1664525U + 1013904223U;
            offset = randomState % hello.length;
            randomState = randomState * 1664525U + 1013904223U;
            hello.bytes[offset] ^= (uint8_t)(1 + randomState % 255);
        }
        (void)parseUnchanged(hello.bytes, hello.length, &info);
    }
    printf("TLS ClientHello parser: %lu checks passed\n", checks);
    return 0;
}
