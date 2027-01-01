#ifndef YM_DPI_LAB_TLS_H
#define YM_DPI_LAB_TLS_H

#include <string.h>
#include "YMDPILabConfig.h"
#include "YMA13TLSClientHello.h"

/* Bounded first-flight buffering. No certificate or cryptographic parsing. */
enum { YMDPILabMaxInput = 131072, YMDPILabMaxHandshake = 131072,
       YMDPILabMaxWire = 131200, YMDPILabMaxCuts = 272 };
typedef enum {
    YMDPILabReady = 0, YMDPILabPartial, YMDPILabBypass, YMDPILabInvalid,
    YMDPILabTooLarge, YMDPILabNoSNI, YMDPILabNotAllowed
} YMDPILabParseResult;
typedef struct {
    size_t inputLength, flatLength, handshakeLength;
    size_t nameOffset, nameLength, suffixOffset, splitOffset;
    char hostname[254];
    uint8_t version[2];
    int policy;
    bool ech;
} YMDPILabHello;
typedef struct {
    size_t wireLength, helloEnd, nameOffset, nameLength, suffixOffset, splitOffset;
    size_t cuts[YMDPILabMaxCuts], cutCount, disorderEnd;
    bool transformed, light;
} YMDPILabPlan;

static inline void YMDPILabPut16(uint8_t *p, size_t n) {
    p[0] = (uint8_t)(n >> 8); p[1] = (uint8_t)n;
}

static inline size_t YMDPILabSuffixLength(const uint8_t *host, size_t length) {
    static const char *const suffixes[] = {
        "googlevideo.com", "youtube.com", "ytimg.com",
        "youtu.be", "ggpht.com", "youtubei.googleapis.com"
    };
    for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); ++i) {
        size_t n = strlen(suffixes[i]);
        if (length < n || (length != n && host[length - n - 1] != '.')) continue;
        size_t j = 0;
        while (j < n && YMA13TLSASCIILower(host[length - n + j]) == (uint8_t)suffixes[i][j]) ++j;
        if (j == n) return n;
    }
    return 0;
}

/*
 * Reassemble only plaintext handshake records through the first full Hello.
 * Unknown extensions are length-delimited and intentionally opaque. The full
 * final source record is retained, including coalesced handshake payload.
 * Input after inputLength must be relayed unchanged after the prepared wire.
 */
static inline YMDPILabParseResult YMDPILabParse(const uint8_t *input, size_t length,
        uint8_t *flat, size_t capacity, YMDPILabHello *out, const YMDPILabConfig *config) {
    if (!out) return YMDPILabInvalid;
    memset(out, 0, sizeof(*out));
    if (!input || !flat || !config) return YMDPILabInvalid;
    if (length > YMDPILabMaxInput) return YMDPILabTooLarge;
    if (!length) return YMDPILabPartial;
    if (input[0] != 0x16) return YMDPILabBypass;
    size_t cursor = 0, filled = 0, helloLength = 0;
    uint8_t version[2] = {0};
    for (;;) {
        if (length - cursor < 5) return YMDPILabPartial;
        const uint8_t *record = input + cursor;
        if (record[0] != 0x16 || record[1] != 3 || record[2] < 1 || record[2] > 3) return YMDPILabBypass;
        if (!cursor) { version[0] = record[1]; version[1] = record[2]; }
        else if (version[0] != record[1] || version[1] != record[2]) return YMDPILabBypass;
        size_t payload = YMA13TLSReadU16(record + 3);
        if (!payload || payload > 16384) return YMDPILabInvalid;
        if (payload > YMDPILabMaxInput - cursor - 5) return YMDPILabTooLarge;
        if (payload > length - cursor - 5) return YMDPILabPartial;
        if (payload > capacity - (filled <= capacity ? filled : capacity) ||
            filled > YMDPILabMaxHandshake - payload) return YMDPILabTooLarge;
        memcpy(flat + filled, record + 5, payload);
        filled += payload; cursor += payload + 5;
        if (flat[0] != 1) return YMDPILabBypass;
        if (!helloLength && filled >= 4) {
            helloLength = 4 + ((size_t)flat[1] << 16) + ((size_t)flat[2] << 8) + flat[3];
            if (helloLength > YMDPILabMaxHandshake) return YMDPILabTooLarge;
            if (helloLength < 45) return YMDPILabInvalid;
        }
        if (helloLength && filled >= helloLength) break;
        if (cursor == length) return YMDPILabPartial;
    }
    if (flat[4] != 3 || flat[5] != 3) return YMDPILabBypass;
    size_t p = 38, n = flat[p++];
    if (n > 32 || n > helloLength - p) return YMDPILabInvalid;
    p += n;
    if (helloLength - p < 2) return YMDPILabInvalid;
    n = YMA13TLSReadU16(flat + p); p += 2;
    if (n < 2 || (n & 1) || n > helloLength - p) return YMDPILabInvalid;
    p += n;
    if (helloLength - p < 2 || flat[p] != 1 || flat[p + 1] != 0) return YMDPILabInvalid;
    p += 2;
    size_t nameOffset = 0, nameLength = 0;
    bool sawSNI = false, ech = false;
    if (p != helloLength) {
        if (helloLength - p < 2) return YMDPILabInvalid;
        n = YMA13TLSReadU16(flat + p); p += 2;
        if (n != helloLength - p) return YMDPILabInvalid;
        while (p < helloLength) {
            if (helloLength - p < 4) return YMDPILabInvalid;
            unsigned type = YMA13TLSReadU16(flat + p);
            n = YMA13TLSReadU16(flat + p + 2); p += 4;
            if (n > helloLength - p) return YMDPILabInvalid;
            if (type == 0xfe0d || type == 0xffce || type == 0xfd00) ech = true;
            if (!type) {
                if (sawSNI || n < 2 || YMA13TLSReadU16(flat + p) != n - 2) return YMDPILabInvalid;
                sawSNI = true;
                size_t q = p + 2, end = p + n;
                while (q < end) {
                    if (end - q < 3) return YMDPILabInvalid;
                    unsigned nameType = flat[q]; size_t nameSize = YMA13TLSReadU16(flat + q + 1); q += 3;
                    if (!nameSize || nameSize > end - q) return YMDPILabInvalid;
                    if (!nameType) {
                        if (nameOffset || !YMA13TLSValidDNSHost(flat + q, nameSize)) return YMDPILabInvalid;
                        nameOffset = q; nameLength = nameSize;
                    }
                    q += nameSize;
                }
            }
            p += n;
        }
    }
    YMDPILabHello hello = {0};
    hello.inputLength = cursor; hello.flatLength = filled; hello.handshakeLength = helloLength;
    hello.version[0] = version[0]; hello.version[1] = version[1]; hello.ech = ech;
    hello.nameOffset = nameOffset; hello.nameLength = nameLength;
    if (!nameOffset) {
        if (!config->generic) return YMDPILabNoSNI;
        memcpy(hello.hostname, "no-sni", 7);
        hello.splitOffset = helloLength / 2;
    } else {
        YMA13TLSHostMatch match;
        if (!YMA13TLSMatchHost(flat + nameOffset, nameLength, &match)) return YMDPILabNotAllowed;
        if ((match.policy == YMA13TLSHostPolicyAPI && !config->api) ||
            (match.policy == YMA13TLSHostPolicyLight && config->otherPolicy == YMDPILabOtherBypass)) return YMDPILabNotAllowed;
        hello.policy = match.policy;
        hello.splitOffset = nameOffset + match.splitOffset;
        hello.suffixOffset = nameOffset + nameLength - YMDPILabSuffixLength(flat + nameOffset, nameLength);
        memcpy(hello.hostname, flat + nameOffset, nameLength);
    }
    *out = hello;
    return YMDPILabReady;
}

static inline bool YMDPILabAddCut(size_t *cuts, size_t *count, size_t capacity, size_t cut, size_t end) {
    if (!cut || cut >= end) return true;
    size_t i = 0;
    while (i < *count && cuts[i] < cut) ++i;
    if (i < *count && cuts[i] == cut) return true;
    if (*count >= capacity) return false;
    memmove(cuts + i + 1, cuts + i, (*count - i) * sizeof(*cuts));
    cuts[i] = cut; ++*count; return true;
}

/* Map a payload boundary to the next byte carrying that payload. */
static inline size_t YMDPILabMapOffset(size_t offset, const size_t *records, size_t count) {
    size_t headers = 1;
    for (size_t i = 0; i < count; ++i) if (records[i] <= offset) ++headers;
    return offset + headers * 5;
}

/* Untransformed mapping through existing headers, including fragmented SNI. */
static inline size_t YMDPILabMapOriginal(const uint8_t *input, size_t length, size_t offset) {
    size_t p = 0, payload = 0;
    while (p < length) {
        size_t n = YMA13TLSReadU16(input + p + 3);
        if (offset < payload + n) return p + 5 + offset - payload;
        payload += n; p += 5 + n;
    }
    return length;
}

/*
 * Transform record framing only. Never alter the already-hashed handshake.
 * cuts are wire-byte send boundaries, independently of TLS record boundaries.
 * Output/input/flat must be separate buffers owned by the proxy session.
 */
static inline bool YMDPILabBuild(const uint8_t *input, const uint8_t *flat,
        const YMDPILabHello *hello, const YMDPILabConfig *config,
        uint8_t *wire, size_t capacity, YMDPILabPlan *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!input || !flat || !hello || !config || !wire ||
        hello->inputLength < 6 || hello->inputLength > YMDPILabMaxInput ||
        !hello->flatLength || hello->flatLength > YMDPILabMaxHandshake ||
        hello->handshakeLength < 45 || hello->handshakeLength > hello->flatLength ||
        !hello->splitOffset || hello->splitOffset >= hello->handshakeLength ||
        hello->nameLength > 253 || hello->nameOffset > hello->handshakeLength ||
        hello->nameLength > hello->handshakeLength - hello->nameOffset ||
        (hello->nameOffset && (hello->suffixOffset < hello->nameOffset ||
         hello->suffixOffset >= hello->splitOffset))) return false;
    YMDPILabConfig c = *config; YMDPILabConfigClamp(&c);
    bool light = hello->policy == YMA13TLSHostPolicyAPI ||
        (hello->policy == YMA13TLSHostPolicyLight && c.otherPolicy == YMDPILabOtherLight);
    if (light) { c.disorder = false; c.fastTail = 0; }
    size_t records[32], recordCount = 0;
    size_t end = hello->flatLength, split = hello->splitOffset;
    size_t name = hello->nameOffset, nameEnd = name + hello->nameLength;
    if (c.tlsrec) {
        switch (c.tlsrec) {
            case YMDPILabRecordSuffix2:
                if (!YMDPILabAddCut(records, &recordCount, 32, split, end)) return false;
                break;
            case YMDPILabRecord1:
                if (!YMDPILabAddCut(records, &recordCount, 32, 1, end)) return false;
                break;
            case YMDPILabRecord5:
                if (!YMDPILabAddCut(records, &recordCount, 32, 5, end)) return false;
                break;
            case YMDPILabRecordMulti3:
                if (!YMDPILabAddCut(records, &recordCount, 32, 1, end) ||
                    !YMDPILabAddCut(records, &recordCount, 32, split, end)) return false;
                break;
            case YMDPILabRecordMulti5:
                if (!YMDPILabAddCut(records, &recordCount, 32, 1, end) ||
                    !YMDPILabAddCut(records, &recordCount, 32, 4, end) ||
                    !YMDPILabAddCut(records, &recordCount, 32, split, end) ||
                    !YMDPILabAddCut(records, &recordCount, 32, nameEnd ? nameEnd - 1 : split + 1, end)) return false;
                break;
            case YMDPILabRecordMulti8:
                if (!YMDPILabAddCut(records, &recordCount, 32, 1, end) ||
                    !YMDPILabAddCut(records, &recordCount, 32, 2, end) ||
                    !YMDPILabAddCut(records, &recordCount, 32, 4, end) ||
                    !YMDPILabAddCut(records, &recordCount, 32, 5, end) ||
                    !YMDPILabAddCut(records, &recordCount, 32, name ? name : split - 1, end) ||
                    !YMDPILabAddCut(records, &recordCount, 32, split, end) ||
                    !YMDPILabAddCut(records, &recordCount, 32, nameEnd ? nameEnd - 1 : split + 1, end)) return false;
                break;
            default: return false;
        }
        /* Large PQ handshakes still obey TLSPlaintext.length <= 2^14. */
        size_t start = 0;
        while (start < end) {
            size_t next = end;
            for (size_t i = 0; i < recordCount; ++i) if (records[i] > start) { next = records[i]; break; }
            if (next - start > 16384) {
                if (!YMDPILabAddCut(records, &recordCount, 32, start + 16384, end)) return false;
                start += 16384;
            } else start = next;
        }
    }
    size_t wireLength = c.tlsrec ? end + (recordCount + 1) * 5 : hello->inputLength;
    if (wireLength > capacity || wireLength > YMDPILabMaxWire) return false;
    uintptr_t w = (uintptr_t)wire, f = (uintptr_t)flat, s = (uintptr_t)input;
    if ((w >= f ? w - f < end : f - w < wireLength) ||
        (w >= s ? w - s < hello->inputLength : s - w < wireLength)) return false;
    YMDPILabPlan plan = {0};
    plan.wireLength = wireLength; plan.light = light; plan.transformed = c.tlsrec != 0;
    if (c.tlsrec) {
        plan.splitOffset = YMDPILabMapOffset(split, records, recordCount);
        plan.nameOffset = name ? YMDPILabMapOffset(name, records, recordCount) : 0;
        plan.suffixOffset = name ? YMDPILabMapOffset(hello->suffixOffset, records, recordCount) : 0;
        plan.helloEnd = hello->handshakeLength == end ? wireLength : YMDPILabMapOffset(hello->handshakeLength, records, recordCount);
    } else {
        plan.splitOffset = YMDPILabMapOriginal(input, hello->inputLength, split);
        plan.nameOffset = name ? YMDPILabMapOriginal(input, hello->inputLength, name) : 0;
        plan.suffixOffset = name ? YMDPILabMapOriginal(input, hello->inputLength, hello->suffixOffset) : 0;
        plan.helloEnd = YMDPILabMapOriginal(input, hello->inputLength, hello->handshakeLength);
    }
    size_t mappedNameEnd = name ? (c.tlsrec ? YMDPILabMapOffset(nameEnd, records, recordCount) :
        YMDPILabMapOriginal(input, hello->inputLength, nameEnd)) : plan.helloEnd / 2;
    plan.nameLength = name ? mappedNameEnd - plan.nameOffset : 0;
    size_t cut = 0;
    switch (c.split) {
        case YMDPILabSplitOff: break;
        case YMDPILabSplit1: cut = 1; break;
        case YMDPILabSplit2: cut = 2; break;
        case YMDPILabSplitSuffix: cut = plan.splitOffset; break;
        case YMDPILabSplitEnd: cut = mappedNameEnd; break;
        case YMDPILabSplitCount: {
            size_t slot = plan.splitOffset * (size_t)c.multiCount / plan.helloEnd;
            if (!slot) slot = 1;
            if (slot >= (size_t)c.multiCount) slot = (size_t)c.multiCount - 1;
            for (int i = 1; i < c.multiCount; ++i)
                if (!YMDPILabAddCut(plan.cuts, &plan.cutCount, YMDPILabMaxCuts,
                    (size_t)i == slot ? plan.splitOffset :
                    plan.helloEnd * (size_t)i / (size_t)c.multiCount, wireLength)) return false;
            break;
        }
        case YMDPILabSplitStep: {
            size_t from = name ? name : split, to = name ? nameEnd : split + 1;
            for (size_t i = from; i < to; i += (size_t)c.step) {
                size_t mapped = c.tlsrec ? YMDPILabMapOffset(i, records, recordCount) :
                    YMDPILabMapOriginal(input, hello->inputLength, i);
                if (!YMDPILabAddCut(plan.cuts, &plan.cutCount, YMDPILabMaxCuts, mapped, wireLength)) return false;
            }
            if (!YMDPILabAddCut(plan.cuts, &plan.cutCount, YMDPILabMaxCuts, mappedNameEnd, wireLength)) return false;
            break;
        }
        default: return false;
    }
    if (!YMDPILabAddCut(plan.cuts, &plan.cutCount, YMDPILabMaxCuts, cut, wireLength)) return false;
    if (c.disorder) {
        switch (c.disorderPoint) {
            case YMDPILabDisorder1: plan.disorderEnd = 1; break;
            case YMDPILabDisorder2: plan.disorderEnd = 2; break;
            case YMDPILabDisorderBeforeSNI: plan.disorderEnd = plan.nameOffset ? plan.nameOffset : plan.splitOffset; break;
            case YMDPILabDisorderSuffix: plan.disorderEnd = plan.splitOffset; break;
            case YMDPILabDisorder1Suffix:
                plan.disorderEnd = plan.splitOffset;
                if (!YMDPILabAddCut(plan.cuts, &plan.cutCount, YMDPILabMaxCuts, 1, wireLength)) return false;
                break;
            default: return false;
        }
        if (!YMDPILabAddCut(plan.cuts, &plan.cutCount, YMDPILabMaxCuts, plan.disorderEnd, wireLength)) return false;
    }
    if (c.tlsrec) {
        size_t source = 0, dest = 0;
        for (size_t i = 0; i <= recordCount; ++i) {
            size_t next = i < recordCount ? records[i] : end;
            wire[dest] = 0x16; wire[dest + 1] = hello->version[0]; wire[dest + 2] = hello->version[1];
            YMDPILabPut16(wire + dest + 3, next - source);
            memcpy(wire + dest + 5, flat + source, next - source);
            dest += 5 + next - source; source = next;
        }
    } else memcpy(wire, input, wireLength);
    *out = plan; return true;
}

#endif /* YM_DPI_LAB_TLS_H */
