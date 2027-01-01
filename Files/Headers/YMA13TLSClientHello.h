#ifndef YM_A13_TLS_CLIENT_HELLO_H
#define YM_A13_TLS_CLIENT_HELLO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * A conservative, allocation-free parser for the first outbound TLS message.
 * Offsets are relative to bytes, including the five-byte TLS record header.
 * The caller must copy/flatten an iovec before calling this function.
 *
 * Only one complete, unencrypted ClientHello in one complete TLS record is
 * supported. Fragmented handshakes, extra/coalesced records, ECH/ESNI, unknown
 * non-GREASE extensions and unsupported forms must be forwarded unchanged.
 * This parser never changes the input or creates new TLS records.
 */
typedef struct {
    size_t splitOffset;
    size_t clientHelloEnd;
    size_t serverNameOffset;
    size_t serverNameLength;
} YMA13TLSClientHelloInfo;

typedef enum {
    YMA13TLSHostPolicyNone = 0,
    YMA13TLSHostPolicyMedia,
    YMA13TLSHostPolicyLight,
    YMA13TLSHostPolicyAPI
} YMA13TLSHostPolicyKind;

typedef enum {
    YMA13TLSParseOK = 0,
    YMA13TLSParseNotClientHello,
    YMA13TLSParsePartial,
    YMA13TLSParseNotAllowlisted,
    YMA13TLSParseUnknownExtension,
    YMA13TLSParseUnsupported
} YMA13TLSParseResult;

static inline uint16_t YMA13TLSReadU16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint8_t YMA13TLSASCIILower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
}

static inline bool YMA13TLSIsDNSAlnum(uint8_t c) {
    c = YMA13TLSASCIILower(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

/* The returned boundary is strictly inside the suffix, even for long CDN names. */
static inline size_t YMA13TLSInteriorSplit(size_t suffixLength, size_t preferred) {
    if (suffixLength < 2) return 0;
    return preferred > 0 && preferred < suffixLength ? preferred : suffixLength / 2;
}

typedef struct {
    /* Byte offset within the hostname, rather than the enclosing record. */
    size_t splitOffset;
    YMA13TLSHostPolicyKind policy;
} YMA13TLSHostMatch;

static inline bool YMA13TLSValidDNSHost(const uint8_t *host, size_t length) {
    size_t labelLength = 0;
    size_t i;
    if (!host || !length || length > 253) return false;
    for (i = 0; i < length; ++i) {
        uint8_t c = host[i];
        if (c == '.') {
            if (!labelLength || !YMA13TLSIsDNSAlnum(host[i - 1])) return false;
            labelLength = 0;
        } else {
            if (!YMA13TLSIsDNSAlnum(c) && c != '-') return false;
            if (!labelLength && !YMA13TLSIsDNSAlnum(c)) return false;
            if (++labelLength > 63) return false;
        }
    }
    return labelLength && YMA13TLSIsDNSAlnum(host[length - 1]);
}

static inline bool YMA13TLSMatchHost(const uint8_t *host, size_t length,
                                    YMA13TLSHostMatch *match) {
    static const struct {
        const char *suffix;
        uint8_t length, split;
        bool subdomains;
        YMA13TLSHostPolicyKind policy;
    } suffixes[] = {
        {"googlevideo.com", 15, 6, true, YMA13TLSHostPolicyMedia},
        {"youtube.com", 11, 3, true, YMA13TLSHostPolicyLight},
        {"ytimg.com", 9, 3, true, YMA13TLSHostPolicyLight},
        {"youtu.be", 8, 3, true, YMA13TLSHostPolicyLight},
        {"ggpht.com", 9, 3, true, YMA13TLSHostPolicyLight},
        /* API is a distinct diagnostic class using the light transport path.
         * Exact host only: neither *.googleapis.com nor subdomains here. */
        {"youtubei.googleapis.com", 23, 4, false, YMA13TLSHostPolicyAPI}
    };
    size_t i;

    if (!match) return false;
    match->splitOffset = 0;
    match->policy = YMA13TLSHostPolicyNone;
    if (!YMA13TLSValidDNSHost(host, length)) return false;

    /* Match an apex or subdomain, with a label boundary before the suffix. */
    for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); ++i) {
        size_t suffixLength = suffixes[i].length;
        size_t offset;
        size_t j;
        if (length < suffixLength) continue;
        offset = length - suffixLength;
        if (offset && !suffixes[i].subdomains) continue;
        if (offset && host[offset - 1] != '.') continue;
        for (j = 0; j < suffixLength; ++j) {
            if (YMA13TLSASCIILower(host[offset + j]) != (uint8_t)suffixes[i].suffix[j]) break;
        }
        if (j == suffixLength) {
            size_t inside = YMA13TLSInteriorSplit(suffixLength, suffixes[i].split);
            if (!inside || inside >= suffixLength) return false;
            match->splitOffset = offset + inside;
            match->policy = suffixes[i].policy;
            return true;
        }
    }
    return false;
}

static inline YMA13TLSHostPolicyKind YMA13TLSHostPolicy(const uint8_t *host, size_t length) {
    YMA13TLSHostMatch match;
    return YMA13TLSMatchHost(host, length, &match) ? match.policy : YMA13TLSHostPolicyNone;
}

static inline size_t YMA13TLSHostSplitOffset(const uint8_t *host, size_t length) {
    YMA13TLSHostMatch match;
    return YMA13TLSMatchHost(host, length, &match) ? match.splitOffset : 0;
}

static inline bool YMA13TLSHostIsAllowed(const uint8_t *host, size_t length) {
    return YMA13TLSHostPolicy(host, length) != YMA13TLSHostPolicyNone;
}

static inline bool YMA13TLSValidU16Vector(const uint8_t *p, size_t length) {
    return length >= 4 && YMA13TLSReadU16(p) == length - 2 &&
           ((length - 2) & 1U) == 0;
}

static inline bool YMA13TLSValidVersions(const uint8_t *p, size_t length) {
    bool supported = false;
    size_t i;
    if (length < 3 || p[0] != length - 1 || ((length - 1) & 1U)) return false;
    for (i = 1; i < length; i += 2) {
        uint16_t version = YMA13TLSReadU16(p + i);
        size_t j;
        bool grease = p[i] == p[i + 1] && (version & 0x0f0fU) == 0x0a0aU;
        if (!grease && (version < 0x0301U || version > 0x0304U)) return false;
        if (version == 0x0303U || version == 0x0304U) supported = true;
        for (j = 1; j < i; j += 2) {
            if (YMA13TLSReadU16(p + j) == version) return false;
        }
    }
    return supported;
}

static inline bool YMA13TLSValidALPN(const uint8_t *p, size_t length) {
    size_t cursor = 2;
    if (length < 4 || YMA13TLSReadU16(p) != length - 2) return false;
    while (cursor < length) {
        size_t protocolLength = p[cursor++];
        if (!protocolLength || protocolLength > length - cursor) return false;
        cursor += protocolLength;
    }
    return cursor == length;
}

static inline bool YMA13TLSValidStatusRequest(const uint8_t *p, size_t length) {
    size_t respondersEnd;
    size_t cursor = 3;
    if (length < 5 || p[0] != 1) return false;
    respondersEnd = 3 + YMA13TLSReadU16(p + 1);
    if (respondersEnd > length - 2) return false;
    while (cursor < respondersEnd) {
        size_t responderLength;
        if (respondersEnd - cursor < 2) return false;
        responderLength = YMA13TLSReadU16(p + cursor);
        cursor += 2;
        if (!responderLength || responderLength > respondersEnd - cursor) return false;
        cursor += responderLength;
    }
    return YMA13TLSReadU16(p + cursor) == length - cursor - 2;
}

static inline bool YMA13TLSValidAuthorities(const uint8_t *p, size_t length) {
    size_t cursor = 2;
    if (length < 5 || YMA13TLSReadU16(p) != length - 2) return false;
    while (cursor < length) {
        size_t nameLength;
        if (length - cursor < 2) return false;
        nameLength = YMA13TLSReadU16(p + cursor);
        cursor += 2;
        if (!nameLength || nameLength > length - cursor) return false;
        cursor += nameLength;
    }
    return cursor == length;
}

static inline bool YMA13TLSValidKeyShares(const uint8_t *p, size_t length) {
    size_t cursor = 2;
    if (length < 2 || YMA13TLSReadU16(p) != length - 2) return false;
    while (cursor < length) {
        size_t keyLength;
        size_t previous;
        uint16_t group;
        if (length - cursor < 4) return false;
        group = YMA13TLSReadU16(p + cursor);
        for (previous = 2; previous < cursor;) {
            if (YMA13TLSReadU16(p + previous) == group) return false;
            previous += 4 + YMA13TLSReadU16(p + previous + 2);
        }
        keyLength = YMA13TLSReadU16(p + cursor + 2);
        cursor += 4;
        if (!keyLength || keyLength > length - cursor) return false;
        cursor += keyLength;
    }
    return cursor == length;
}

static inline bool YMA13TLSValidPSK(const uint8_t *p, size_t length) {
    size_t identitiesEnd;
    size_t cursor = 2;
    size_t identityCount = 0;
    size_t binderCount = 0;
    if (length < 2) return false;
    identitiesEnd = 2 + YMA13TLSReadU16(p);
    if (identitiesEnd > length || identitiesEnd < 9) return false;
    while (cursor < identitiesEnd) {
        size_t identityLength;
        if (identitiesEnd - cursor < 6) return false;
        identityLength = YMA13TLSReadU16(p + cursor);
        cursor += 2;
        if (!identityLength || identityLength > identitiesEnd - cursor - 4) return false;
        cursor += identityLength + 4;
        ++identityCount;
    }
    if (length - cursor < 2 || YMA13TLSReadU16(p + cursor) != length - cursor - 2) return false;
    cursor += 2;
    while (cursor < length) {
        size_t binderLength = p[cursor++];
        if (binderLength < 32 || binderLength > length - cursor) return false;
        cursor += binderLength;
        ++binderCount;
    }
    return identityCount && binderCount == identityCount;
}

static inline YMA13TLSParseResult YMA13TLSParseClientHelloDetailed(const void *bytes, size_t length,
                                          YMA13TLSClientHelloInfo *out) {
    const uint8_t *data = (const uint8_t *)bytes;
    YMA13TLSClientHelloInfo empty = {0, 0, 0, 0};
    uint16_t extensionTypes[128];
    size_t extensionCount = 0;
    size_t nameOffset = 0;
    size_t nameLength = 0;
    size_t cursor;
    size_t vectorLength;
    size_t recordLength;
    uint32_t handshakeLength;
    const uint8_t *groups = NULL;
    const uint8_t *keyShares = NULL;
    size_t groupsLength = 0;
    size_t keySharesLength = 0;
    bool offersTLS13 = false;
    bool hasTLS13Extensions = false;
    bool hasPSK = false;
    bool hasPSKModes = false;
    bool hasEarlyData = false;

    if (!out) return YMA13TLSParseUnsupported;
    *out = empty;
    if (!data || !length || data[0] != 0x16) return YMA13TLSParseNotClientHello;
    if (length < 2) return YMA13TLSParsePartial;
    if (data[1] != 0x03) return YMA13TLSParseNotClientHello;
    if (length < 3) return YMA13TLSParsePartial;
    if (data[2] < 0x01 || data[2] > 0x03) return YMA13TLSParseUnsupported;
    if (length < 6) return YMA13TLSParsePartial;
    if (data[5] != 0x01) return YMA13TLSParseNotClientHello;
    recordLength = YMA13TLSReadU16(data + 3);
    if (recordLength < 4 || recordLength > 16384) return YMA13TLSParseUnsupported;
    if (length < recordLength + 5) return YMA13TLSParsePartial;
    if (length != recordLength + 5) return YMA13TLSParseUnsupported;
    if (length < 9) return YMA13TLSParsePartial;
    handshakeLength = ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 8) | data[8];
    if (handshakeLength > recordLength - 4) return YMA13TLSParsePartial;
    if (handshakeLength != recordLength - 4 || handshakeLength < 41) return YMA13TLSParseUnsupported;

    /* TLS 1.2, or the mandated legacy_version of a TLS 1.3 ClientHello. */
    if (data[9] != 0x03 || data[10] != 0x03) return YMA13TLSParseUnsupported;
    cursor = 9 + 2 + 32;
    if (cursor >= length) return YMA13TLSParseUnsupported;
    vectorLength = data[cursor++];
    if (vectorLength > 32 || vectorLength > length - cursor) return YMA13TLSParseUnsupported;
    cursor += vectorLength;
    if (length - cursor < 2) return YMA13TLSParseUnsupported;
    vectorLength = YMA13TLSReadU16(data + cursor);
    cursor += 2;
    if (vectorLength < 2 || (vectorLength & 1U) || vectorLength > length - cursor) return YMA13TLSParseUnsupported;
    cursor += vectorLength;
    if (length - cursor < 2 || data[cursor] != 1 || data[cursor + 1] != 0) return YMA13TLSParseUnsupported;
    cursor += 2;
    if (length - cursor < 2) return YMA13TLSParseUnsupported;
    vectorLength = YMA13TLSReadU16(data + cursor);
    cursor += 2;
    if (!vectorLength || vectorLength != length - cursor) return YMA13TLSParseUnsupported;

    while (cursor < length) {
        uint16_t type;
        size_t extensionLength;
        const uint8_t *extension;
        size_t i;
        if (length - cursor < 4 || extensionCount == 128) return YMA13TLSParseUnsupported;
        type = YMA13TLSReadU16(data + cursor);
        extensionLength = YMA13TLSReadU16(data + cursor + 2);
        cursor += 4;
        if (extensionLength > length - cursor) return YMA13TLSParseUnsupported;
        for (i = 0; i < extensionCount; ++i) {
            if (extensionTypes[i] == type) return YMA13TLSParseUnsupported;
        }
        extensionTypes[extensionCount++] = type;
        extension = data + cursor;

        /* ECH, historical ESNI, and ech_outer_extensions are opaque here. */
        if (type == 0xfe0dU || type == 0xffceU || type == 0xfd00U) return YMA13TLSParseUnsupported;
        if (type == 0) {
            /* Exactly one host_name entry; unknown/duplicate name forms bypass. */
            if (extensionLength < 6 || YMA13TLSReadU16(extension) != extensionLength - 2 ||
                extension[2] != 0) return YMA13TLSParseUnsupported;
            nameLength = YMA13TLSReadU16(extension + 3);
            if (nameLength != extensionLength - 5) return YMA13TLSParseUnsupported;
            if (!YMA13TLSValidDNSHost(extension + 5, nameLength)) return YMA13TLSParseUnsupported;
            if (!YMA13TLSHostIsAllowed(extension + 5, nameLength)) return YMA13TLSParseNotAllowlisted;
            nameOffset = cursor + 5;
        } else if (type == 5) {
            if (!YMA13TLSValidStatusRequest(extension, extensionLength)) return YMA13TLSParseUnsupported;
        } else if (type == 10 || type == 13 || type == 34 || type == 50) {
            if (!YMA13TLSValidU16Vector(extension, extensionLength)) return YMA13TLSParseUnsupported;
            if (type == 10) { groups = extension; groupsLength = extensionLength; }
        } else if (type == 11) {
            if (extensionLength < 2 || extension[0] != extensionLength - 1) return YMA13TLSParseUnsupported;
        } else if (type == 16 || type == 17513 || type == 17613) {
            if (!YMA13TLSValidALPN(extension, extensionLength)) return YMA13TLSParseUnsupported;
        } else if (type == 21) {
            for (i = 0; i < extensionLength; ++i) if (extension[i]) return YMA13TLSParseUnsupported;
        } else if (type == 18 || type == 22 || type == 23 || type == 42 || type == 49) {
            if (extensionLength != 0) return YMA13TLSParseUnsupported;
            if (type == 42) { hasEarlyData = true; hasTLS13Extensions = true; }
        } else if (type == 27) {
            if (extensionLength < 3 || extension[0] != extensionLength - 1 ||
                ((extensionLength - 1) & 1U)) return YMA13TLSParseUnsupported;
        } else if (type == 28) {
            if (extensionLength != 2 || YMA13TLSReadU16(extension) < 64 ||
                YMA13TLSReadU16(extension) > 16385) return YMA13TLSParseUnsupported;
        } else if (type == 35) {
            /* Session tickets are deliberately opaque, including empty offers. */
        } else if (type == 41) {
            if (cursor + extensionLength != length || !YMA13TLSValidPSK(extension, extensionLength)) return YMA13TLSParseUnsupported;
            hasPSK = true; hasTLS13Extensions = true;
        } else if (type == 43) {
            if (!YMA13TLSValidVersions(extension, extensionLength)) return YMA13TLSParseUnsupported;
            for (i = 1; i < extensionLength; i += 2) {
                if (YMA13TLSReadU16(extension + i) == 0x0304) offersTLS13 = true;
            }
        } else if (type == 44) {
            if (extensionLength < 3 || YMA13TLSReadU16(extension) != extensionLength - 2) return YMA13TLSParseUnsupported;
            hasTLS13Extensions = true;
        } else if (type == 45) {
            if (extensionLength < 2 || extension[0] != extensionLength - 1) return YMA13TLSParseUnsupported;
            for (i = 1; i < extensionLength; ++i) if (extension[i] > 1) return YMA13TLSParseUnsupported;
            hasPSKModes = true; hasTLS13Extensions = true;
        } else if (type == 47) {
            if (!YMA13TLSValidAuthorities(extension, extensionLength)) return YMA13TLSParseUnsupported;
        } else if (type == 51) {
            if (!YMA13TLSValidKeyShares(extension, extensionLength)) return YMA13TLSParseUnsupported;
            keyShares = extension; keySharesLength = extensionLength; hasTLS13Extensions = true;
        } else if (type == 0xff01U) {
            if (extensionLength < 1 || extension[0] != extensionLength - 1) return YMA13TLSParseUnsupported;
        } else if ((type >> 8) != (type & 0xffU) || (type & 0x0f0fU) != 0x0a0aU) {
            return YMA13TLSParseUnknownExtension;
        }
        cursor += extensionLength;
    }
    if (!nameOffset || !nameLength) return YMA13TLSParseUnsupported;
    if ((hasTLS13Extensions && !offersTLS13) || (hasPSK && !hasPSKModes) ||
        (hasEarlyData && !hasPSK)) return YMA13TLSParseUnsupported;
    if (keyShares) {
        size_t shareCursor = 2;
        if (!groups) return YMA13TLSParseUnsupported;
        while (shareCursor < keySharesLength) {
            size_t groupCursor;
            uint16_t group = YMA13TLSReadU16(keyShares + shareCursor);
            for (groupCursor = 2; groupCursor < groupsLength; groupCursor += 2) {
                if (YMA13TLSReadU16(groups + groupCursor) == group) break;
            }
            if (groupCursor == groupsLength) return YMA13TLSParseUnsupported;
            shareCursor += 4 + YMA13TLSReadU16(keyShares + shareCursor + 2);
        }
    }
    size_t hostSplit = YMA13TLSHostSplitOffset(data + nameOffset, nameLength);
    if (!hostSplit || hostSplit >= nameLength) return YMA13TLSParseUnsupported;
    out->splitOffset = nameOffset + hostSplit;
    out->clientHelloEnd = length;
    out->serverNameOffset = nameOffset;
    out->serverNameLength = nameLength;
    return YMA13TLSParseOK;
}

/* Preserve the original bool API for callers that only need eligibility. */
static inline bool YMA13TLSParseClientHello(const void *bytes, size_t length,
                                          YMA13TLSClientHelloInfo *out) {
    return YMA13TLSParseClientHelloDetailed(bytes, length, out) == YMA13TLSParseOK;
}

#endif /* YM_A13_TLS_CLIENT_HELLO_H */
