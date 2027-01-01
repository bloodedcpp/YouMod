#ifndef YM_DPI_LAB_QUIC_CRYPTO_H
#define YM_DPI_LAB_QUIC_CRYPTO_H

/* QUIC Initial protection, RFC 9001 sections 5.2-5.4 and RFC 9369.
 * Initial keys are public, derived from the destination connection ID. This
 * implements that wire format and never touches application secrets.
 * Host tests inject established HMAC/AES providers; iOS uses CommonCrypto. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef YMDPIQ_HMAC
#include <CommonCrypto/CommonHMAC.h>
static inline bool YMDPIQCommonHMAC(const uint8_t *key, size_t keyLength,
        const uint8_t *data, size_t length, uint8_t output[32]) {
    CCHmac(kCCHmacAlgSHA256, key, keyLength, data, length, output);
    return true;
}
#define YMDPIQ_HMAC YMDPIQCommonHMAC
#endif
#ifndef YMDPIQ_AES
#include <CommonCrypto/CommonCryptor.h>
static inline bool YMDPIQCommonAES(const uint8_t key[16],
        const uint8_t input[16], uint8_t output[16]) {
    size_t moved = 0;
    return CCCrypt(kCCEncrypt, kCCAlgorithmAES128, kCCOptionECBMode, key, 16,
        NULL, input, 16, output, 16, &moved) == kCCSuccess && moved == 16;
}
#define YMDPIQ_AES YMDPIQCommonAES
#endif

typedef struct {
    uint8_t initial[32], client[32], key[16], iv[12], hp[16];
} YMDPIQKeys;

typedef struct {
    uint32_t version;
    uint8_t dcid[20], scid[20], dcidLength, scidLength;
    size_t pnOffset, packetEnd;
} YMDPIQInitial;

static inline bool YMDPIQVarint(const uint8_t *bytes, size_t length,
        size_t *cursor, uint64_t *value) {
    if (!bytes || !cursor || !value || *cursor >= length) return false;
    size_t count = (size_t)1 << (bytes[*cursor] >> 6);
    if (count > length - *cursor) return false;
    uint64_t result = bytes[(*cursor)++] & 63U;
    for (size_t i = 1; i < count; ++i) result = (result << 8) | bytes[(*cursor)++];
    *value = result;
    return true;
}

/* Header protection leaves version/type/CIDs/Length clear. Coalesced trailing
 * packets are allowed; packetEnd describes only the leading Initial. */
static inline bool YMDPIQParseInitial(const void *data, size_t length, YMDPIQInitial *out) {
    const uint8_t *bytes = (const uint8_t *)data;
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!bytes || length < 7 || (bytes[0] & 0xc0U) != 0xc0U) return false;
    uint32_t version = ((uint32_t)bytes[1] << 24) | ((uint32_t)bytes[2] << 16) |
        ((uint32_t)bytes[3] << 8) | bytes[4];
    if ((version != 1 && version != 0x6b3343cfU) ||
        ((bytes[0] >> 4) & 3U) != (version == 1 ? 0U : 1U)) return false;
    size_t cursor = 5;
    uint8_t dcid = bytes[cursor++];
    if (dcid > 20 || dcid > length - cursor) return false;
    memcpy(out->dcid, bytes + cursor, dcid); cursor += dcid;
    if (cursor >= length) return false;
    uint8_t scid = bytes[cursor++];
    if (scid > 20 || scid > length - cursor) return false;
    memcpy(out->scid, bytes + cursor, scid); cursor += scid;
    uint64_t token, remaining;
    if (!YMDPIQVarint(bytes, length, &cursor, &token) || token > length - cursor) return false;
    cursor += (size_t)token;
    if (!YMDPIQVarint(bytes, length, &cursor, &remaining) ||
        remaining < 20 || remaining > length - cursor) return false;
    out->version = version; out->dcidLength = dcid; out->scidLength = scid;
    out->pnOffset = cursor; out->packetEnd = cursor + (size_t)remaining;
    return true;
}

static inline bool YMDPIQExpandLabel(const uint8_t secret[32], const char *label,
        uint8_t *output, size_t length) {
    uint8_t info[80], block[32], previous[32];
    size_t labelLength = strlen(label), infoLength, completed = 0, prior = 0;
    if (!output || length > 255 * 32 || labelLength > 60) return false;
    info[0] = (uint8_t)(length >> 8); info[1] = (uint8_t)length;
    info[2] = (uint8_t)(6 + labelLength);
    memcpy(info + 3, "tls13 ", 6); memcpy(info + 9, label, labelLength);
    info[9 + labelLength] = 0; infoLength = 10 + labelLength;
    for (unsigned counter = 1; completed < length; ++counter) {
        uint8_t message[113];
        memcpy(message, previous, prior); memcpy(message + prior, info, infoLength);
        message[prior + infoLength] = (uint8_t)counter;
        if (!YMDPIQ_HMAC(secret, 32, message, prior + infoLength + 1, block)) return false;
        size_t amount = length - completed; if (amount > 32) amount = 32;
        memcpy(output + completed, block, amount); completed += amount;
        memcpy(previous, block, 32); prior = 32;
    }
    return true;
}

static inline bool YMDPIQDerive(uint32_t version, const uint8_t *dcid, size_t length, YMDPIQKeys *keys) {
    static const uint8_t salt1[20] = {0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a};
    static const uint8_t salt2[20] = {0x0d,0xed,0xe3,0xde,0xf7,0x00,0xa6,0xdb,0x81,0x93,0x81,0xbe,0x6e,0x26,0x9d,0xcb,0xf9,0xbd,0x2e,0xd9};
    if (!keys || !dcid || length > 20 || (version != 1 && version != 0x6b3343cfU)) return false;
    bool v2 = version != 1;
    return YMDPIQ_HMAC(v2 ? salt2 : salt1, 20, dcid, length, keys->initial) &&
        YMDPIQExpandLabel(keys->initial, "client in", keys->client, 32) &&
        YMDPIQExpandLabel(keys->client, v2 ? "quicv2 key" : "quic key", keys->key, 16) &&
        YMDPIQExpandLabel(keys->client, v2 ? "quicv2 iv" : "quic iv", keys->iv, 12) &&
        YMDPIQExpandLabel(keys->client, v2 ? "quicv2 hp" : "quic hp", keys->hp, 16);
}

/* SP 800-38D Algorithm 1: fixed 128 iterations, mask-based decisions. */
static inline void YMDPIQMultiply(uint8_t value[16], const uint8_t h[16]) {
    uint8_t z[16] = {0}, v[16]; memcpy(v, h, 16);
    for (unsigned bit = 0; bit < 128; ++bit) {
        uint8_t mask = (uint8_t)(0U - ((value[bit / 8] >> (7 - bit % 8)) & 1U));
        for (unsigned j = 0; j < 16; ++j) z[j] ^= v[j] & mask;
        uint8_t reduction = (uint8_t)(0xe1U & (0U - (v[15] & 1U)));
        for (unsigned j = 15; j > 0; --j) v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
        v[0] = (uint8_t)((v[0] >> 1) ^ reduction);
    }
    memcpy(value, z, 16);
}

static inline void YMDPIQHashBytes(uint8_t value[16], const uint8_t h[16],
        const uint8_t *bytes, size_t length) {
    while (length) {
        size_t amount = length < 16 ? length : 16;
        for (size_t i = 0; i < amount; ++i) value[i] ^= bytes[i];
        YMDPIQMultiply(value, h); bytes += amount; length -= amount;
    }
}

static inline void YMDPIQU64(uint8_t *bytes, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) bytes[7 - i] = (uint8_t)(value >> (i * 8));
}

static inline bool YMDPIQTag(const uint8_t key[16], const uint8_t nonce[12],
        const uint8_t *aad, size_t aadLength, const uint8_t *ciphertext, size_t length, uint8_t tag[16]) {
    uint8_t h[16] = {0}, j[16] = {0}, mask[16], lengths[16], value[16] = {0};
    if (aadLength > UINT64_MAX / 8 || length > UINT64_MAX / 8 || !YMDPIQ_AES(key, h, h)) return false;
    YMDPIQHashBytes(value, h, aad, aadLength); YMDPIQHashBytes(value, h, ciphertext, length);
    YMDPIQU64(lengths, (uint64_t)aadLength * 8); YMDPIQU64(lengths + 8, (uint64_t)length * 8);
    for (unsigned i = 0; i < 16; ++i) value[i] ^= lengths[i];
    YMDPIQMultiply(value, h); memcpy(j, nonce, 12); j[15] = 1;
    if (!YMDPIQ_AES(key, j, mask)) return false;
    for (unsigned i = 0; i < 16; ++i) tag[i] = value[i] ^ mask[i];
    return true;
}

static inline bool YMDPIQCTR(const uint8_t key[16], const uint8_t nonce[12],
        const uint8_t *input, size_t length, uint8_t *output) {
    if (length > 65535) return false;
    uint8_t counter[16] = {0}, stream[16]; memcpy(counter, nonce, 12);
    uint32_t block = 2;
    while (length) {
        counter[12] = (uint8_t)(block >> 24); counter[13] = (uint8_t)(block >> 16);
        counter[14] = (uint8_t)(block >> 8); counter[15] = (uint8_t)block++;
        if (!YMDPIQ_AES(key, counter, stream)) return false;
        size_t amount = length < 16 ? length : 16;
        for (size_t i = 0; i < amount; ++i) output[i] = input[i] ^ stream[i];
        input += amount; output += amount; length -= amount;
    }
    return true;
}

static inline void YMDPIQNonce(const uint8_t iv[12], uint64_t pn, uint8_t output[12]) {
    memcpy(output, iv, 12);
    for (unsigned i = 0; i < 8; ++i) output[11 - i] ^= (uint8_t)(pn >> (i * 8));
}

static inline bool YMDPIQSeal(const YMDPIQKeys *keys, uint64_t pn, const uint8_t *header,
        size_t headerLength, const uint8_t *plaintext, size_t length, uint8_t *output) {
    uint8_t nonce[12]; YMDPIQNonce(keys->iv, pn, nonce);
    return YMDPIQCTR(keys->key, nonce, plaintext, length, output) &&
        YMDPIQTag(keys->key, nonce, header, headerLength, output, length, output + length);
}

static inline bool YMDPIQOpen(const YMDPIQKeys *keys, uint64_t pn, const uint8_t *header,
        size_t headerLength, const uint8_t *ciphertext, size_t length, uint8_t *output) {
    if (length < 16) return false;
    uint8_t nonce[12], tag[16], difference = 0; YMDPIQNonce(keys->iv, pn, nonce);
    if (!YMDPIQTag(keys->key, nonce, header, headerLength, ciphertext, length - 16, tag)) return false;
    for (unsigned i = 0; i < 16; ++i) difference |= tag[i] ^ ciphertext[length - 16 + i];
    return difference == 0 && YMDPIQCTR(keys->key, nonce, ciphertext, length - 16, output);
}

static inline bool YMDPIQProtect(uint8_t *packet, size_t length, size_t pnOffset,
        const uint8_t hp[16], unsigned pnLength) {
    if (!packet || pnLength < 1 || pnLength > 4 || pnOffset > length || length - pnOffset < 20) return false;
    uint8_t mask[16];
    if (!YMDPIQ_AES(hp, packet + pnOffset + 4, mask)) return false;
    packet[0] ^= mask[0] & 0x0fU;
    for (unsigned i = 0; i < pnLength; ++i) packet[pnOffset + i] ^= mask[i + 1];
    return true;
}

static inline const char *YMDPIQHostname(unsigned index) {
    static const char *const names[] = {"www.google.com", "ya.ru", "ozon.ru", "max.ru"};
    return names[index < 4 ? index : 0];
}

/* A standalone TLS 1.3 ClientHello, never a mutation of the real handshake. */
static inline size_t YMDPIQClientHello(uint8_t *out, size_t capacity, const char *hostname,
        const uint8_t random[32], const uint8_t scid[8]) {
    static const uint8_t publicKey[32] = {0x93,0x70,0xb2,0xc9,0xca,0xa4,0x7f,0xba,0xba,0xf4,0x55,0x9f,0xed,0xba,0x75,0x3d,0xe1,0x71,0xfa,0x71,0xf5,0x0f,0x1c,0xe1,0x5d,0x43,0xe9,0x94,0xec,0x74,0xd7,0x48};
    if (!out || !hostname || !random || !scid) return 0;
    size_t hostLength = strlen(hostname);
    if (!hostLength || hostLength > 253 || capacity < 180 + hostLength) return 0;
    size_t p = 4; out[p++] = 3; out[p++] = 3; memcpy(out + p, random, 32); p += 32;
    out[p++] = 0; out[p++] = 0; out[p++] = 2; out[p++] = 0x13; out[p++] = 1;
    out[p++] = 1; out[p++] = 0; size_t extensionLengthOffset = p; p += 2;
    out[p++] = 0; out[p++] = 0; out[p++] = (uint8_t)((hostLength + 5) >> 8); out[p++] = (uint8_t)(hostLength + 5);
    out[p++] = (uint8_t)((hostLength + 3) >> 8); out[p++] = (uint8_t)(hostLength + 3); out[p++] = 0;
    out[p++] = (uint8_t)(hostLength >> 8); out[p++] = (uint8_t)hostLength; memcpy(out + p, hostname, hostLength); p += hostLength;
    static const uint8_t extensions[] = {
        0,43,0,3,2,3,4,
        0,10,0,4,0,2,0,29,
        0,13,0,6,0,4,4,3,8,4,
        0,16,0,5,0,3,2,'h','3',
        0,51,0,38,0,36,0,29,0,32
    };
    memcpy(out + p, extensions, sizeof(extensions)); p += sizeof(extensions);
    memcpy(out + p, publicKey, 32); p += 32;
    out[p++] = 0; out[p++] = 57; out[p++] = 0; out[p++] = 14;
    out[p++] = 0x0f; out[p++] = 8; memcpy(out + p, scid, 8); p += 8;
    out[p++] = 3; out[p++] = 2; out[p++] = 0x44; out[p++] = 0xb0;
    size_t extensionsLength = p - extensionLengthOffset - 2;
    out[extensionLengthOffset] = (uint8_t)(extensionsLength >> 8); out[extensionLengthOffset + 1] = (uint8_t)extensionsLength;
    size_t helloLength = p - 4; out[0] = 1; out[1] = (uint8_t)(helloLength >> 16);
    out[2] = (uint8_t)(helloLength >> 8); out[3] = (uint8_t)helloLength;
    return p;
}

static inline size_t YMDPIQBuildDecoy(const YMDPIQInitial *initial, unsigned hostnameIndex, bool dummy,
        const uint8_t random[32], const uint8_t scid[8], uint8_t *output, size_t capacity) {
    if (!initial || !output || !random || !scid || capacity < 1200 ||
        !initial->dcidLength || initial->dcidLength > 20 ||
        (initial->version != 1 && initial->version != 0x6b3343cfU)) return 0;
    size_t p = 0; output[p++] = initial->version == 1 ? 0xc3 : 0xd3;
    output[p++] = (uint8_t)(initial->version >> 24); output[p++] = (uint8_t)(initial->version >> 16);
    output[p++] = (uint8_t)(initial->version >> 8); output[p++] = (uint8_t)initial->version;
    output[p++] = initial->dcidLength; memcpy(output + p, initial->dcid, initial->dcidLength); p += initial->dcidLength;
    output[p++] = 8; memcpy(output + p, scid, 8); p += 8; output[p++] = 0;
    size_t protectedLength = 1200 - p - 2;
    output[p++] = (uint8_t)(0x40U | (protectedLength >> 8)); output[p++] = (uint8_t)protectedLength;
    size_t pnOffset = p; memset(output + p, 0, 4); p += 4;
    if (dummy) {
        for (size_t i = p; i < 1200; ++i) output[i] = random[(i - p) % 32] ^ (uint8_t)i;
        return 1200;
    }
    uint8_t plaintext[1200] = {0}, hello[512];
    size_t helloLength = YMDPIQClientHello(hello, sizeof(hello), YMDPIQHostname(hostnameIndex), random, scid);
    if (!helloLength || helloLength > 16383) return 0;
    plaintext[0] = 6; plaintext[1] = 0;
    plaintext[2] = (uint8_t)(0x40U | (helloLength >> 8)); plaintext[3] = (uint8_t)helloLength;
    memcpy(plaintext + 4, hello, helloLength);
    YMDPIQKeys keys;
    if (!YMDPIQDerive(initial->version, initial->dcid, initial->dcidLength, &keys) ||
        !YMDPIQSeal(&keys, 0, output, p, plaintext, 1200 - p - 16, output + p) ||
        !YMDPIQProtect(output, 1200, pnOffset, keys.hp, 4)) return 0;
    return 1200;
}

#endif /* YM_DPI_LAB_QUIC_CRYPTO_H */
