#ifndef YM_A13_TLS_RECORD_PLAN_H
#define YM_A13_TLS_RECORD_PLAN_H

#include <string.h>
#include "YMA13TLSClientHello.h"

/*
 * Replace one validated plaintext ClientHello record with two plaintext
 * handshake records. The TLS handshake bytes are byte-for-byte identical.
 * Only the first record length changes, and a second five-byte record header
 * is inserted strictly inside the matched allowlisted SNI suffix.
 *
 * A caller handling partial writes must retain the absolute wire offset, not
 * reconstruct it solely from the returned source-byte count: all five bytes
 * of the inserted header map to the same source offset. Header-only progress
 * can therefore consume zero additional caller bytes. The caller must keep
 * that pending progress and must never report inserted bytes as caller bytes.
 */
typedef struct {
    size_t sourceLength;
    size_t wireLength;
    size_t splitOffset;
} YMA13TLSRecordPlan;

static inline bool YMA13TLSRecordPlanIsValid(const YMA13TLSRecordPlan *plan) {
    return plan && plan->sourceLength >= 14 && plan->sourceLength <= 16389 &&
           plan->wireLength == plan->sourceLength + 5 &&
           plan->splitOffset > 5 && plan->splitOffset < plan->sourceLength;
}

/*
 * Number of original caller bytes represented by an accepted wire prefix.
 * Prefixes beyond wireLength are clamped. Invalid plans return zero. The
 * initial rewritten record header maps one-to-one to the original header;
 * the inserted header consumes no original bytes. Because it is inserted
 * before the remaining payload, at least one source byte stays unconsumed
 * until the complete transformed record has been accepted.
 */
static inline size_t YMA13TLSRecordSourceConsumed(const YMA13TLSRecordPlan *plan,
                                                 size_t wireAccepted) {
    if (!YMA13TLSRecordPlanIsValid(plan)) return 0;
    if (wireAccepted > plan->wireLength) wireAccepted = plan->wireLength;
    if (wireAccepted <= plan->splitOffset) return wireAccepted;
    if (wireAccepted <= plan->splitOffset + 5) return plan->splitOffset;
    return wireAccepted - 5;
}

/*
 * Earliest wire prefix that represents sourceConsumed original bytes. At
 * sourceConsumed == splitOffset this returns the START of the inserted
 * header. Keep the explicit wire offset to resume a partially sent header.
 */
static inline size_t YMA13TLSRecordWireOffset(const YMA13TLSRecordPlan *plan,
                                            size_t sourceConsumed) {
    if (!YMA13TLSRecordPlanIsValid(plan)) return 0;
    if (sourceConsumed > plan->sourceLength) sourceConsumed = plan->sourceLength;
    return sourceConsumed <= plan->splitOffset ? sourceConsumed : sourceConsumed + 5;
}

/*
 * Build a complete transformed wire buffer. Source and destination must not
 * overlap; both source and destination remain unchanged on rejection. The
 * plan is cleared on rejection. The original parser decides eligibility, so
 * fragmented/incomplete/unsupported/ECH ClientHellos bypass this function.
 */
static inline bool YMA13TLSBuildRecordPlan(const void *source, size_t sourceLength,
                                         void *destination, size_t destinationCapacity,
                                         YMA13TLSRecordPlan *plan) {
    YMA13TLSClientHelloInfo hello;
    YMA13TLSRecordPlan empty = {0, 0, 0};
    const uint8_t *input = (const uint8_t *)source;
    uint8_t *output = (uint8_t *)destination;
    uintptr_t sourceAddress;
    uintptr_t destinationAddress;
    size_t firstPayloadLength;
    size_t secondPayloadLength;
    size_t wireLength;

    if (!plan) return false;
    *plan = empty;
    if (!input || !output || !YMA13TLSParseClientHello(source, sourceLength, &hello)) return false;
    wireLength = sourceLength + 5; /* Parser limits sourceLength to 16389. */
    if (destinationCapacity < wireLength) return false;
    sourceAddress = (uintptr_t)source;
    destinationAddress = (uintptr_t)destination;
    if (destinationAddress >= sourceAddress) {
        if (destinationAddress - sourceAddress < sourceLength) return false;
    } else if (sourceAddress - destinationAddress < wireLength) {
        return false;
    }
    if (hello.clientHelloEnd != sourceLength || hello.splitOffset <= 5 ||
        hello.splitOffset >= sourceLength) return false;
    firstPayloadLength = hello.splitOffset - 5;
    secondPayloadLength = sourceLength - hello.splitOffset;

    memcpy(output, input, 3);
    output[3] = (uint8_t)(firstPayloadLength >> 8);
    output[4] = (uint8_t)firstPayloadLength;
    memcpy(output + 5, input + 5, firstPayloadLength);
    memcpy(output + hello.splitOffset, input, 3);
    output[hello.splitOffset + 3] = (uint8_t)(secondPayloadLength >> 8);
    output[hello.splitOffset + 4] = (uint8_t)secondPayloadLength;
    memcpy(output + hello.splitOffset + 5, input + hello.splitOffset, secondPayloadLength);

    plan->sourceLength = sourceLength;
    plan->wireLength = wireLength;
    plan->splitOffset = hello.splitOffset;
    return true;
}

#endif /* YM_A13_TLS_RECORD_PLAN_H */
