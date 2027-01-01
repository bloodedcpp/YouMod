#ifndef YM_DPI_LAB_CONFIG_H
#define YM_DPI_LAB_CONFIG_H

#include <stdbool.h>

/* Runtime snapshots are immutable for a connection. All settings need restart. */
typedef struct {
    int preset, engine, tlsrec, split, multiCount, step, pauseMs;
    int disorderPoint, ttl, drainMs, fastTail;
    int udpMode, udpTTL, udpRepeat, udpPauseMs, udpSNI, otherPolicy;
    bool disorder, api, rotator, diagnostics, generic;
} YMDPILabConfig;

enum { YMDPILabEngineOff, YMDPILabEngineLoopback,
       YMDPILabEngineLegacyTCP, YMDPILabEngineLegacyRecord };
enum { YMDPILabRecordOff, YMDPILabRecordSuffix2, YMDPILabRecord1,
       YMDPILabRecord5, YMDPILabRecordMulti3, YMDPILabRecordMulti5,
       YMDPILabRecordMulti8 };
enum { YMDPILabSplitOff, YMDPILabSplit1, YMDPILabSplit2,
       YMDPILabSplitSuffix, YMDPILabSplitEnd, YMDPILabSplitCount,
       YMDPILabSplitStep };
enum { YMDPILabDisorder1, YMDPILabDisorder2, YMDPILabDisorderBeforeSNI,
       YMDPILabDisorderSuffix, YMDPILabDisorder1Suffix };
enum { YMDPILabOtherSame, YMDPILabOtherLight, YMDPILabOtherBypass };
enum { YMDPILabUDPOff, YMDPILabUDPRFC9001, YMDPILabUDPDummy };

static inline int YMDPILabClampInt(int value, int low, int high) {
    return value < low ? low : value > high ? high : value;
}

static inline void YMDPILabConfigClamp(YMDPILabConfig *c) {
    if (!c) return;
    c->preset = YMDPILabClampInt(c->preset, 0, 8);
    c->engine = YMDPILabClampInt(c->engine, 0, 3);
    c->tlsrec = YMDPILabClampInt(c->tlsrec, 0, 6);
    c->split = YMDPILabClampInt(c->split, 0, 6);
    c->multiCount = YMDPILabClampInt(c->multiCount, 3, 12);
    c->step = YMDPILabClampInt(c->step, 1, 16);
    c->pauseMs = YMDPILabClampInt(c->pauseMs, 0, 100);
    c->disorderPoint = YMDPILabClampInt(c->disorderPoint, 0, 4);
    c->ttl = YMDPILabClampInt(c->ttl, 1, 8);
    c->drainMs = YMDPILabClampInt(c->drainMs, 0, 120);
    c->fastTail = c->fastTail == 3 || c->fastTail == 4 ? c->fastTail : 0;
    c->udpMode = YMDPILabClampInt(c->udpMode, 0, 2);
    c->udpTTL = YMDPILabClampInt(c->udpTTL, 1, 8);
    c->udpRepeat = YMDPILabClampInt(c->udpRepeat, 1, 3);
    c->udpPauseMs = YMDPILabClampInt(c->udpPauseMs, 0, 10);
    c->udpSNI = YMDPILabClampInt(c->udpSNI, 0, 3);
    c->otherPolicy = YMDPILabClampInt(c->otherPolicy, 0, 2);
}

static inline YMDPILabConfig YMDPILabConfigPreset(int preset) {
    YMDPILabConfig c = {0};
    c.preset = YMDPILabClampInt(preset, 0, 8);
    preset = c.preset;
    c.multiCount = 4; c.step = 2; c.ttl = 1; c.drainMs = 20;
    c.disorderPoint = YMDPILabDisorderSuffix;
    c.udpTTL = 2; c.udpRepeat = 2; c.otherPolicy = YMDPILabOtherLight;
    if (preset >= 1 && preset <= 4) {
        c.engine = YMDPILabEngineLoopback; c.diagnostics = true;
        c.split = YMDPILabSplitCount; c.disorder = preset != 4;
        c.fastTail = preset == 3 ? 4 : preset == 4 ? 0 : 3;
        c.tlsrec = preset == 1 ? YMDPILabRecordMulti5 :
            preset == 2 ? YMDPILabRecord5 :
            preset == 3 ? YMDPILabRecordMulti8 : YMDPILabRecord1;
        c.pauseMs = preset == 1 ? 15 : preset == 3 ? 25 : 20;
        c.ttl = preset == 2 ? 2 : 1;
        c.drainMs = preset == 2 ? 30 : preset == 3 ? 25 : 20;
        if (preset == 3) c.split = YMDPILabSplitStep;
    } else if (preset == 5) {
        c.udpMode = YMDPILabUDPRFC9001; c.diagnostics = true;
    } else if (preset == 6 || preset == 7) {
        c.engine = preset == 6 ? YMDPILabEngineLegacyTCP : YMDPILabEngineLegacyRecord;
        c.diagnostics = true;
    } else if (preset == 8) {
        c.engine = YMDPILabEngineLoopback; c.diagnostics = true;
        c.tlsrec = YMDPILabRecordSuffix2; c.split = YMDPILabSplitSuffix;
    }
    return c;
}

#endif /* YM_DPI_LAB_CONFIG_H */
