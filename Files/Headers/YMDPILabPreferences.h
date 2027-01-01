#ifndef YM_DPI_LAB_PREFERENCES_H
#define YM_DPI_LAB_PREFERENCES_H

#include "YMDPILabConfig.h"

#ifdef __OBJC__
/* All transport options are sampled once, before any engine starts. Changing
 * settings requires a full app restart; reset only clears learned state. */
#define YMDPILabPresetKey @"YouModDPILabPreset"
#define YMDPILabDiagnosticsKey @"YouModDPILabDiagnostics"
#define YMDPILabAPIKey @"YouModDPILabAPI"
#define YMDPILabOtherKey @"YouModDPILabOther"
#define YMDPILabRotatorKey @"YouModDPILabRotator"
#define YMDPILabTLSRecKey @"YouModDPILabTLSRec"
#define YMDPILabSplitKey @"YouModDPILabSplit"
#define YMDPILabCountKey @"YouModDPILabCount"
#define YMDPILabStepKey @"YouModDPILabStep"
#define YMDPILabPauseKey @"YouModDPILabPause"
#define YMDPILabDisorderKey @"YouModDPILabDisorder"
#define YMDPILabPointKey @"YouModDPILabPoint"
#define YMDPILabTTLKey @"YouModDPILabTTL"
#define YMDPILabDrainKey @"YouModDPILabDrain"
#define YMDPILabFastTailKey @"YouModDPILabFastTail"
#define YMDPILabUDPKey @"YouModDPILabUDP"
#define YMDPILabUDPTTLKey @"YouModDPILabUDPTTL"
#define YMDPILabUDPRepeatKey @"YouModDPILabUDPRepeat"
#define YMDPILabUDPPauseKey @"YouModDPILabUDPPause"
#define YMDPILabUDPSNIKey @"YouModDPILabUDPSNI"
#define YMDPILabGenericKey @"YouModDPILabGeneric"

static inline int YMDPILabPreferenceIndex(NSUserDefaults *defaults, NSString *key, int maximum) {
    NSInteger index = [defaults integerForKey:key];
    return index >= 0 && index <= maximum ? (int)index : 0;
}

static inline YMDPILabConfig YMDPILabLoadPreferences(NSUserDefaults *defaults) {
    [defaults registerDefaults:@{YMDPILabPresetKey:@0, YMDPILabOtherKey:@1,
        YMDPILabDiagnosticsKey:@NO, YMDPILabAPIKey:@NO, YMDPILabRotatorKey:@NO,
        YMDPILabTLSRecKey:@1, YMDPILabSplitKey:@3, YMDPILabCountKey:@1,
        YMDPILabStepKey:@1, YMDPILabPauseKey:@0, YMDPILabDisorderKey:@NO,
        YMDPILabPointKey:@3, YMDPILabTTLKey:@0, YMDPILabDrainKey:@1,
        YMDPILabFastTailKey:@0, YMDPILabUDPKey:@0, YMDPILabUDPTTLKey:@1,
        YMDPILabUDPRepeatKey:@0, YMDPILabUDPPauseKey:@0,
        YMDPILabUDPSNIKey:@0, YMDPILabGenericKey:@NO}];
    YMDPILabConfig config = YMDPILabConfigPreset(YMDPILabPreferenceIndex(defaults, YMDPILabPresetKey, 8));
    config.api = [defaults boolForKey:YMDPILabAPIKey];
    config.otherPolicy = YMDPILabPreferenceIndex(defaults, YMDPILabOtherKey, 2);
    config.rotator = [defaults boolForKey:YMDPILabRotatorKey];
    config.diagnostics = config.preset != 0 || [defaults boolForKey:YMDPILabDiagnosticsKey];
    if (config.preset == 8) {
        static const int counts[] = {3,4,6,8,10,12};
        static const int pauses[] = {0,5,10,15,20,30,50,100};
        static const int drains[] = {10,20,25,30,40,80,120};
        static const int fast[] = {0,3,4};
        static const int udpPauses[] = {0,2,5,10};
        NSInteger value;
        config.tlsrec = YMDPILabPreferenceIndex(defaults, YMDPILabTLSRecKey, 6);
        config.split = YMDPILabPreferenceIndex(defaults, YMDPILabSplitKey, 6);
        value = [defaults integerForKey:YMDPILabCountKey];
        config.multiCount = counts[value >= 0 && value < 6 ? value : 1];
        config.step = YMDPILabPreferenceIndex(defaults, YMDPILabStepKey, 15) + 1;
        value = [defaults integerForKey:YMDPILabPauseKey];
        config.pauseMs = pauses[value >= 0 && value < 8 ? value : 0];
        config.disorder = [defaults boolForKey:YMDPILabDisorderKey];
        config.disorderPoint = YMDPILabPreferenceIndex(defaults, YMDPILabPointKey, 4);
        config.ttl = YMDPILabPreferenceIndex(defaults, YMDPILabTTLKey, 7) + 1;
        value = [defaults integerForKey:YMDPILabDrainKey];
        config.drainMs = drains[value >= 0 && value < 7 ? value : 1];
        value = [defaults integerForKey:YMDPILabFastTailKey];
        config.fastTail = fast[value >= 0 && value < 3 ? value : 0];
        config.udpMode = YMDPILabPreferenceIndex(defaults, YMDPILabUDPKey, 2);
        config.udpTTL = YMDPILabPreferenceIndex(defaults, YMDPILabUDPTTLKey, 7) + 1;
        config.udpRepeat = YMDPILabPreferenceIndex(defaults, YMDPILabUDPRepeatKey, 2) + 1;
        value = [defaults integerForKey:YMDPILabUDPPauseKey];
        config.udpPauseMs = udpPauses[value >= 0 && value < 4 ? value : 0];
        config.udpSNI = YMDPILabPreferenceIndex(defaults, YMDPILabUDPSNIKey, 3);
        config.generic = [defaults boolForKey:YMDPILabGenericKey];
    }
    YMDPILabConfigClamp(&config);
    return config;
}

#ifdef __cplusplus
extern "C" {
#endif
extern void YMDPILabResetLearnedStrategies(void);
#ifdef __cplusplus
}
#endif
#endif
#endif
