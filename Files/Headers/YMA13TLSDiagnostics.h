#ifndef YM_A13_TLS_DIAGNOSTICS_H
#define YM_A13_TLS_DIAGNOSTICS_H

/* Internal mode IDs. Preferences retain TCP=0, Record=1, Off=2, Combined=3. */
typedef enum {
    YMA13TLSModeOff = 0,
    YMA13TLSModeTCPSplit = 1,
    YMA13TLSModeRecordSplit = 2,
    YMA13TLSModeCombined = 3
} YMA13TLSMode;

typedef enum {
    YMA13TLSCountProcessed = 0,
    YMA13TLSCountTCP,
    YMA13TLSCountRecord,
    YMA13TLSCountUnknownExtension,
    YMA13TLSCountPartial,
    YMA13TLSCountNotAllowlisted,
    YMA13TLSCountNonFresh,
    YMA13TLSCountUnsupported,
    YMA13TLSCountNoDelayFailed,
    YMA13TLSCountSendErrors,
    YMA13TLSCountResourceBypass,
    YMA13TLSCounterCount
} YMA13TLSCounter;

#ifdef __OBJC__
@class NSString;
#ifdef __cplusplus
extern "C" {
#endif
/* Read-only, memory-only snapshots; neither function performs network I/O. */
extern NSString *YMA13TLSDiagnosticSummary(void);
extern NSString *YMA13TLSDiagnosticDetails(void);
#ifdef __cplusplus
}
#endif
#endif

#endif /* YM_A13_TLS_DIAGNOSTICS_H */
