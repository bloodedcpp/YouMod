#import "Headers.h"

// Opt-in for YouTube 21.51.1. The two void task bodies only log settings/account
// metrics; retain task objects and scheduling. The font itself stays enabled.
%group YMA13StartupTasksTrim

%hook YTStartupNonCriticalSettingsLoggingTask
- (void)executeStartupTask {}
%end

%hook YTStartupNonCriticalNumberOfAccountsOnDeviceTask
- (void)executeStartupTask {}
%end

%hook YTColdConfigCrossPlatformCoreClientGlobalConfigImpl
- (BOOL)iosEnableMarqueeVariableFontPrecriticalPrewarm {
    return NO;
}

- (BOOL)iosEnableMarqueeVariableFontPrewarm {
    return NO;
}
%end

%end

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13StartupTasksTrim: @NO}];
    // Install before the host runs startup tasks, only when enabled at launch.
    if (IS_ENABLED(A13StartupTasksTrim)) {
        %init(YMA13StartupTasksTrim);
    }
}
