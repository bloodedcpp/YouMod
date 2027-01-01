#import "Headers.h"

// Keep the normal launch path; skip only the two optional Rive warm-up flags
// confirmed in YouTube 21.51.1. Turning this off delegates to YouTube.
%group YMA13StartupTrim
%hook YTColdConfig

- (BOOL)mainAppCoreClientIosEnableColdOpenRive {
    return IS_ENABLED(A13StartupTrimEnabled) ? NO : %orig;
}

- (BOOL)mainAppCoreClientIosEnableRiveShadersPrewarm {
    return IS_ENABLED(A13StartupTrimEnabled) ? NO : %orig;
}

%end
%end

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13StartupTrimEnabled: @YES}];
    %init(YMA13StartupTrim);
}
