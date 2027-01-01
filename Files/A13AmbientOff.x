#import "Headers.h"

%group YMA13AmbientOff
%hook YTWatchCinematicContainerController

- (BOOL)isCinematicLightingAllowed {
    return IS_ENABLED(A13AmbientOffEnabled) ? NO : %orig;
}

- (BOOL)isCinematicLightingAvailable {
    return IS_ENABLED(A13AmbientOffEnabled) ? NO : %orig;
}

%end

%hook YTReelExperimentConfig

- (BOOL)isAmbientBackgroundEnabled {
    return IS_ENABLED(A13AmbientOffEnabled) ? NO : %orig;
}

%end

%hook YTColdConfig

- (BOOL)enableSleepTimerLiveActivities {
    return IS_ENABLED(A13AmbientOffEnabled) ? NO : %orig;
}

%end
%end

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13AmbientOffEnabled: @YES}];
    %init(YMA13AmbientOff);
}
