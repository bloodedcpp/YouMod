#import "Headers.h"

%group YMA13ShortsThrottle
%hook YTReelExperimentConfig

- (BOOL)iosEnableShortsMultiVideoPrefetchUpdates {
    return IS_ENABLED(A13ShortsThrottleEnabled) ? NO : %orig;
}

- (BOOL)enablePrefetchDataInInitialRwe {
    return IS_ENABLED(A13ShortsThrottleEnabled) ? NO : %orig;
}

- (BOOL)isInlinePrefetchDataOnReelInsertionEnabled {
    return IS_ENABLED(A13ShortsThrottleEnabled) ? NO : %orig;
}

%end
%end

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13ShortsThrottleEnabled: @YES}];
    %init(YMA13ShortsThrottle);
}
