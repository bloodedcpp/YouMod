#import "Headers.h"

// Experimental and opt-in. These are analytics collection gates confirmed in
// YouTube 21.51.1, rather than playback/QOE or network transport entry points.
%group YMA13AnalyticsTrim

%hook FIRAnalytics

+ (void)setAnalyticsCollectionEnabled:(BOOL)enabled {
    %orig(IS_ENABLED(A13AnalyticsTrimEnabled) ? NO : enabled);
}

%end

%hook APMAnalytics

+ (void)setAnalyticsEnabled:(BOOL)enabled persistSetting:(BOOL)persistSetting {
    if (IS_ENABLED(A13AnalyticsTrimEnabled)) {
        // FIRAnalytics forwards its setter with persistSetting:YES. Keep this
        // temporary YouMod override in memory so disabling it and restarting
        // can restore the host's own analytics/consent policy.
        %orig(NO, NO);
    } else {
        %orig(enabled, persistSetting);
    }
}

%end

%hook CCTClearcutLogger

+ (void)setEnabled:(BOOL)enabled {
    %orig(IS_ENABLED(A13AnalyticsTrimEnabled) ? NO : enabled);
}

%end
%end

static void YMA13DisableKnownAnalyticsClients(void) {
    if (!IS_ENABLED(A13AnalyticsTrimEnabled)) return;

    // Resolve optional classes at runtime: no new link dependency on Firebase
    // or Clearcut, and no invented collection-state getter is needed.
    Class analyticsClass = NSClassFromString(@"APMAnalytics");
    if ([analyticsClass respondsToSelector:@selector(setAnalyticsEnabled:persistSetting:)]) {
        [analyticsClass setAnalyticsEnabled:NO persistSetting:NO];
    }

    Class clearcutClass = NSClassFromString(@"CCTClearcutLogger");
    if ([clearcutClass respondsToSelector:@selector(disableLogging)]) {
        [clearcutClass disableLogging];
    }
}

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13AnalyticsTrimEnabled: @NO}];
    %init(YMA13AnalyticsTrim);
    if (IS_ENABLED(A13AnalyticsTrimEnabled)) {
        // Install gates immediately, but avoid initializing analytics classes
        // from a dylib constructor. No timer, polling or network hooks.
        dispatch_async(dispatch_get_main_queue(), ^{
            YMA13DisableKnownAnalyticsClients();
        });
    }
}
