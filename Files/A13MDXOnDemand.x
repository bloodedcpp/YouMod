#import "Headers.h"

// Defer automatic Cast/MDX discovery and request Cast-button-triggered discovery.
// Disabled cloud/DIAL paths can still limit receiver availability after a tap.
// The Cast button and MDXAirPlayAndBluetoothManager are left alone.
%group YMA13MDXOnDemand
%hook GCKCastOptions

- (BOOL)disableDiscoveryAutostart {
    return IS_ENABLED(A13MDXOnDemandEnabled) ? YES : %orig;
}

- (BOOL)startDiscoveryAfterFirstTapOnCastButton {
    return IS_ENABLED(A13MDXOnDemandEnabled) ? YES : %orig;
}

%end

%hook MDXFeatureFlags

- (BOOL)isCastCloudDiscoveryEnabled {
    return IS_ENABLED(A13MDXOnDemandEnabled) ? NO : %orig;
}

- (BOOL)isGetLoungeStatusCheckOnForegroundEnabled {
    return IS_ENABLED(A13MDXOnDemandEnabled) ? NO : %orig;
}

- (BOOL)isDIALProberEnabled {
    return IS_ENABLED(A13MDXOnDemandEnabled) ? NO : %orig;
}

- (BOOL)isActiveDeviceDiscoveryEnabled {
    return IS_ENABLED(A13MDXOnDemandEnabled) ? NO : %orig;
}

- (BOOL)isMDXServiceInitializationDeferred {
    return IS_ENABLED(A13MDXOnDemandEnabled) ? YES : %orig;
}

%end
%end

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13MDXOnDemandEnabled: @YES}];
    %init(YMA13MDXOnDemand);
}
