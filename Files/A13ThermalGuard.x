#import "Headers.h"
#import <stdatomic.h>

NSNotificationName const YouModA13ThermalGuardDidChangeNotification = @"YouModA13ThermalGuardDidChangeNotification";

static _Atomic(NSInteger) ymA13ThermalResolutionCap = 0;
static NSTimeInterval ymA13LastThermalPill = -120.0;

NSInteger YouModA13ThermalResolutionCap(void) {
    return atomic_load(&ymA13ThermalResolutionCap);
}

BOOL YouModA13ShouldReduceAnimations(void) {
    return YouModA13ThermalResolutionCap() > 0;
}

// Notifications and all player/UI work are serialized on the main queue. No timer
// or polling is needed, and user quality/appearance preferences are never changed.
static void YMReconcileA13ThermalState(void) {
    NSProcessInfoThermalState state = NSProcessInfo.processInfo.thermalState;
    NSInteger cap = 0;
    if (IS_ENABLED(A13ThermalGuardEnabled)) {
        if (state == NSProcessInfoThermalStateSerious) cap = 720;
        else if (state == NSProcessInfoThermalStateCritical) cap = 480;
    }
    NSInteger previousCap = atomic_exchange(&ymA13ThermalResolutionCap, cap);
    if (previousCap == cap) return;

    YouModA13RefreshPlaybackQuality();
    [[NSNotificationCenter defaultCenter] postNotificationName:YouModA13ThermalGuardDidChangeNotification object:nil];

    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    if (cap > 0 && UIApplication.sharedApplication.applicationState == UIApplicationStateActive
        && now - ymA13LastThermalPill >= 120.0) {
        ymA13LastThermalPill = now;
        YouModShowPill([NSString stringWithFormat:@"A13: thermal guard — up to %ldp", (long)cap], YES);
    }
}

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13ThermalGuardEnabled: @YES}];
    dispatch_async(dispatch_get_main_queue(), ^{
        // Read first: Foundation starts delivering thermal notifications after
        // the process has queried thermalState. Reconcile again after observing.
        (void)NSProcessInfo.processInfo.thermalState;
        NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
        for (NSNotificationName name in @[NSProcessInfoThermalStateDidChangeNotification,
                                           NSUserDefaultsDidChangeNotification,
                                           UIApplicationDidBecomeActiveNotification]) {
            [center addObserverForName:name object:nil queue:NSOperationQueue.mainQueue usingBlock:^(__unused NSNotification *note) {
                YMReconcileA13ThermalState();
            }];
        }
        YMReconcileA13ThermalState();
    });
}
