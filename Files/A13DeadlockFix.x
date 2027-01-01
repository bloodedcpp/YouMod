#import "Headers.h"

// YouTube 21.51.1 updates startup/crash diagnostics under @synchronized(self).
// setPlaybackActive: and the stall callback call setAppStateInfo: while holding
// that lock. Deliver these diagnostic mutations on one queue, after returning
// to their callers, so a synchronous notification cannot wait on that caller.
// This does not change the playback controller or background task itself.
%group YMA13DeadlockFix
%hook YTAppStartupReasonControllerImpl

- (void)receiveBackgroundTaskActiveNotification:(NSNotification *)notification {
    if (!IS_ENABLED(A13DeadlockFixEnabled)) {
        %orig(notification);
        return;
    }

    NSDictionary *userInfo = [notification.userInfo copy];
    NSNotification *snapshot = notification
        ? [NSNotification notificationWithName:[notification.name copy]
                                       object:notification.object
                                     userInfo:userInfo]
        : nil;
    __weak __typeof__(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        // Logos expands %orig using self. Shadow it with a strong receiver
        // obtained inside the block; do not capture the original self strongly.
        __strong __typeof__(weakSelf) self = weakSelf;
        if (!self) return;
        %orig(snapshot);
    });
}

- (void)setPlaybackActive:(BOOL)active {
    if (!IS_ENABLED(A13DeadlockFixEnabled)) {
        %orig(active);
        return;
    }

    __weak __typeof__(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        __strong __typeof__(weakSelf) self = weakSelf;
        if (!self) return;
        %orig(active);
    });
}

- (void)stallDetectedWithApplicationState:(NSInteger)applicationState elapsedTime:(NSTimeInterval)elapsedTime {
    if (!IS_ENABLED(A13DeadlockFixEnabled)) {
        %orig(applicationState, elapsedTime);
        return;
    }

    __weak __typeof__(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        __strong __typeof__(weakSelf) self = weakSelf;
        if (!self) return;
        %orig(applicationState, elapsedTime);
    });
}

%end
%end

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13DeadlockFixEnabled: @YES}];
    %init(YMA13DeadlockFix);
}
