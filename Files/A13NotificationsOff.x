#import "Headers.h"

// Installed only when enabled at process start: a restart is required in both
// directions. Preserve nonnil YouTube/Firebase component objects and their init
// contracts; suppress the push-specific startup work instead of returning nil.
// This cannot unload Firebase code or undo +load work that preceded this ctor.
static NSError *YMA13PushDisabledError(void) {
    return [NSError errorWithDomain:NSCocoaErrorDomain code:NSUserCancelledError
                           userInfo:@{NSLocalizedDescriptionKey: @"Push notifications disabled in YouMod."}];
}

static void YMA13CompletePushRegistration(void (^completion)(NSError *)) {
    if (!completion) return;
    dispatch_async(dispatch_get_main_queue(), ^{ completion(YMA13PushDisabledError()); });
}

static void YMA13CompletePushToken(void (^completion)(NSString *, NSError *)) {
    if (!completion) return;
    dispatch_async(dispatch_get_main_queue(), ^{ completion(nil, YMA13PushDisabledError()); });
}

%group YMA13NotificationsOff

%hook YTStartupNonCriticalNotificationOsSettingsEntityTask
- (void)executeStartupTask {} // Original is a synchronous void controller-start wrapper.
%end

%hook YTStartupNonCriticalOfflineNotificationTask
- (void)executeStartupTask {} // No completion/wait contract in the original body.
%end

%hook YTNotificationOSSettingEntityControllerImpl
- (void)start {}
%end

%hook YTOfflineNotificationControllerImpl
- (void)start {}
%end

%hook YTNotificationRegistrationManager
- (BOOL)shouldRegisterWithAPNS { return NO; }
- (void)registerWithAPNS {}
- (void)setNeedsRegistrationWithTriggerIdentifier:(id)trigger {}
- (void)setNeedsRegistrationInternalRefreshWithTriggerIdentifier:(id)trigger {}
- (void)handleRegistrationUpdateSkippingAPNS:(BOOL)skipAPNS triggerIdentifier:(id)trigger {}
- (void)finishUserNotificationsRegistrationWithConfig:(id)config {}
%end

%hook YTPushNotificationController
- (void)setupPushNotifications {}
- (void)setNeedsRegistrationWithTriggerIdentifier:(id)trigger {}
- (void)appDidBecomeActive {}
- (void)appWillEnterForeground {}
- (void)userDidChange {}
- (void)updatePushNotificationsEnabledStatus {}
- (BOOL)pushNotificationsEnabled { return NO; }
- (void)pushNotificationsEnabledLazyInit {}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center willPresentNotification:(UNNotification *)notification withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completion {
    if (completion) completion((UNNotificationPresentationOptions)0);
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center didReceiveNotificationResponse:(UNNotificationResponse *)response withCompletionHandler:(void (^)(void))completion {
    if (completion) completion();
}

- (void)application:(UIApplication *)application didReceiveSilentPushNotification:(NSDictionary *)userInfo fetchCompletionHandler:(void (^)(UIBackgroundFetchResult))completion {
    if (completion) completion(UIBackgroundFetchResultNoData);
}
%end

%hook GNPDeviceTokenLifecycleServiceImpl
- (void)application:(UIApplication *)application registerForRemoteNotificationsWithCompletionHandler:(void (^)(NSError *))completion {
    // Binary block invokes confirm this callback takes one NSError argument.
    YMA13CompletePushRegistration(completion);
}
%end

%hook GHKFirebaseCloudMessagingServiceImpl
- (void)startGCMWithDeviceToken:(NSData *)token {}
%end

%hook FIRMessaging
+ (BOOL)isAutoInitEnabledWithUserDefaults:(NSUserDefaults *)defaults { return NO; }
- (BOOL)isAutoInitEnabled { return NO; }
- (void)setAutoInitEnabled:(BOOL)enabled {} // Do not persist a temporary opt-out.
- (void)configureMessagingWithOptions:(id)options {}
- (void)didCompleteConfigure {} // Prevent Messaging's own installation-ID fetch.
- (void)start {} // Prevent token manager, reachability, RMQ/topics and sync setup.
- (void)configureNotificationSwizzlingIfEnabled {}
- (void)setDelegate:(id)delegate {}
- (void)setAPNSToken:(NSData *)token {}
- (void)setAPNSToken:(NSData *)token type:(NSInteger)type {}
- (NSString *)FCMToken { return nil; }

- (void)tokenWithCompletion:(void (^)(NSString *, NSError *))completion {
    YMA13CompletePushToken(completion);
}

- (void)registerWithCompletion:(void (^)(NSError *))completion {
    YMA13CompletePushRegistration(completion);
}

- (void)retrieveFCMTokenForSenderID:(NSString *)senderID completion:(void (^)(NSString *, NSError *))completion {
    YMA13CompletePushToken(completion);
}

- (void)retrieveTokenOrFidForSenderID:(NSString *)senderID completion:(void (^)(NSString *, NSError *))completion {
    YMA13CompletePushToken(completion);
}
%end

%hook UIApplication
- (void)registerForRemoteNotifications {}
- (BOOL)isRegisteredForRemoteNotifications { return NO; }
- (void)setApplicationIconBadgeNumber:(NSInteger)number {
    // Clear once (also requested by the ctor), then avoid repeated OS IPC.
    static dispatch_once_t clearBadgeOnce;
    dispatch_once(&clearBadgeOnce, ^{ %orig(0); });
}
%end

%hook UNUserNotificationCenter
- (void)requestAuthorizationWithOptions:(UNAuthorizationOptions)options completionHandler:(void (^)(BOOL, NSError *))completion {
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(NO, nil); });
}

- (void)setNotificationCategories:(NSSet<UNNotificationCategory *> *)categories {
    // Permit cleanup but prevent registration of new interactive categories.
    if (categories.count == 0) %orig(categories);
}

- (void)addNotificationRequest:(UNNotificationRequest *)request withCompletionHandler:(void (^)(NSError *))completion {
    // No fake successful scheduling: finish once with an explicit cancellation.
    YMA13CompletePushRegistration(completion);
}

- (void)setBadgeCount:(NSInteger)count withCompletionHandler:(void (^)(NSError *))completion {
    // The main-queue ctor clears the badge via UIApplication. No further IPC.
    if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(nil); });
}
// getNotificationSettingsWithCompletionHandler: deliberately retains its real
// OS result. There is no public initializer for a fabricated denied settings
// object; returning nil would violate its nonnull completion contract. The
// YouTube startup settings task is suppressed above, eliminating that poll path.
%end

%hook YTAppDelegate
- (void)application:(UIApplication *)application didRegisterForRemoteNotificationsWithDeviceToken:(NSData *)deviceToken {}
- (void)application:(UIApplication *)application didFailToRegisterForRemoteNotificationsWithError:(NSError *)error {}

- (void)application:(UIApplication *)application didReceiveRemoteNotification:(NSDictionary *)userInfo fetchCompletionHandler:(void (^)(UIBackgroundFetchResult))completion {
    if (completion) completion(UIBackgroundFetchResultNoData);
}
%end

%end

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13NotificationsOff: @NO}];
    if (IS_ENABLED(A13NotificationsOff)) {
        %init(YMA13NotificationsOff);
        dispatch_async(dispatch_get_main_queue(), ^{
            // Retire an APNs registration and local requests from earlier runs.
            // Permission itself is an OS setting and is never rewritten here.
            UIApplication *application = UIApplication.sharedApplication;
            [application unregisterForRemoteNotifications];
            application.applicationIconBadgeNumber = 0;
            UNUserNotificationCenter *center = UNUserNotificationCenter.currentNotificationCenter;
            [center removeAllPendingNotificationRequests];
            [center removeAllDeliveredNotifications];
            [center setNotificationCategories:[NSSet set]];
        });
    }
}
