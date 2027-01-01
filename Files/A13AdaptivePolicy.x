#import "Headers.h"
#import <stdatomic.h>

enum {
    YMA13AdaptiveResolutionMask = 1023,
    YMA13AdaptiveEnabled = 1 << 10,
    YMA13AdaptiveThirtyFPS = 1 << 11,
    YMA13AdaptiveFlatUI = 1 << 12,
    YMA13AdaptiveTrimShorts = 1 << 13,
    YMA13AdaptiveStopInline = 1 << 14
};

// Pure matrix: Wi-Fi takes precedence over cellular when both are reported.
// An unknown battery (-1) never activates a low-battery rule.
static uint32_t YMA13AdaptiveRules(BOOL enabled, BOOL wifi, BOOL cellular,
                                 BOOL expensive, BOOL constrained, BOOL forced,
                                 float battery) {
    if (!enabled) return 0;
    uint32_t state = YMA13AdaptiveEnabled;
    BOOL lowBattery = battery >= 0.0f && battery <= 0.25f;
    BOOL lowData = constrained || forced;
    if (wifi) {
        if (expensive) return state | 720 | YMA13AdaptiveStopInline;
        return lowBattery ? state | 720 | YMA13AdaptiveFlatUI : state;
    }
    if (cellular) {
        state |= lowBattery ? 480 | YMA13AdaptiveThirtyFPS | YMA13AdaptiveFlatUI : 720;
        if (lowData) state |= YMA13AdaptiveTrimShorts;
        if (lowData && lowBattery) state |= YMA13AdaptiveStopInline;
    }
    return state;
}

static _Atomic(uint32_t) ymA13AdaptiveState = YMA13AdaptiveEnabled;
static nw_path_monitor_t ymA13AdaptiveMonitor;
static NSUInteger ymA13AdaptiveMonitorGeneration;
static BOOL ymA13AdaptiveWifi, ymA13AdaptiveCellular;
static BOOL ymA13AdaptiveExpensive, ymA13AdaptiveConstrained;
static BOOL ymA13AdaptiveWatchingBattery, ymA13AdaptivePreviousBatteryMonitoring;
// Accessed only on the main queue, including synchronous UIDevice callbacks.
static BOOL ymA13AdaptiveReconciling, ymA13AdaptiveReconcilePending;
static NSHashTable<UIVisualEffectView *> *ymA13AdaptiveEffectViews;
static const void *kYMA13AdaptiveBlurRecord = &kYMA13AdaptiveBlurRecord;
static const void *kYMA13AdaptiveBudget = &kYMA13AdaptiveBudget;

static NSHashTable<UIVisualEffectView *> *YMA13AdaptiveEnsureEffectViews(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{ ymA13AdaptiveEffectViews = [NSHashTable weakObjectsHashTable]; });
    return ymA13AdaptiveEffectViews;
}

// Shared Headers.h bridge keeps the old feed modules byte-for-byte unchanged.
// Their saved standalone switches resume when Adaptive Policy is disabled.
// Never call IS_ENABLED here: that macro calls this function.
BOOL YouModA13AdaptivePreferenceEnabled(NSString *key) {
    uint32_t state = atomic_load_explicit(&ymA13AdaptiveState, memory_order_relaxed);
    if (state & YMA13AdaptiveEnabled) {
        if ([key isEqualToString:A13ShortsThrottleEnabled]) return (state & YMA13AdaptiveTrimShorts) != 0;
        if ([key isEqualToString:A13InlinePlaybackOffEnabled]) return (state & YMA13AdaptiveStopInline) != 0;
    }
    return [[NSUserDefaults standardUserDefaults] boolForKey:key];
}

// Scope reduction to the first owning YouTube controller in a normal app window.
// Never walk through a UIKit alert/input/control to a distant YouTube parent.
static UIViewController *YMA13AdaptiveBlurOwner(UIVisualEffectView *view) {
    if (!view.window || view.window.windowLevel != UIWindowLevelNormal) return nil;
    UIResponder *responder = view;
    while (responder) {
        if ([responder isKindOfClass:UIInputView.class] || [responder isKindOfClass:UIControl.class]) return nil;
        if ([responder isKindOfClass:UIViewController.class]) {
            UIViewController *owner = (UIViewController *)responder;
            if ([owner isKindOfClass:UIAlertController.class] ||
                [owner isKindOfClass:UIInputViewController.class]) return nil;
            Class cls = owner.class;
            if ([NSBundle bundleForClass:cls] != NSBundle.mainBundle ||
                ![NSStringFromClass(cls) hasPrefix:@"YT"]) return nil;
            return owner;
        }
        responder = responder.nextResponder;
    }
    return nil;
}

static UIColor *YMA13AdaptiveBlurFill(UIViewController *owner) {
    // Overlay controllers are siblings of YTPlayerViewController, not subclasses.
    // Check public containment as well, for a nested YouTube controls controller.
    for (UIViewController *controller = owner; controller; controller = controller.parentViewController) {
        if ([controller isKindOfClass:UIAlertController.class] ||
            [controller isKindOfClass:UIInputViewController.class]) break;
        if ([controller isKindOfClass:NSClassFromString(@"YTPlayerViewController")] ||
            [controller isKindOfClass:NSClassFromString(@"YTMainAppVideoPlayerOverlayViewController")] ||
            [controller isKindOfClass:NSClassFromString(@"YTInlineMutedPlaybackPlayerOverlayViewController")] ||
            [controller isKindOfClass:NSClassFromString(@"YTReelPlayerViewController")] ||
            [controller isKindOfClass:NSClassFromString(@"YTWatchLayerViewController")]) {
            return [UIColor colorWithWhite:0.08 alpha:1.0];
        }
    }
    return UIColor.secondarySystemBackgroundColor;
}

static BOOL YMA13AdaptiveContainsVibrancy(UIVisualEffectView *view) {
    // Flattening a backdrop underneath vibrancy can erase its foreground icons.
    // Keep that effect intact. Bound this local check; never scan the whole UI.
    NSMutableArray<UIView *> *pending = [view.contentView.subviews mutableCopy];
    NSUInteger visited = 0;
    while (pending.count) {
        if (++visited > 64) return YES; // Complex/unknown subtree: leave it alone.
        UIView *child = pending.lastObject;
        [pending removeLastObject];
        if ([child isKindOfClass:UIVisualEffectView.class] &&
            [((UIVisualEffectView *)child).effect isKindOfClass:UIVibrancyEffect.class]) return YES;
        [pending addObjectsFromArray:child.subviews];
    }
    return NO;
}

static BOOL YMA13AdaptiveShouldFlatten(UIVisualEffectView *view) {
    return (atomic_load_explicit(&ymA13AdaptiveState, memory_order_relaxed) & YMA13AdaptiveFlatUI) &&
           YMA13AdaptiveBlurOwner(view) != nil && !YMA13AdaptiveContainsVibrancy(view);
}

static void YMA13AdaptiveRestoreBackground(UIVisualEffectView *view, NSDictionary *record) {
    // Do not overwrite a later background chosen by the host while reduced.
    if ([view.backgroundColor isEqual:record[@"fill"]]) {
        id background = record[@"background"];
        view.backgroundColor = background == NSNull.null ? nil : background;
    }
    if (view.opaque) view.opaque = [record[@"opaque"] boolValue];
}

static void YMA13AdaptiveRefreshEffect(UIVisualEffectView *view) {
    NSDictionary *record = objc_getAssociatedObject(view, kYMA13AdaptiveBlurRecord);
    if (YMA13AdaptiveShouldFlatten(view)) {
        UIVisualEffect *effect = record ? record[@"effect"] : view.effect;
        if ([effect isKindOfClass:UIBlurEffect.class]) view.effect = effect;
    } else if (record) {
        UIVisualEffect *effect = record[@"effect"];
        YMA13AdaptiveRestoreBackground(view, record);
        objc_setAssociatedObject(view, kYMA13AdaptiveBlurRecord, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        view.effect = effect;
    }
}

static void YMA13AdaptiveReconcile(void);

static void YMA13AdaptiveStartMonitor(void) {
    if (ymA13AdaptiveMonitor) return;
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ queue = dispatch_queue_create("com.youmod.a13.adaptive.path", DISPATCH_QUEUE_SERIAL); });
    NSUInteger generation = ++ymA13AdaptiveMonitorGeneration;
    ymA13AdaptiveMonitor = nw_path_monitor_create();
    nw_path_monitor_set_update_handler(ymA13AdaptiveMonitor, ^(nw_path_t path) {
        BOOL satisfied = nw_path_get_status(path) == nw_path_status_satisfied;
        BOOL wifi = satisfied && nw_path_uses_interface_type(path, nw_interface_type_wifi);
        BOOL cellular = satisfied && nw_path_uses_interface_type(path, nw_interface_type_cellular);
        BOOL expensive = satisfied && nw_path_is_expensive(path);
        BOOL constrained = satisfied && nw_path_is_constrained(path);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!ymA13AdaptiveMonitor || generation != ymA13AdaptiveMonitorGeneration) return;
            ymA13AdaptiveWifi = wifi;
            ymA13AdaptiveCellular = cellular;
            ymA13AdaptiveExpensive = expensive;
            ymA13AdaptiveConstrained = constrained;
            YMA13AdaptiveReconcile();
        });
    });
    nw_path_monitor_set_queue(ymA13AdaptiveMonitor, queue);
    nw_path_monitor_start(ymA13AdaptiveMonitor);
}

static void YMA13AdaptiveReconcile(void) {
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{ YMA13AdaptiveReconcile(); });
        return;
    }
    // Set the guard BEFORE reading UIDevice state or invoking its setter.
    // UIDevice may notify synchronously; coalesce such reentry into one later pass.
    if (ymA13AdaptiveReconciling) {
        ymA13AdaptiveReconcilePending = YES;
        return;
    }
    ymA13AdaptiveReconciling = YES;
    @try {
        NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
        BOOL enabled = [defaults boolForKey:A13AdaptivePolicyEnabled];
        UIDevice *device = UIDevice.currentDevice;
        if (enabled) {
            if (!ymA13AdaptiveWatchingBattery) {
                ymA13AdaptivePreviousBatteryMonitoring = device.batteryMonitoringEnabled;
                ymA13AdaptiveWatchingBattery = YES;
                if (!ymA13AdaptivePreviousBatteryMonitoring) device.batteryMonitoringEnabled = YES;
            }
            YMA13AdaptiveStartMonitor();
        } else {
            if (ymA13AdaptiveMonitor) {
                ++ymA13AdaptiveMonitorGeneration;
                nw_path_monitor_cancel(ymA13AdaptiveMonitor);
                ymA13AdaptiveMonitor = nil;
            }
            ymA13AdaptiveWifi = ymA13AdaptiveCellular = NO;
            ymA13AdaptiveExpensive = ymA13AdaptiveConstrained = NO;
            if (ymA13AdaptiveWatchingBattery) {
                ymA13AdaptiveWatchingBattery = NO;
                BOOL restoreMonitoring = ymA13AdaptivePreviousBatteryMonitoring;
                if (device.batteryMonitoringEnabled != restoreMonitoring)
                    device.batteryMonitoringEnabled = restoreMonitoring;
            }
        }
        uint32_t next = YMA13AdaptiveRules(enabled, ymA13AdaptiveWifi, ymA13AdaptiveCellular,
                                         ymA13AdaptiveExpensive, ymA13AdaptiveConstrained,
                                         [defaults boolForKey:A13ForceLowDataMode],
                                         enabled ? device.batteryLevel : -1.0f);
        uint32_t old = atomic_exchange_explicit(&ymA13AdaptiveState, next, memory_order_relaxed);
        if ((old ^ next) & (YMA13AdaptiveFlatUI | YMA13AdaptiveEnabled)) {
            for (UIVisualEffectView *view in [YMA13AdaptiveEnsureEffectViews() allObjects]) YMA13AdaptiveRefreshEffect(view);
        }
        // No player refresh, format callback, reselection, seek, replay, or timer.
        // Existing ABR instances retain their budget; a new instance gets new limits.
    } @finally {
        ymA13AdaptiveReconciling = NO;
        if (ymA13AdaptiveReconcilePending) {
            ymA13AdaptiveReconcilePending = NO;
            dispatch_async(dispatch_get_main_queue(), ^{ YMA13AdaptiveReconcile(); });
        }
    }
}

// Freeze a budget per ABR instance. Network/battery changes must not mutate an
// active Short's format list or enter Player.x's existing quality/replay path.
static uint32_t YMA13AdaptiveBudgetForOwner(id owner) {
    @synchronized (owner) {
        NSNumber *snapshot = objc_getAssociatedObject(owner, kYMA13AdaptiveBudget);
        if (!snapshot) {
            snapshot = @(atomic_load_explicit(&ymA13AdaptiveState, memory_order_relaxed));
            objc_setAssociatedObject(owner, kYMA13AdaptiveBudget, snapshot, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        return snapshot.unsignedIntValue;
    }
}

static BOOL YMA13AdaptiveIsH264(MLFormat *format) {
    // These selectors are already declared/used by the local downloader. Do not
    // assume HAMMIMEType's private codec integer equals a CoreMedia FourCC.
    if (![format respondsToSelector:@selector(formatStream)]) return NO;
    YTIFormatStream *stream = format.formatStream;
    if (![stream respondsToSelector:@selector(mimeType)]) return NO;
    NSString *mime = stream.mimeType;
    if (![mime isKindOfClass:NSString.class]) return NO;
    NSCharacterSet *space = NSCharacterSet.whitespaceAndNewlineCharacterSet;
    NSCharacterSet *quotesAndSpace = [NSCharacterSet characterSetWithCharactersInString:@" \t\r\n\"'"];
    for (NSString *parameter in [mime.lowercaseString componentsSeparatedByString:@";"]) {
        NSRange equal = [parameter rangeOfString:@"="];
        if (equal.location == NSNotFound) continue;
        NSString *key = [[parameter substringToIndex:equal.location] stringByTrimmingCharactersInSet:space];
        if (![key isEqualToString:@"codecs"]) continue;
        NSString *value = [[parameter substringFromIndex:equal.location + 1] stringByTrimmingCharactersInSet:quotesAndSpace];
        for (NSString *entry in [value componentsSeparatedByString:@","]) {
            NSString *codec = [entry stringByTrimmingCharactersInSet:quotesAndSpace];
            if ([codec isEqualToString:@"avc1"] || [codec hasPrefix:@"avc1."] ||
                [codec isEqualToString:@"avc3"] || [codec hasPrefix:@"avc3."]) return YES;
        }
    }
    return NO;
}

static NSArray *YMA13AdaptiveFilterFormats(NSArray *formats, uint32_t budget) {
    NSInteger cap = budget & YMA13AdaptiveResolutionMask;
    if (!(budget & YMA13AdaptiveEnabled) || cap == 0 || formats.count == 0) return formats;
    Class formatClass = NSClassFromString(@"MLFormat");
    BOOL limitFPS = (budget & YMA13AdaptiveThirtyFPS) != 0;
    BOOL keptH264 = NO;
    MLFormat *fallbackH264 = nil;
    BOOL fallbackWithinCap = NO;
    NSInteger fallbackResolution = NSIntegerMax;
    double fallbackFPS = INFINITY;
    NSHashTable *allowed = [NSHashTable hashTableWithOptions:NSPointerFunctionsObjectPointerPersonality | NSPointerFunctionsStrongMemory];
    for (id candidate in formats) {
        if (![candidate isKindOfClass:formatClass] || ![(MLFormat *)candidate isVideo]) continue;
        MLFormat *format = candidate;
        NSInteger resolution = format.singleDimensionResolution;
        double fps = format.FPS;
        BOOL knownFPS = isfinite(fps) && fps > 0.0;
        BOOL withinCap = resolution > 0 && resolution <= cap;
        BOOL strict = withinCap && (!limitFPS || (knownFPS && fps <= 30.0));
        BOOL h264 = YMA13AdaptiveIsH264(format);
        if (strict) {
            [allowed addObject:format];
            if (h264) keptH264 = YES;
        }
        if (!h264) continue;
        // An actual input H.264 stream is the compatibility escape hatch if
        // YTUHD later rejects VP9/AV1. Prefer <=cap, then the smallest known
        // resolution and lowest known FPS. Unknown values sort last.
        NSInteger rankResolution = resolution > 0 ? resolution : NSIntegerMax;
        double rankFPS = knownFPS ? fps : INFINITY;
        if (!fallbackH264 || (withinCap && !fallbackWithinCap) ||
            (withinCap == fallbackWithinCap &&
             (rankResolution < fallbackResolution ||
              (rankResolution == fallbackResolution && rankFPS < fallbackFPS)))) {
            fallbackH264 = format;
            fallbackWithinCap = withinCap;
            fallbackResolution = rankResolution;
            fallbackFPS = rankFPS;
        }
    }
    // No identifiable H.264 in the incoming manifest: codec safety cannot be
    // proven. Leave the existing codec/ABR chain the complete original input.
    if (!fallbackH264) return formats;
    // Strict filtering may leave only VP9/AV1 or no video at all. Preserve one
    // real H.264 fallback even above cap/30 FPS rather than break playback.
    if (!keptH264) [allowed addObject:fallbackH264];
    if (allowed.count == 0) return formats;
    NSMutableArray *result = [NSMutableArray arrayWithCapacity:formats.count];
    for (id candidate in formats) {
        // Preserve all audio/text/foreign objects and the original input order.
        if (![candidate isKindOfClass:formatClass] || ![(MLFormat *)candidate isVideo] ||
            [allowed containsObject:candidate]) [result addObject:candidate];
    }
    return result.count ? result : formats;
}

%group YMA13AdaptivePolicy

%hook MLABRPolicy
- (void)setFormats:(NSArray *)formats {
    %orig(YMA13AdaptiveFilterFormats(formats, YMA13AdaptiveBudgetForOwner(self)));
}
%end

%hook HAMDefaultABRPolicy
- (void)setFormats:(NSArray *)formats {
    %orig(YMA13AdaptiveFilterFormats(formats, YMA13AdaptiveBudgetForOwner(self)));
}
%end

%hook UIVisualEffectView
- (void)didMoveToWindow {
    NSHashTable<UIVisualEffectView *> *views = YMA13AdaptiveEnsureEffectViews();
    %orig;
    if (!NSThread.isMainThread) return;
    if (self.window) [views addObject:self];
    YMA13AdaptiveRefreshEffect(self);
}

- (void)setEffect:(UIVisualEffect *)effect {
    NSHashTable<UIVisualEffectView *> *views = YMA13AdaptiveEnsureEffectViews();
    if (!NSThread.isMainThread) { %orig(effect); return; }
    if (self.window) [views addObject:self];
    NSMutableDictionary *record = objc_getAssociatedObject(self, kYMA13AdaptiveBlurRecord);
    if (YMA13AdaptiveShouldFlatten(self) && [effect isKindOfClass:UIBlurEffect.class]) {
        if (!record) {
            record = [@{@"background": self.backgroundColor ?: (id)NSNull.null,
                        @"opaque": @(self.opaque)} mutableCopy];
            objc_setAssociatedObject(self, kYMA13AdaptiveBlurRecord, record, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        record[@"fill"] = YMA13AdaptiveBlurFill(YMA13AdaptiveBlurOwner(self));
        record[@"effect"] = effect; // Always restore the latest host request.
        %orig(nil);
        self.backgroundColor = record[@"fill"];
        self.opaque = YES;
    } else {
        if (record) {
            YMA13AdaptiveRestoreBackground(self, record);
            objc_setAssociatedObject(self, kYMA13AdaptiveBlurRecord, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
        %orig(effect);
    }
}
%end

%end

%ctor {
    // Allocate before installing ANY hook. Each hook also has a lazy guard.
    YMA13AdaptiveEnsureEffectViews();
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13AdaptivePolicyEnabled: @YES,
                                                             A13ForceLowDataMode: @NO}];
    // Read before other ctors query the legacy feed switches; no UI work here.
    if (![[NSUserDefaults standardUserDefaults] boolForKey:A13AdaptivePolicyEnabled])
        atomic_store_explicit(&ymA13AdaptiveState, 0, memory_order_relaxed);
    %init(YMA13AdaptivePolicy);
    dispatch_async(dispatch_get_main_queue(), ^{
        NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
        for (NSNotificationName name in @[UIDeviceBatteryLevelDidChangeNotification,
                                           NSUserDefaultsDidChangeNotification,
                                           UIApplicationDidBecomeActiveNotification]) {
            [center addObserverForName:name object:nil queue:NSOperationQueue.mainQueue
                            usingBlock:^(__unused NSNotification *note) { YMA13AdaptiveReconcile(); }];
        }
        YMA13AdaptiveReconcile();
    });
}
