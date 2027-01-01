#import "Headers.h"

// DeArrow thumbnail replacement (https://dearrow.ajay.app)
// API docs: https://wiki.sponsor.ajay.app/w/API_Docs/DeArrow
//
// The ELMImageNode hooks let %orig load YouTube's thumbnail first, then we look
// up DeArrow for a replacement frame and call -[ELMImageNode setImage:] again.
// Replacement choice: trusted community thumbnail (locked = true or votes >= 0),
// else a random-time screenshot (randomTime * videoDuration) when the duration
// is known, else YouTube's thumbnail stays as-is.

@interface YMDeArrow ()
+ (NSString *)cachePath;
+ (void)loadCacheIfNeeded;
+ (void)scheduleCacheSave;
+ (NSDictionary *)cachedEntryForVideoID:(NSString *)videoID;
+ (NSNumber *)pickTimeFromBranding:(NSDictionary *)json;
+ (void)fetchBrandingForVideoID:(NSString *)videoID completion:(void (^)(NSNumber *time))completion;
+ (void)loadImageForVideoID:(NSString *)videoID time:(double)time node:(ELMImageNode *)node;
+ (void)applyImage:(UIImage *)image toNode:(ELMImageNode *)node videoID:(NSString *)videoID;
@end

// videoID -> @{ @"time": NSNumber } for a DeArrow frame, or @{} (no @"time") = keep YouTube's.
static NSMutableDictionary<NSString *, NSDictionary *> *ymDeArrowCache = nil;
static NSCache<NSString *, UIImage *> *ymDeArrowImages = nil;
static BOOL ymDeArrowCacheLoaded = NO;
typedef void (^YMDeArrowBrandingCompletion)(NSNumber *time);
static NSMutableDictionary<NSString *, NSMutableArray<YMDeArrowBrandingCompletion> *> *ymDeArrowBrandingPending;
static NSMutableDictionary<NSString *, NSHashTable<ELMImageNode *> *> *ymDeArrowImagesPending;

// Marks which video a node is currently displaying so late results are dropped
// after cell reuse.
static const void *kYMDeArrowNodeVideoID = &kYMDeArrowNodeVideoID;
static const void *kYMDeArrowNodeBrandingID = &kYMDeArrowNodeBrandingID;

static void ymPrepareDeArrowCaches(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        ymDeArrowCache = [NSMutableDictionary dictionary];
        // NSCache evicts automatically under memory pressure.
        ymDeArrowImages = [NSCache new];
        ymDeArrowImages.countLimit = 96;
        ymDeArrowImages.totalCostLimit = 24 * 1024 * 1024;
        ymDeArrowBrandingPending = [NSMutableDictionary dictionary];
        ymDeArrowImagesPending = [NSMutableDictionary dictionary];
    });
}

@implementation YMDeArrow

#pragma mark - Entry point

+ (void)applyToNode:(ELMImageNode *)node forURL:(NSURL *)url {
    if (!IS_ENABLED(DeArrowEnabled) || !node || !url) return;
    NSString *videoID = [YMHelpers extractYouTubeVideoID:url.absoluteString];
    if (videoID.length != 11 || ![url.host isEqualToString:@"i.ytimg.com"]) return;
    ymPrepareDeArrowCaches();

    // Tag the node; if it gets reused for another video, late callbacks bail out.
    objc_setAssociatedObject(node, kYMDeArrowNodeVideoID, videoID, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    UIImage *image = [ymDeArrowImages objectForKey:videoID];
    if (image) {
        [self applyImage:image toNode:node videoID:videoID];
        return;
    }

    NSDictionary *entry = [self cachedEntryForVideoID:videoID];
    if (entry) {
        NSNumber *time = entry[@"time"];
        if (time) [self loadImageForVideoID:videoID time:time.doubleValue node:node];
        return;
    }

    // The cache and download hooks can both ask for the same node before branding returns.
    @synchronized (node) {
        if ([objc_getAssociatedObject(node, kYMDeArrowNodeBrandingID) isEqualToString:videoID]) return;
        objc_setAssociatedObject(node, kYMDeArrowNodeBrandingID, videoID, OBJC_ASSOCIATION_COPY_NONATOMIC);
    }
    __weak ELMImageNode *weakNode = node;
    [self fetchBrandingForVideoID:videoID completion:^(NSNumber *time) {
        ELMImageNode *target = weakNode;
        @synchronized (target) {
            if ([objc_getAssociatedObject(target, kYMDeArrowNodeBrandingID) isEqualToString:videoID]) {
                objc_setAssociatedObject(target, kYMDeArrowNodeBrandingID, nil, OBJC_ASSOCIATION_COPY_NONATOMIC);
            }
        }
        if (time && target && [objc_getAssociatedObject(target, kYMDeArrowNodeVideoID) isEqualToString:videoID]) {
            [self loadImageForVideoID:videoID time:time.doubleValue node:target];
        }
    }];
}

#pragma mark - Cache

+ (NSString *)cachePath {
    // Not NSCachesDirectory: Cache.x wipes it at launch when AutoClearCache is on.
    NSString *appSupport = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES).firstObject;
    NSString *dir = [appSupport stringByAppendingPathComponent:@"YouMod"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    return [dir stringByAppendingPathComponent:@"DeArrowCache.plist"];
}

+ (void)loadCacheIfNeeded {
    @synchronized (ymDeArrowCache) {
        if (ymDeArrowCacheLoaded) return;
        ymDeArrowCacheLoaded = YES;
        NSDictionary *disk = [NSDictionary dictionaryWithContentsOfFile:[self cachePath]];
        NSTimeInterval now = NSDate.date.timeIntervalSince1970;
        for (NSString *key in disk) {
            NSDictionary *entry = disk[key];
            if ([entry isKindOfClass:[NSDictionary class]] && [entry[@"expires"] doubleValue] > now) {
                ymDeArrowCache[key] = entry;
            }
        }
    }
}

+ (void)scheduleCacheSave {
    static BOOL pending = NO;
    @synchronized (ymDeArrowCache) {
        if (pending) return;
        pending = YES;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSDictionary *snapshot;
        @synchronized (ymDeArrowCache) {
            snapshot = [ymDeArrowCache copy];
            pending = NO;
        }
        [snapshot writeToFile:[self cachePath] atomically:YES];
    });
}

+ (NSDictionary *)cachedEntryForVideoID:(NSString *)videoID {
    [self loadCacheIfNeeded];
    @synchronized (ymDeArrowCache) {
        NSDictionary *entry = ymDeArrowCache[videoID];
        if (entry && [entry[@"expires"] doubleValue] > NSDate.date.timeIntervalSince1970) return entry;
        if (entry) [ymDeArrowCache removeObjectForKey:videoID];
    }
    return nil;
}

#pragma mark - Branding lookup

// Returns the frame time (seconds) for the video, or nil to keep YouTube's thumbnail.
+ (NSNumber *)pickTimeFromBranding:(NSDictionary *)json {
    // API returns thumbnails in quality order; a submission is only trusted when
    // locked = true or votes >= 0. Entries marked original = true are "the original
    // is fine" votes, not replacements, so they are skipped.
    NSArray *thumbnails = [json[@"thumbnails"] isKindOfClass:[NSArray class]] ? json[@"thumbnails"] : nil;
    for (NSDictionary *thumb in thumbnails) {
        if (![thumb isKindOfClass:[NSDictionary class]]) continue;
        if (![thumb[@"locked"] boolValue] && [thumb[@"votes"] integerValue] < 0) continue;
        if ([thumb[@"original"] boolValue]) continue;
        NSNumber *timestamp = thumb[@"timestamp"];
        if ([timestamp isKindOfClass:[NSNumber class]]) return timestamp;
    }
    // No usable submission: fall back to a server-picked random-time screenshot.
    // randomTime (0..1) must be multiplied by the duration; unusable when unknown.
    NSNumber *duration = json[@"videoDuration"];
    NSNumber *randomTime = json[@"randomTime"];
    if ([duration isKindOfClass:[NSNumber class]] && [randomTime isKindOfClass:[NSNumber class]] && duration.doubleValue > 0) {
        return @(randomTime.doubleValue * duration.doubleValue);
    }
    return nil;
}

+ (void)fetchBrandingForVideoID:(NSString *)videoID completion:(void (^)(NSNumber *time))completion {
    ymPrepareDeArrowCaches();
    NSNumber *cachedTime;
    BOOL cached = NO;
    @synchronized (ymDeArrowCache) {
        // Close the cache-miss/request-registration race for concurrent callers.
        NSDictionary *entry = ymDeArrowCache[videoID];
        cached = entry && [entry[@"expires"] doubleValue] > NSDate.date.timeIntervalSince1970;
        if (cached) {
            cachedTime = entry[@"time"];
        } else {
            NSMutableArray *waiting = ymDeArrowBrandingPending[videoID];
            if (waiting) {
                if (completion) [waiting addObject:[completion copy]];
                return;
            }
            waiting = [NSMutableArray array];
            if (completion) [waiting addObject:[completion copy]];
            ymDeArrowBrandingPending[videoID] = waiting;
        }
    }
    if (cached) {
        dispatch_async(dispatch_get_main_queue(), ^{ if (completion) completion(cachedTime); });
        return;
    }
    NSString *urlStr = [NSString stringWithFormat:@"https://sponsor.ajay.app/api/branding?videoID=%@", videoID];
    NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithURL:[NSURL URLWithString:urlStr] completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSDictionary *entry = nil;
        NSTimeInterval expires = NSDate.date.timeIntervalSince1970;
        if (!error) {
            NSInteger statusCode = ((NSHTTPURLResponse *)response).statusCode;
            if (statusCode == 200) {
                NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                if ([json isKindOfClass:[NSDictionary class]]) {
                    NSNumber *time = [self pickTimeFromBranding:json];
                    if (time) entry = @{ @"time": time, @"expires": @(expires + 7 * 24 * 3600) };
                    // Negative result: shorter TTL so new submissions get picked up.
                    else entry = @{ @"expires": @(expires + 24 * 3600) };
                }
            } else if (statusCode == 404) {
                // No branding exists for this video at all.
                entry = @{ @"expires": @(expires + 24 * 3600) };
            }
            // Other failures are not cached so the lookup retries later.
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            NSArray *waiting;
            @synchronized (ymDeArrowCache) {
                if (entry) ymDeArrowCache[videoID] = entry;
                waiting = [ymDeArrowBrandingPending[videoID] copy];
                [ymDeArrowBrandingPending removeObjectForKey:videoID];
            }
            if (entry) [self scheduleCacheSave];
            for (YMDeArrowBrandingCompletion callback in waiting) callback(entry[@"time"]);
        });
    }];
    [task resume];
}

#pragma mark - Frame image

+ (void)loadImageForVideoID:(NSString *)videoID time:(double)time node:(ELMImageNode *)node {
    if (!node) return;
    ymPrepareDeArrowCaches();
    NSURLComponents *url = [NSURLComponents componentsWithString:@"https://dearrow-thumb.ajay.app/api/v1/getThumbnail"];
    url.queryItems = @[
        [NSURLQueryItem queryItemWithName:@"videoID" value:videoID],
        [NSURLQueryItem queryItemWithName:@"time" value:[NSString stringWithFormat:@"%.3f", time]],
    ];
    // Match the image cache's per-video identity, even if metadata is refreshed.
    NSString *requestKey = videoID;
    UIImage *cachedImage;
    @synchronized (ymDeArrowCache) {
        cachedImage = [ymDeArrowImages objectForKey:videoID];
        if (!cachedImage) {
            NSHashTable *waiting = ymDeArrowImagesPending[requestKey];
            if (waiting) {
                [waiting addObject:node];
                return;
            }
            waiting = [NSHashTable weakObjectsHashTable];
            [waiting addObject:node];
            ymDeArrowImagesPending[requestKey] = waiting;
        }
    }
    if (cachedImage) { [self applyImage:cachedImage toNode:node videoID:videoID]; return; }
    NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithURL:url.URL completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        UIImage *image = nil;
        if (!error && data.length > 0 && ((NSHTTPURLResponse *)response).statusCode == 200) {
            image = [UIImage imageWithData:data];
        }
        CGImageRef cgImage = image.CGImage;
        NSUInteger cost = cgImage ? CGImageGetBytesPerRow(cgImage) * CGImageGetHeight(cgImage)
                                  : (NSUInteger)(image.size.width * image.scale * image.size.height * image.scale * 4);
        NSArray *waiting;
        @synchronized (ymDeArrowCache) {
            if (image) {
                [ymDeArrowImages setObject:image forKey:videoID cost:cost];
            }
            waiting = ymDeArrowImagesPending[requestKey].allObjects;
            [ymDeArrowImagesPending removeObjectForKey:requestKey];
        }
        // Remove the inflight marker on every outcome, including failures.
        if (image) {
            for (ELMImageNode *target in waiting) [self applyImage:image toNode:target videoID:videoID];
        }
    }];
    [task resume];
}

+ (void)applyImage:(UIImage *)image toNode:(ELMImageNode *)node videoID:(NSString *)videoID {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *expected = objc_getAssociatedObject(node, kYMDeArrowNodeVideoID);
        if (![expected isEqualToString:videoID]) return;
        [node setImage:image];
        // %orig's own download may land after us and overwrite the frame; assert once more.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            NSString *current = objc_getAssociatedObject(node, kYMDeArrowNodeVideoID);
            if ([current isEqualToString:videoID]) [node setImage:image];
        });
    });
}

@end

#pragma mark - ELMImageNode Hooks

%group YMDeArrowImageHooks
%hook ELMImageNode

- (id)downloadImageWithURL:(NSURL *)URL shouldRetry:(BOOL)retry callbackQueue:(id)queue downloadProgress:(id)progress completion:(id)completion {
    if (IS_ENABLED(DeArrowEnabled)) [YMDeArrow applyToNode:self forURL:URL];
    return %orig;
}

- (void)cachedImageWithURL:(NSURL *)URL callbackQueue:(id)queue completion:(id)completion {
    if (IS_ENABLED(DeArrowEnabled)) [YMDeArrow applyToNode:self forURL:URL];
    %orig;
}

%end
%end

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{DeArrowEnabled: @NO}];
    %init(YMDeArrowImageHooks);
}
