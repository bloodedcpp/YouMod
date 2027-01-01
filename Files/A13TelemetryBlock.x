#import "Headers.h"
#import <stdatomic.h>
#import <stdint.h>

// The logging-named YTI headers in this repository are protobuf containers,
// not event senders. Do not suppress their serialization or playback QOE objects.
static _Atomic(uint64_t) ymA13BlockedTelemetryRequests = 0;

uint64_t YouModA13BlockedTelemetryCount(void) {
    return atomic_load_explicit(&ymA13BlockedTelemetryRequests, memory_order_relaxed);
}

static BOOL YMA13IsTelemetryURL(NSURL *URL) {
    if (!URL) return NO;
    NSString *scheme = URL.scheme.lowercaseString;
    if (![scheme isEqualToString:@"https"] && ![scheme isEqualToString:@"http"]) return NO;
    NSNumber *port = URL.port;
    if (port && port.integerValue != ([scheme isEqualToString:@"https"] ? 443 : 80)) return NO;

    NSString *host = URL.host.lowercaseString;
    BOOL fullHost = [host isEqualToString:@"firebaselogging-pa.googleapis.com"] ||
                    [host isEqualToString:@"app-measurement.com"] ||
                    [host isEqualToString:@"crashlyticsreports-pa.googleapis.com"];
    BOOL playHost = [host isEqualToString:@"play.googleapis.com"];
    BOOL youtubeHost = [host isEqualToString:@"www.youtube.com"] || [host isEqualToString:@"youtube.com"];
    if (!fullHost && !playHost && !youtubeHost) return NO;
    NSURLComponents *components = [NSURLComponents componentsWithURL:URL resolvingAgainstBaseURL:NO];
    NSString *path = components.percentEncodedPath;
    if (!host.length || !path) return NO;
    BOOL exactPath = (playHost && [path isEqualToString:@"/log"]) ||
                    (youtubeHost && ([path isEqualToString:@"/youtubei/v1/log_event"] ||
                                     [path isEqualToString:@"/api/stats/atr"] ||
                                     [path isEqualToString:@"/api/stats/qoe"] ||
                                     [path isEqualToString:@"/ptracking"]));
    if (!fullHost && !exactPath) return NO;

    // Protected playback/account paths win even on an allowlisted logging host.
    // Decode for exclusions only, so escaped auth/watchtime cannot be blocked;
    // the actual telemetry allowlist above still requires an exact encoded path.
    NSString *protectedPathValue = components.path ?: path;
    static NSArray<NSString *> *protectedPaths;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        protectedPaths = @[@"/api/stats/watchtime", @"/api/stats/playback",
                           @"/youtubei/v1/player", @"/youtubei/v1/browse",
                           @"/youtubei/v1/next", @"/youtubei/v1/get_watch",
                           @"/youtubei/v1/search"];
    });
    for (NSString *protectedPath in protectedPaths) {
        if ([protectedPathValue isEqualToString:protectedPath] ||
            [protectedPathValue hasPrefix:[protectedPath stringByAppendingString:@"/"]]) return NO;
    }
    for (NSString *component in protectedPathValue.pathComponents) {
        if ([component isEqualToString:@"auth"] || [component isEqualToString:@"account"] ||
            [component isEqualToString:@"oauth"] || [component isEqualToString:@"oauth2"]) return NO;
    }

    // Exact hosts and exact paths only. YouTube hosts above already occur in
    // the local source; other hosts/CDNs cannot enter this protocol.
    return YES;
}

@interface YMA13TelemetryURLProtocol : NSURLProtocol
@property (atomic, assign) BOOL ymStopped;
@end

@implementation YMA13TelemetryURLProtocol

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    return IS_ENABLED(A13TelemetryBlockEnabled) && YMA13IsTelemetryURL(request.URL);
}

+ (BOOL)canInitWithTask:(NSURLSessionTask *)task {
    return [self canInitWithRequest:task.currentRequest ?: task.originalRequest];
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}

- (void)startLoading {
    // canInit has already claimed an allowlisted request. Complete that request
    // even if the switch changes now; disabling prevents subsequent claims.
    // No forwarding session, network access, NSError or per-URL log is needed.
    // Transport success cannot guarantee that an application's own payload
    // validation will accept an empty response; this is why the option is OFF.
    if (self.ymStopped) return;
    NSHTTPURLResponse *response = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL
                                                          statusCode:204
                                                         HTTPVersion:@"HTTP/1.1"
                                                        headerFields:@{@"Content-Length": @"0",
                                                                       @"Cache-Control": @"no-store"}];
    id<NSURLProtocolClient> client = self.client;
    atomic_fetch_add_explicit(&ymA13BlockedTelemetryRequests, 1, memory_order_relaxed);
    [client URLProtocol:self didReceiveResponse:response cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    if (!self.ymStopped) [client URLProtocolDidFinishLoading:self];
}

- (void)stopLoading {
    self.ymStopped = YES;
}

@end

static NSURLSessionConfiguration *YMA13TelemetryConfiguration(NSURLSessionConfiguration *configuration) {
    if (!IS_ENABLED(A13TelemetryBlockEnabled) || !configuration || configuration.identifier.length) return configuration;
    // Background sessions do not support custom NSURLProtocol classes. Copying
    // leaves caller-owned cookies/cache/timeouts/other configuration intact.
    NSURLSessionConfiguration *copy = [configuration copy];
    NSMutableArray<Class> *protocols = [copy.protocolClasses mutableCopy] ?: [NSMutableArray array];
    Class protocolClass = [YMA13TelemetryURLProtocol class];
    if (![protocols containsObject:protocolClass]) [protocols insertObject:protocolClass atIndex:0];
    copy.protocolClasses = protocols;
    return copy;
}

%group A13TelemetrySessionConfiguration
%hook NSURLSession

+ (NSURLSession *)sessionWithConfiguration:(NSURLSessionConfiguration *)configuration {
    return %orig(YMA13TelemetryConfiguration(configuration));
}

+ (NSURLSession *)sessionWithConfiguration:(NSURLSessionConfiguration *)configuration delegate:(id<NSURLSessionDelegate>)delegate delegateQueue:(NSOperationQueue *)queue {
    return %orig(YMA13TelemetryConfiguration(configuration), delegate, queue);
}

%end
%end

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13TelemetryBlockEnabled: @NO}];
    // Opt-in installation: enabling from OFF requires an app restart. Existing
    // sessions and Cronet/internal networking are not retroactively intercepted.
    if (IS_ENABLED(A13TelemetryBlockEnabled)) {
        %init(A13TelemetrySessionConfiguration);
    }
}
