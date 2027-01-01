#import "Headers.h"

// Reuse Player.x's event-driven NWPathMonitor. Unknown/Wi-Fi paths keep the
// original URL, as do image requests outside YouTube's thumbnail CDN.
static NSURL *YMA13CellularThumbnailURL(NSURL *URL) {
    if (!IS_ENABLED(A13EconomizeThumbnailsCellular) || !URL) return URL;
    [YouModNetworkMonitor startMonitoring];
    if ([YouModNetworkMonitor networkType] != 2) return URL;

    if (![URL.host.lowercaseString isEqualToString:@"i.ytimg.com"]) return URL;
    NSString *scheme = URL.scheme.lowercaseString;
    if (![scheme isEqualToString:@"https"] && ![scheme isEqualToString:@"http"]) return URL;

    NSURLComponents *components = [NSURLComponents componentsWithURL:URL resolvingAgainstBaseURL:NO];
    NSString *path = components.percentEncodedPath;
    NSArray<NSString *> *parts = [path componentsSeparatedByString:@"/"];
    // /vi/<videoID>/<filename> or /vi_webp/<videoID>/<filename>.
    if (parts.count != 4 || parts[2].length != 11 ||
        (![parts[1] isEqualToString:@"vi"] && ![parts[1] isEqualToString:@"vi_webp"])) return URL;

    NSString *filename = parts.lastObject;
    NSString *stem = filename.stringByDeletingPathExtension;
    NSString *extension = filename.pathExtension;
    if ((![stem isEqualToString:@"maxresdefault"] && ![stem isEqualToString:@"sddefault"]) ||
        (![extension isEqualToString:@"jpg"] && ![extension isEqualToString:@"webp"])) return URL;

    // Change only the last path component; preserve query/fragment/escaping.
    NSString *prefix = [path substringToIndex:path.length - filename.length];
    components.percentEncodedPath = [prefix stringByAppendingFormat:@"hqdefault.%@", extension];
    return components.URL ?: URL;
}

%group A13CellularThumbnails
%hook ELMImageNode

- (id)downloadImageWithURL:(NSURL *)URL shouldRetry:(BOOL)retry callbackQueue:(id)queue downloadProgress:(id)progress completion:(id)completion {
    return %orig(YMA13CellularThumbnailURL(URL), retry, queue, progress, completion);
}

- (void)cachedImageWithURL:(NSURL *)URL callbackQueue:(id)queue completion:(id)completion {
    %orig(YMA13CellularThumbnailURL(URL), queue, completion);
}

%end
%end

%ctor {
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13EconomizeThumbnailsCellular: @YES}];
    if (IS_ENABLED(A13EconomizeThumbnailsCellular)) [YouModNetworkMonitor startMonitoring];
    // Install independently of DeArrow, even when its lookups are disabled.
    %init(A13CellularThumbnails);
}
