#import "Headers.h"

%group YMA13InlinePlaybackOff
%hook YTInlineMutedPlaybackStateControllerImpl

- (BOOL)hasIMPBaseConditions {
    return IS_ENABLED(A13InlinePlaybackOffEnabled) ? NO : %orig;
}

%end
%end

%ctor {
    // Opt-in: verify the transition from a feed item to the watch player.
    [[NSUserDefaults standardUserDefaults] registerDefaults:@{A13InlinePlaybackOffEnabled: @NO}];
    %init(YMA13InlinePlaybackOff);
}
