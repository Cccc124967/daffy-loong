#import <AppKit/AppKit.h>

namespace fc {
bool desktop_visible() noexcept {
    return (NSApp.occlusionState & NSApplicationOcclusionStateVisible) != 0;
}
}
