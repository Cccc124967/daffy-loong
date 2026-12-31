#include "feeds.h"
#import <AppKit/AppKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

namespace fc::feed {
Service& service() {
    static Service feeds(fetch);
    return feeds;
}

std::string choose_file() try {
    @autoreleasepool {
        NSOpenPanel* panel = [NSOpenPanel openPanel];
        panel.canChooseFiles = YES;
        panel.canChooseDirectories = NO;
        panel.allowsMultipleSelection = NO;
        panel.resolvesAliases = NO;
        const auto label = tr("feed.files");
        panel.title = [NSString stringWithUTF8String:label.c_str()];
        NSMutableArray<UTType*>* types = [NSMutableArray array];
        for (NSString* ext in @[@"yaml", @"yml", @"txt", @"conf", @"sub", @"json"]) {
            UTType* type = [UTType typeWithFilenameExtension:ext];
            if (type) [types addObject:type];
        }
        panel.allowedContentTypes = types;
        if ([panel runModal] != NSModalResponseOK || !panel.URL.isFileURL) return {};
        const char* path = panel.URL.fileSystemRepresentation;
        return path ? std::string(path) : std::string{};
    }
} catch (...) { return {}; }
} // namespace fc::feed
