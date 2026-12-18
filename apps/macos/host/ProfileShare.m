#import <AppKit/AppKit.h>
#import <stdlib.h>

@interface ProfileShareDelegate : NSObject <NSSharingServiceDelegate>
@property(nonatomic, strong) NSSharingService *service;
@property(nonatomic, strong) NSURL *directory;
@end

static ProfileShareDelegate *activeShare;

@implementation ProfileShareDelegate
- (void)finish {
    [NSFileManager.defaultManager removeItemAtURL:self.directory error:nil];
    activeShare = nil;
}

- (void)sharingService:(NSSharingService *)service didShareItems:(NSArray *)items {
    [self finish];
}

- (void)sharingService:(NSSharingService *)service didFailToShareItems:(NSArray *)items error:(NSError *)error {
    [self finish];
}
@end

// Called on the AppKit main thread. The sharing service retains access to the
// file until it reports completion or cancellation.
int share_profile(const uint8_t *bytes, size_t length) {
    if (activeShare != nil) return 2;
    NSSharingService *service = [NSSharingService sharingServiceNamed:NSSharingServiceNameSendViaAirDrop];
    if (service == nil) return 0;

    NSString *pattern = [NSTemporaryDirectory() stringByAppendingPathComponent:@"cage-share.XXXXXX"];
    char *path = strdup(pattern.fileSystemRepresentation);
    if (path == NULL) return 0;
    NSURL *directory = mkdtemp(path) == NULL ? nil : [NSURL fileURLWithFileSystemRepresentation:path isDirectory:YES relativeToURL:nil];
    free(path);
    if (directory == nil) return 0;
    NSURL *file = [directory URLByAppendingPathComponent:@"Cage.cageprofile"];
    NSData *data = [NSData dataWithBytes:bytes length:length];
    if (![data writeToURL:file options:NSDataWritingAtomic error:nil] || ![service canPerformWithItems:@[file]]) {
        [NSFileManager.defaultManager removeItemAtURL:directory error:nil];
        return 0;
    }

    ProfileShareDelegate *share = [ProfileShareDelegate new];
    share.service = service;
    share.directory = directory;
    activeShare = share;
    service.delegate = share;
    [service performWithItems:@[file]];
    return 1;
}
