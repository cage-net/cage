#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <SystemExtensions/SystemExtensions.h>
#include <xpc/xpc.h>

static NSString *const ProviderIdentifier = @"rs.cage.desktop.network-extension";
static const long WaitSeconds = 30;

@interface ExtensionActivationDelegate : NSObject <OSSystemExtensionRequestDelegate>
@property (nonatomic) dispatch_semaphore_t semaphore;
@property (nonatomic) NSInteger result;
@property (nonatomic, strong) OSSystemExtensionRequest *request;
@end

static NSMutableSet<ExtensionActivationDelegate *> *PendingDelegates(void) {
    static NSMutableSet<ExtensionActivationDelegate *> *delegates;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ delegates = [NSMutableSet new]; });
    return delegates;
}

@implementation ExtensionActivationDelegate
- (void)signalWithResult:(NSInteger)result {
    self.result = result;
    if (self.semaphore) dispatch_semaphore_signal(self.semaphore);
}
/// 0 = activated; 7 = takes effect after reboot while the previous extension remains active.
- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
    [self signalWithResult:result == OSSystemExtensionRequestWillCompleteAfterReboot ? 7 : 0];
    @synchronized (PendingDelegates()) { [PendingDelegates() removeObject:self]; }
}
- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    NSLog(@"Cage extension activation failed: %@", error);
    [self signalWithResult:-3];
    @synchronized (PendingDelegates()) { [PendingDelegates() removeObject:self]; }
}
- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
    [self signalWithResult:6];
}
- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request
                  actionForReplacingExtension:(OSSystemExtensionProperties *)existing
                                 withExtension:(OSSystemExtensionProperties *)extension {
    return OSSystemExtensionReplacementActionReplace;
}
@end

static int Wait(dispatch_semaphore_t semaphore) {
    return dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, WaitSeconds * NSEC_PER_SEC)) == 0 ? 0 : -4;
}

int ne_mode(void) {
    return [[NSUserDefaults standardUserDefaults] integerForKey:@"CageCaptureMode"] == 1 ? 1 : 0;
}

/// Standalone DNS logging is disabled during VPN sessions and restored to this preference when returning to transparent proxy mode.
int ne_dns_preference(int enabled) {
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if (enabled >= 0) [defaults setBool:enabled != 0 forKey:@"CageDNSLogsBeforeVPN"];
    return [defaults boolForKey:@"CageDNSLogsBeforeVPN"] ? 1 : 0;
}

static NEVPNManager *LoadManagerForMode(int mode, int *errorCode) {
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    __block NSArray<NEVPNManager *> *managers = nil;
    __block NSError *loadError = nil;
    void (^loaded)(NSArray<NEVPNManager *> *, NSError *) = ^(NSArray<NEVPNManager *> *loaded, NSError *error) {
        managers = loaded;
        loadError = error;
        dispatch_semaphore_signal(semaphore);
    };
    if (mode == 1) [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:loaded];
    else [NETransparentProxyManager loadAllFromPreferencesWithCompletionHandler:loaded];
    if (Wait(semaphore) != 0 || loadError) {
        NSLog(@"Cage configuration load failed: %@", loadError);
        *errorCode = -2;
        return nil;
    }
    for (NEVPNManager *manager in managers) {
        NETunnelProviderProtocol *protocol = (NETunnelProviderProtocol *)manager.protocolConfiguration;
        if ([protocol isKindOfClass:[NETunnelProviderProtocol class]] &&
            [protocol.providerBundleIdentifier isEqualToString:ProviderIdentifier] &&
            ((mode == 0 && [manager isKindOfClass:[NETransparentProxyManager class]]) ||
             (mode == 1 && ![manager isKindOfClass:[NETransparentProxyManager class]] &&
              [protocol.providerConfiguration[@"mode"] isEqual:@"packet"]))) {
            *errorCode = 0;
            return manager;
        }
    }
    *errorCode = -1;
    return nil;
}

static NEVPNManager *LoadManager(int *errorCode) {
    return LoadManagerForMode(ne_mode(), errorCode);
}

/// Both session types must be stopped before switching; persistence succeeds only when system preferences are readable.
int ne_set_mode(int mode) {
    @autoreleasepool {
        if (mode != 0 && mode != 1) return -1;
        for (int current = 0; current <= 1; current++) {
            int code;
            NEVPNManager *manager = LoadManagerForMode(current, &code);
            if (code == -2) return code;
            if (manager && manager.connection.status >= NEVPNStatusConnecting &&
                manager.connection.status <= NEVPNStatusDisconnecting) return -7;
        }
        [[NSUserDefaults standardUserDefaults] setInteger:mode forKey:@"CageCaptureMode"];
        return mode;
    }
}

int ne_status(void) {
    @autoreleasepool {
        int code;
        NEVPNManager *manager = LoadManager(&code);
        return manager ? (int)manager.connection.status : code;
    }
}

int ne_activate(void) {
    @autoreleasepool {
        ExtensionActivationDelegate *delegate = [ExtensionActivationDelegate new];
        delegate.semaphore = dispatch_semaphore_create(0);
        delegate.result = -4;
        delegate.request = [OSSystemExtensionRequest activationRequestForExtension:ProviderIdentifier queue:dispatch_get_main_queue()];
        delegate.request.delegate = delegate;
        @synchronized (PendingDelegates()) { [PendingDelegates() addObject:delegate]; }
        [[OSSystemExtensionManager sharedManager] submitRequest:delegate.request];
        int result = Wait(delegate.semaphore) == 0 ? (int)delegate.result : -4;
        delegate.semaphore = nil;
        return result;
    }
}

/// Starts the network extension session (transparent proxy or packet tunnel background service).
int ne_start(void) {
    @autoreleasepool {
        int code;
        int mode = ne_mode();
        NEVPNManager *other = LoadManagerForMode(1 - mode, &code);
        if (code == -2) return code;
        if (other && other.connection.status >= NEVPNStatusConnecting &&
            other.connection.status <= NEVPNStatusDisconnecting) return -7;
        NEVPNManager *manager = LoadManager(&code);
        if (code == -2) return code;
        if (!manager) {
            if (mode == 1) manager = [NETunnelProviderManager new];
            else manager = [NETransparentProxyManager new];
        }
        NETunnelProviderProtocol *protocol = [NETunnelProviderProtocol new];
        protocol.providerBundleIdentifier = ProviderIdentifier;
        protocol.serverAddress = @"Cage";
        protocol.providerConfiguration = mode == 1 ? @{@"mode": @"packet"} : @{};
        manager.protocolConfiguration = protocol;
        manager.localizedDescription = mode == 1 ? @"Cage VPN" : @"Cage";
        manager.enabled = YES;
        dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
        __block NSError *saveError = nil;
        [manager saveToPreferencesWithCompletionHandler:^(NSError *error) {
            saveError = error;
            dispatch_semaphore_signal(semaphore);
        }];
        if (Wait(semaphore) != 0 || saveError) {
            NSLog(@"Cage configuration save failed: %@", saveError);
            return -5;
        }
        semaphore = dispatch_semaphore_create(0);
        __block NSError *reloadError = nil;
        [manager loadFromPreferencesWithCompletionHandler:^(NSError *error) {
            reloadError = error;
            dispatch_semaphore_signal(semaphore);
        }];
        if (Wait(semaphore) != 0 || reloadError) {
            NSLog(@"Cage configuration reload failed: %@", reloadError);
            return -5;
        }
        NSError *startError = nil;
        if (![manager.connection startVPNTunnelAndReturnError:&startError]) {
            NSLog(@"Cage start failed: %@", startError);
            return -6;
        }
        return (int)manager.connection.status;
    }
}

/// Last disconnect error message for the session, freed with free_c_string; returns NULL if none is recorded.
char *ne_last_error(void) {
    @autoreleasepool {
        int code;
        NEVPNManager *manager = LoadManager(&code);
        if (!manager) return NULL;
        dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
        __block NSString *message = nil;
        [manager.connection fetchLastDisconnectErrorWithCompletionHandler:^(NSError *error) {
            message = error.localizedDescription;
            dispatch_semaphore_signal(semaphore);
        }];
        if (Wait(semaphore) != 0 || message.length == 0) return NULL;
        return strdup(message.UTF8String);
    }
}

int ne_stop(void) {
    @autoreleasepool {
        int code;
        NEVPNManager *manager = LoadManager(&code);
        if (!manager) return code == -1 ? 1 : code;
        [manager.connection stopVPNTunnel];
        return (int)manager.connection.status;
    }
}

static NEDNSProxyManager *LoadDNSManager(int *errorCode) {
    NEDNSProxyManager *manager = [NEDNSProxyManager sharedManager];
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    __block NSError *loadError = nil;
    [manager loadFromPreferencesWithCompletionHandler:^(NSError *error) {
        loadError = error;
        dispatch_semaphore_signal(semaphore);
    }];
    if (Wait(semaphore) != 0 || loadError) {
        NSLog(@"Cage DNS configuration load failed: %@", loadError);
        *errorCode = -2;
        return nil;
    }
    *errorCode = 0;
    return manager;
}

int dns_status(void) {
    @autoreleasepool {
        int code;
        NEDNSProxyManager *manager = LoadDNSManager(&code);
        if (!manager) return code;
        NEDNSProxyProviderProtocol *provider = manager.providerProtocol;
        return manager.enabled && [provider.providerBundleIdentifier isEqualToString:ProviderIdentifier] ? 1 : 0;
    }
}

int dns_set_enabled(int enabled) {
    @autoreleasepool {
        int code;
        NEDNSProxyManager *manager = LoadDNSManager(&code);
        if (!manager) return code;
        if (enabled) {
            NEDNSProxyProviderProtocol *provider = [NEDNSProxyProviderProtocol new];
            provider.providerBundleIdentifier = ProviderIdentifier;
            manager.providerProtocol = provider;
            manager.localizedDescription = @"Cage DNS";
        } else if (![manager.providerProtocol.providerBundleIdentifier isEqualToString:ProviderIdentifier]) {
            return 0;
        }
        manager.enabled = enabled != 0;
        dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
        __block NSError *saveError = nil;
        [manager saveToPreferencesWithCompletionHandler:^(NSError *error) {
            saveError = error;
            dispatch_semaphore_signal(semaphore);
        }];
        if (Wait(semaphore) != 0 || saveError) {
            NSLog(@"Cage DNS configuration save failed: %@", saveError);
            return -5;
        }
        return enabled ? 1 : 0;
    }
}

const char *cage_get_app_icon_base64(const char *path_utf8) {
    if (!path_utf8 || strlen(path_utf8) == 0) return NULL;
    @autoreleasepool {
        NSString *path = [NSString stringWithUTF8String:path_utf8];
        NSWorkspace *workspace = [NSWorkspace sharedWorkspace];
        NSImage *icon = nil;
        if ([[NSFileManager defaultManager] fileExistsAtPath:path]) {
            icon = [workspace iconForFile:path];
        } else if ([path containsString:@"."]) {
            NSURL *url = [workspace URLForApplicationWithBundleIdentifier:path];
            if (url) {
                icon = [workspace iconForFile:url.path];
            }
        }
        if (!icon) return NULL;

        NSSize size = NSMakeSize(64, 64);
        NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:NULL
                                                                        pixelsWide:(NSInteger)size.width
                                                                        pixelsHigh:(NSInteger)size.height
                                                                     bitsPerSample:8
                                                                   samplesPerPixel:4
                                                                          hasAlpha:YES
                                                                          isPlanar:NO
                                                                    colorSpaceName:NSCalibratedRGBColorSpace
                                                                       bytesPerRow:0
                                                                      bitsPerPixel:0];
        if (!rep) return NULL;

        [NSGraphicsContext saveGraphicsState];
        [NSGraphicsContext setCurrentContext:[NSGraphicsContext graphicsContextWithBitmapImageRep:rep]];
        [icon drawInRect:NSMakeRect(0, 0, size.width, size.height)
                fromRect:NSZeroRect
               operation:NSCompositingOperationCopy
                fraction:1.0];
        [NSGraphicsContext restoreGraphicsState];

        NSData *pngData = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        if (!pngData) return NULL;

        NSString *base64 = [pngData base64EncodedStringWithOptions:0];
        return strdup([base64 UTF8String]);
    }
}

static char *runtime_message(const char *serviceName, xpc_object_t message) {
    @autoreleasepool {
        if (!serviceName || strlen(serviceName) == 0) return NULL;
        dispatch_queue_t queue = dispatch_queue_create("rs.cage.runtime-xpc", DISPATCH_QUEUE_SERIAL);
        xpc_connection_t conn = xpc_connection_create_mach_service(
            serviceName, queue, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
        if (!conn) return NULL;
        xpc_connection_set_event_handler(conn, ^(__unused xpc_object_t event) {});
        xpc_connection_resume(conn);

        xpc_object_t reply = xpc_connection_send_message_with_reply_sync(conn, message);
        xpc_connection_cancel(conn);

        if (!reply || xpc_get_type(reply) == XPC_TYPE_ERROR) return NULL;
        const char *response = xpc_dictionary_get_string(reply, "response");
        return response ? strdup(response) : NULL;
    }
}

/// Sends a control request over the extension's Mach service; the returned string must be freed with free_c_string.
char *runtime_call(const char *serviceName, const char *requestJSON, bool manageAuthorizations) {
    if (!requestJSON) return NULL;
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(message, "action", manageAuthorizations ? "manage-authorizations" : "runtime");
    xpc_dictionary_set_data(message, "request", requestJSON, strlen(requestJSON));
    return runtime_message(serviceName, message);
}

char *runtime_import_geo(const char *serviceName, const char *name, int fd) {
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(message, "action", "import-geo");
    xpc_dictionary_set_string(message, "name", name);
    xpc_dictionary_set_fd(message, "file", fd);
    return runtime_message(serviceName, message);
}

void free_c_string(char *s) {
    if (s) free(s);
}
