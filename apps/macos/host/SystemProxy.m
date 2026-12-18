#import <Foundation/Foundation.h>
#import <Security/Authorization.h>
#import <SystemConfiguration/SystemConfiguration.h>

@interface SystemProxyChange : NSObject
@property AuthorizationRef authorization;
@property (strong) NSString *service;
@property (strong) NSDictionary *previous;
@property (strong) NSDictionary *applied;
@property (strong) NSString *journal;
@end

@implementation SystemProxyChange
- (void)dealloc {
    if (_authorization) AuthorizationFree(_authorization, kAuthorizationFlagDefaults);
}
@end

static NSString *primaryService(void) {
    for (NSString *family in @[@"IPv4", @"IPv6"]) {
        NSString *key = [@"State:/Network/Global/" stringByAppendingString:family];
        NSDictionary *state = CFBridgingRelease(SCDynamicStoreCopyValue(NULL, (__bridge CFStringRef)key));
        if ([state[@"PrimaryService"] isKindOfClass:NSString.class]) return state[@"PrimaryService"];
    }
    return nil;
}

static BOOL updateProxy(SystemProxyChange *change, NSDictionary *settings, BOOL restoring) {
    SCPreferencesRef preferences = SCPreferencesCreateWithAuthorization(
        NULL, CFSTR("Cage"), NULL, change.authorization);
    if (!preferences) return NO;
    BOOL locked = SCPreferencesLock(preferences, TRUE);
    BOOL ok = NO;
    if (locked) {
        SCNetworkServiceRef service = SCNetworkServiceCopy(preferences, (__bridge CFStringRef)change.service);
        if (service) {
            SCNetworkProtocolRef protocol = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies);
            if (protocol) {
                NSDictionary *current = [(__bridge NSDictionary *)SCNetworkProtocolGetConfiguration(protocol) copy] ?: @{};
                if (restoring) {
                    // Restore only keys modified by this session that still hold the values we applied.
                    NSMutableDictionary *merged = [current mutableCopy];
                    NSMutableSet *keys = [NSMutableSet setWithArray:change.applied.allKeys];
                    [keys addObjectsFromArray:change.previous.allKeys];
                    for (NSString *key in keys) {
                        id applied = change.applied[key];
                        id previous = change.previous[key];
                        id live = current[key];
                        if ((live == applied || [live isEqual:applied]) &&
                            !(previous == applied || [previous isEqual:applied])) {
                            if (previous) merged[key] = previous;
                            else [merged removeObjectForKey:key];
                        }
                    }
                    settings = merged;
                } else {
                    change.previous = current;
                    NSMutableDictionary *merged = [current mutableCopy];
                    [merged addEntriesFromDictionary:settings];
                    settings = merged;
                    change.applied = merged;
                    if (![@{@"service": change.service, @"previous": current, @"applied": merged}
                        writeToURL:[NSURL fileURLWithPath:change.journal] error:NULL]) {
                        CFRelease(protocol);
                        CFRelease(service);
                        SCPreferencesUnlock(preferences);
                        CFRelease(preferences);
                        return NO;
                    }
                }
                ok = [current isEqual:settings] ||
                    (SCNetworkProtocolSetConfiguration(protocol, (__bridge CFDictionaryRef)settings)
                        && SCPreferencesCommitChanges(preferences)
                        && SCPreferencesApplyChanges(preferences));
                if (!ok && !restoring &&
                    SCNetworkProtocolSetConfiguration(protocol, (__bridge CFDictionaryRef)current)) {
                    SCPreferencesCommitChanges(preferences);
                    SCPreferencesApplyChanges(preferences);
                }
                CFRelease(protocol);
            } else if (restoring) {
                // Network service has been removed.
                ok = YES;
            }
            CFRelease(service);
        } else if (restoring) {
            ok = YES;
        }
        SCPreferencesUnlock(preferences);
    }
    CFRelease(preferences);
    return ok;
}

void *system_proxy_start(const char *host, uint16_t port, const char *exceptions, const char *journal) {
    @autoreleasepool {
        NSString *service = primaryService();
        if (!service) return NULL;
        NSData *json = [[NSString stringWithUTF8String:exceptions] dataUsingEncoding:NSUTF8StringEncoding];
        NSArray *exclude = [NSJSONSerialization JSONObjectWithData:json options:0 error:NULL];
        if (![exclude isKindOfClass:NSArray.class]) return NULL;
        AuthorizationRef authorization = NULL;
        if (AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment,
            kAuthorizationFlagInteractionAllowed, &authorization) != errAuthorizationSuccess) return NULL;
        SystemProxyChange *change = [SystemProxyChange new];
        change.authorization = authorization;
        change.service = service;
        change.journal = [NSString stringWithUTF8String:journal];
        NSString *address = [NSString stringWithUTF8String:host];
        NSDictionary *settings = @{
            @"HTTPEnable": @1, @"HTTPProxy": address, @"HTTPPort": @(port),
            @"HTTPSEnable": @1, @"HTTPSProxy": address, @"HTTPSPort": @(port),
            @"SOCKSEnable": @0, @"ProxyAutoConfigEnable": @0, @"ProxyAutoDiscoveryEnable": @0,
            @"ExceptionsList": exclude
        };
        if (!updateProxy(change, settings, NO)) return NULL;
        return (__bridge_retained void *)change;
    }
}

bool system_proxy_stop(void *handle) {
    @autoreleasepool {
        SystemProxyChange *change = (__bridge_transfer SystemProxyChange *)handle;
        BOOL ok = updateProxy(change, nil, YES);
        if (ok) [[NSFileManager defaultManager] removeItemAtPath:change.journal error:NULL];
        return ok;
    }
}

bool system_proxy_recover(const char *journal) {
    @autoreleasepool {
        NSString *path = [NSString stringWithUTF8String:journal];
        NSDictionary *record = [NSDictionary dictionaryWithContentsOfURL:[NSURL fileURLWithPath:path] error:NULL];
        if (![record[@"service"] isKindOfClass:NSString.class] ||
            ![record[@"previous"] isKindOfClass:NSDictionary.class] ||
            ![record[@"applied"] isKindOfClass:NSDictionary.class]) return NO;
        AuthorizationRef authorization = NULL;
        if (AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment,
            kAuthorizationFlagInteractionAllowed, &authorization) != errAuthorizationSuccess) return NO;
        SystemProxyChange *change = [SystemProxyChange new];
        change.authorization = authorization;
        change.service = record[@"service"];
        change.previous = record[@"previous"];
        change.applied = record[@"applied"];
        change.journal = path;
        BOOL ok = updateProxy(change, nil, YES);
        if (ok) [[NSFileManager defaultManager] removeItemAtPath:path error:NULL];
        return ok;
    }
}
