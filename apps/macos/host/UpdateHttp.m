// Native macOS NSURLSession HTTP transport for Cage desktop updates.
// Honors macOS system proxy / PAC / bypass lists natively, disables cookies and
// automatic credentials, enforces per-hop redirect validation via Rust callback,
// and bounds streaming reads to max_bytes.

#import <Foundation/Foundation.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef bool (*cage_redirect_validator_fn)(
    void *ctx,
    const char *current_url,
    const char *location,
    size_t hop_index
);

typedef bool (*cage_chunk_fn)(
    void *ctx,
    const uint8_t *bytes,
    size_t len
);

@interface CageUpdateDownloadDelegate : NSObject <NSURLSessionTaskDelegate, NSURLSessionDataDelegate>
@property (nonatomic, assign) void *ctx;
@property (nonatomic, assign) cage_redirect_validator_fn onRedirect;
@property (nonatomic, assign) cage_chunk_fn onChunk;
@property (nonatomic, assign) uint64_t maxBytes;
@property (nonatomic, assign) uint64_t receivedBytes;
@property (nonatomic, assign) size_t hopCount;
@property (nonatomic, assign) int32_t resultCode;
@property (nonatomic, copy) NSString *errorMessage;
@property (nonatomic, strong) dispatch_semaphore_t done;
@end

@implementation CageUpdateDownloadDelegate

- (void)failWithCode:(int32_t)code message:(NSString *)message task:(NSURLSessionTask *)task {
    if (self.resultCode == 0) {
        self.resultCode = code;
        self.errorMessage = message;
    }
    [task cancel];
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest * _Nullable))completionHandler {
    (void)session;
    NSString *current = task.currentRequest.URL.absoluteString ?: @"";
    NSString *location = response.allHeaderFields[@"Location"];
    if (!location || location.length == 0) {
        location = request.URL.absoluteString ?: @"";
    }
    if (self.hopCount >= 5 || !self.onRedirect) {
        [self failWithCode:2 message:@"redirect limit exceeded" task:task];
        completionHandler(nil);
        return;
    }
    BOOL allowed = self.onRedirect(
        self.ctx,
        current.UTF8String,
        location.UTF8String,
        self.hopCount
    );
    self.hopCount += 1;
    if (!allowed || !request.URL) {
        [self failWithCode:2 message:@"redirect rejected by update policy" task:task];
        completionHandler(nil);
        return;
    }
    NSMutableURLRequest *sanitized = [NSMutableURLRequest requestWithURL:request.URL];
    sanitized.HTTPMethod = @"GET";
    sanitized.HTTPShouldHandleCookies = NO;
    sanitized.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    [sanitized setValue:@"Cage Update/1" forHTTPHeaderField:@"User-Agent"];
    completionHandler(sanitized);
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
 completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential * _Nullable))completionHandler {
    (void)session;
    (void)task;
    NSString *method = challenge.protectionSpace.authenticationMethod;
    if ([method isEqualToString:NSURLAuthenticationMethodServerTrust]) {
        completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
    } else {
        // Never forward user credentials automatically to update hosts or redirect targets.
        completionHandler(NSURLSessionAuthChallengeRejectProtectionSpace, nil);
    }
}

- (void)URLSession:(NSURLSession *)session
          dataTask:(NSURLSessionDataTask *)dataTask
didReceiveResponse:(NSURLResponse *)response
 completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
    (void)session;
    if (![response isKindOfClass:[NSHTTPURLResponse class]]) {
        [self failWithCode:1 message:@"invalid HTTP response" task:dataTask];
        completionHandler(NSURLSessionResponseCancel);
        return;
    }
    NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
    if (http.statusCode != 200) {
        [self failWithCode:1
                   message:[NSString stringWithFormat:@"HTTP %ld", (long)http.statusCode]
                      task:dataTask];
        completionHandler(NSURLSessionResponseCancel);
        return;
    }
    completionHandler(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session
          dataTask:(NSURLSessionDataTask *)dataTask
    didReceiveData:(NSData *)data {
    (void)session;
    if (self.resultCode != 0) {
        [dataTask cancel];
        return;
    }
    uint64_t len = (uint64_t)data.length;
    if (len > self.maxBytes || self.receivedBytes > self.maxBytes - len) {
        [self failWithCode:3 message:@"download exceeded signed size limit" task:dataTask];
        return;
    }
    self.receivedBytes += len;
    if (self.onChunk && data.length > 0) {
        if (!self.onChunk(self.ctx, (const uint8_t *)data.bytes, (size_t)data.length)) {
            [self failWithCode:3 message:@"download write aborted" task:dataTask];
        }
    }
}

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
didCompleteWithError:(NSError *)error {
    (void)session;
    (void)task;
    if (error && self.resultCode == 0) {
        self.resultCode = 1;
        self.errorMessage = error.localizedDescription ?: @"network error";
    }
    dispatch_semaphore_signal(self.done);
}

@end

int32_t cage_macos_http_get(
    const char *initial_url,
    uint64_t max_bytes,
    double resource_timeout_secs,
    void *ctx,
    cage_redirect_validator_fn on_redirect,
    cage_chunk_fn on_chunk,
    char *error_buf,
    size_t error_buf_len
) {
    @autoreleasepool {
        if (!initial_url) {
            return 2;
        }
        NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:initial_url]];
        if (!url || ![url.scheme.lowercaseString isEqualToString:@"https"]) {
            if (error_buf && error_buf_len > 0) {
                strlcpy(error_buf, "invalid HTTPS URL", error_buf_len);
            }
            return 2;
        }

        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicyNever;
        cfg.HTTPShouldSetCookies = NO;
        cfg.URLCache = nil;
        cfg.URLCredentialStorage = nil;
        cfg.timeoutIntervalForRequest = 30.0;
        cfg.timeoutIntervalForResource = resource_timeout_secs > 0 ? resource_timeout_secs : 300.0;

        CageUpdateDownloadDelegate *delegate = [[CageUpdateDownloadDelegate alloc] init];
        delegate.ctx = ctx;
        delegate.onRedirect = on_redirect;
        delegate.onChunk = on_chunk;
        delegate.maxBytes = max_bytes;
        delegate.done = dispatch_semaphore_create(0);

        NSOperationQueue *queue = [[NSOperationQueue alloc] init];
        queue.maxConcurrentOperationCount = 1;
        NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg
                                                              delegate:delegate
                                                         delegateQueue:queue];

        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
        req.HTTPMethod = @"GET";
        req.HTTPShouldHandleCookies = NO;
        req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        [req setValue:@"Cage Update/1" forHTTPHeaderField:@"User-Agent"];

        NSURLSessionDataTask *task = [session dataTaskWithRequest:req];
        [task resume];
        dispatch_semaphore_wait(delegate.done, DISPATCH_TIME_FOREVER);
        [session finishTasksAndInvalidate];

        if (delegate.resultCode != 0 && error_buf && error_buf_len > 0) {
            const char *msg = delegate.errorMessage.UTF8String ?: "update request failed";
            strlcpy(error_buf, msg, error_buf_len);
        }
        return delegate.resultCode;
    }
}
