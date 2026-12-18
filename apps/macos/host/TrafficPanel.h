#import <AppKit/AppKit.h>

typedef NS_ENUM(NSInteger, TrafficPanelStyle) {
    TrafficPanelStyleStandard,
    TrafficPanelStyleCompact,
    TrafficPanelStyleMinimal,
};

typedef struct TrafficPanelStrings {
    const char *windowTitle;
    const char *loadingStatus;
    const char *switchingStatus;
    const char *proxyLabel;
    const char *hideTooltip;
    const char *downloadLabel;
    const char *uploadLabel;
    const char *connectionsLabel;
} TrafficPanelStrings;

@interface TrafficPanel : NSPanel
@property(nonatomic, readonly) TrafficPanelStyle trafficStyle;
- (instancetype)initWithToggle:(void (^)(void))toggle dismiss:(void (^)(void))dismiss;
- (void)applyTrafficStyle:(TrafficPanelStyle)style;
- (void)applyLocalizedStrings:(const TrafficPanelStrings *)strings;
- (void)showOnScreen:(NSScreen *)screen;
- (void)updateUpload:(NSString *)upload
            download:(NSString *)download
         connections:(NSString *)connections
              status:(NSString *)status
             enabled:(BOOL)enabled
           canToggle:(BOOL)canToggle
          appearance:(NSInteger)appearance;
- (void)showPendingWithEnabled:(BOOL)enabled;
@end
