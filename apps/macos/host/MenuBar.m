#import <AppKit/AppKit.h>
#import <string.h>
#import "TrafficPanel.h"

typedef struct MenuBarStrings {
    const char *loadingStatus;
    const char *proxy;
    const char *showMainWindow;
    const char *showLiveRates;
    const char *showTrafficPanel;
    const char *quitApp;
    const char *switching;
    const char *statusSummaryFormat;
    const char *pairingTitle;
    const char *pairingBodyFormat;
    const char *deny;
    const char *allow;
    const char *toggleFailedTitle;
    const char *ok;
    TrafficPanelStrings trafficPanel;
} MenuBarStrings;

static NSString *MenuUtf8(const char *value, NSString *fallback) {
    if (!value) return fallback;
    NSString *str = [NSString stringWithUTF8String:value];
    return str ?: fallback;
}

// AppKit objects and bridge entry points are used exclusively on the main thread.
@interface TrafficRateView : NSView
@property(nonatomic, copy) NSString *upload;
@property(nonatomic, copy) NSString *download;
@property(nonatomic) BOOL showsRates;
@property(nonatomic) NSInteger proxyAppearance;
@end

@implementation TrafficRateView
- (NSDictionary *)rateAttributes {
    return @{ NSFontAttributeName:[NSFont monospacedDigitSystemFontOfSize:9 weight:NSFontWeightMedium],
        NSForegroundColorAttributeName:NSColor.labelColor };
}
// Rates appear only while the proxy is on; otherwise the item shows the icon alone.
- (BOOL)drawsRates {
    return self.showsRates && self.proxyAppearance == 1;
}
// Icon occupies x 3–21; arrows follow after a 5 pt gap, values after a 3 pt gap.
- (CGFloat)arrowX { return 26; }
- (CGFloat)valueX {
    return [self arrowX] + [@"↑" sizeWithAttributes:[self rateAttributes]].width + 3;
}
- (CGFloat)statusItemLength {
    if (![self drawsRates]) return NSSquareStatusItemLength;
    NSDictionary *attributes = [self rateAttributes];
    // Reserve a stable column for ordinary rates; expand only for longer values.
    CGFloat rateWidth = MAX([@"999.9 KB/s" sizeWithAttributes:attributes].width,
        MAX([self.upload sizeWithAttributes:attributes].width,
            [self.download sizeWithAttributes:attributes].width));
    return ceil([self valueX] + rateWidth + 4);
}
- (NSView *)hitTest:(NSPoint)point { return nil; }
- (void)drawRect:(NSRect)rect {
    NSColor *color = self.proxyAppearance == 2 ? NSColor.systemOrangeColor :
        self.proxyAppearance == 1 ? NSColor.labelColor : NSColor.secondaryLabelColor;
    CGFloat height = self.bounds.size.height;
    // Vector equivalent of apps/desktop/src-tauri/icons/tray.svg.
    // Flip SVG coordinates into AppKit coordinates; retain the existing state colors.
    [NSGraphicsContext saveGraphicsState];
    NSAffineTransform *transform = [NSAffineTransform transform];
    [transform translateXBy:3 yBy:(height + 18) / 2];
    [transform scaleXBy:18.0 / 64.0 yBy:-18.0 / 64.0];
    [transform translateXBy:32 yBy:32];
    [transform rotateByDegrees:-45];
    [transform translateXBy:-32 yBy:-32];
    [transform concat];
    [color setFill];
    [[NSBezierPath bezierPathWithRoundedRect:NSMakeRect(12.0, 13.33, 27.2, 8.53) xRadius:2.4 yRadius:2.4] fill];
    [[NSBezierPath bezierPathWithRoundedRect:NSMakeRect(12.0, 27.73, 40.0, 8.53) xRadius:2.4 yRadius:2.4] fill];
    [[NSBezierPath bezierPathWithRoundedRect:NSMakeRect(24.8, 42.13, 27.2, 8.53) xRadius:2.4 yRadius:2.4] fill];
    [NSGraphicsContext restoreGraphicsState];
    if (![self drawsRates]) return;
    NSDictionary *attributes = [self rateAttributes];
    CGFloat center = height / 2;
    [@"↑" drawAtPoint:NSMakePoint([self arrowX], center) withAttributes:attributes];
    [@"↓" drawAtPoint:NSMakePoint([self arrowX], center - 11) withAttributes:attributes];
    // Left-align values next to the arrows; the reserved column keeps the item width steady.
    [self.upload drawAtPoint:NSMakePoint([self valueX], center) withAttributes:attributes];
    [self.download drawAtPoint:NSMakePoint([self valueX], center - 11) withAttributes:attributes];
}
@end

// Status-menu controls must respond even while the app is inactive.
@interface MenuSwitch : NSSwitch
@end

@implementation MenuSwitch
- (BOOL)acceptsFirstMouse:(NSEvent *)event { return YES; }
@end

@interface MenuSwitchRow : NSView
@property(nonatomic, strong) NSTextField *label;
@property(nonatomic, strong) MenuSwitch *control;
- (instancetype)initWithTitle:(NSString *)title target:(id)target tag:(NSInteger)tag;
- (void)setTitle:(NSString *)title;
- (void)setEnabled:(BOOL)enabled;
@end

@implementation MenuSwitchRow
- (instancetype)initWithTitle:(NSString *)title target:(id)target tag:(NSInteger)tag {
    self = [super initWithFrame:NSMakeRect(0, 0, 264, 32)];
    if (!self) return nil;
    self.autoresizingMask = NSViewWidthSizable;
    _label = [NSTextField labelWithString:title];
    _label.font = [NSFont menuFontOfSize:0];
    _label.frame = NSMakeRect(14, 8, 190, 18);
    _label.autoresizingMask = NSViewWidthSizable;
    [self addSubview:_label];
    _control = [MenuSwitch new];
    [_control sizeToFit];
    _control.frame = NSMakeRect(264 - 14 - _control.frame.size.width,
        (32 - _control.frame.size.height) / 2,
        _control.frame.size.width, _control.frame.size.height);
    _control.autoresizingMask = NSViewMinXMargin;
    _control.target = target;
    _control.action = @selector(perform:);
    _control.tag = tag;
    [_control setAccessibilityLabel:title];
    [self addSubview:_control];
    return self;
}
- (void)setTitle:(NSString *)title {
    self.label.stringValue = title;
    [self.control setAccessibilityLabel:title];
}
- (void)setEnabled:(BOOL)enabled {
    self.control.enabled = enabled;
    self.label.textColor = enabled ? NSColor.labelColor : NSColor.disabledControlTextColor;
}
- (BOOL)acceptsFirstMouse:(NSEvent *)event { return YES; }
- (NSView *)hitTest:(NSPoint)point {
    NSView *hit = [super hitTest:point];
    return hit == self.label ? self : hit;
}
- (void)mouseDown:(NSEvent *)event {
    if (self.control.enabled) [self.control performClick:self];
}
@end

@interface StatusMenuController : NSObject
@property(nonatomic, strong) NSStatusItem *item;
@property(nonatomic, strong) TrafficRateView *view;
@property(nonatomic, strong) NSMenuItem *status;
@property(nonatomic, strong) NSMenuItem *toggle;
@property(nonatomic, strong) NSMenuItem *showMainItem;
@property(nonatomic, strong) NSMenuItem *rates;
@property(nonatomic, strong) NSMenuItem *trafficItem;
@property(nonatomic, strong) NSMenuItem *quitItem;
@property(nonatomic, strong) TrafficPanel *trafficPanel;
@property(nonatomic, strong) NSMenu *menu;
@property(nonatomic, strong) MenuSwitchRow *toggleRow;
@property(nonatomic, strong) MenuSwitchRow *ratesRow;
@property(nonatomic) BOOL proxyEnabled;
@property(nonatomic) BOOL hasReceivedStatus;
@property(nonatomic) void (*callback)(int);
@property(nonatomic, copy) NSString *switchingText;
@property(nonatomic, copy) NSString *statusSummaryFormat;
@property(nonatomic, copy) NSString *pairingTitleText;
@property(nonatomic, copy) NSString *pairingBodyFormat;
@property(nonatomic, copy) NSString *denyText;
@property(nonatomic, copy) NSString *allowText;
@property(nonatomic, copy) NSString *toggleFailedTitleText;
@property(nonatomic, copy) NSString *okText;
@end

@implementation StatusMenuController
- (void)setTrafficVisible:(BOOL)visible {
    if (visible) {
        NSScreen *screen = self.item.button.window.screen ?: NSScreen.mainScreen;
        if (!screen) return;
        [self.trafficPanel showOnScreen:screen];
    } else {
        [self.trafficPanel orderOut:nil];
    }
    self.trafficItem.state = visible ? NSControlStateValueOn : NSControlStateValueOff;
    [NSUserDefaults.standardUserDefaults setBool:visible forKey:@"CageShowTrafficPanel"];
}

- (void)toggleProxy {
    if (!self.toggle.enabled || !self.callback) return;
    // Keep both switches on the confirmed value until the shared sampler updates.
    self.toggle.enabled = NO;
    [self.toggleRow setEnabled:NO];
    self.toggleRow.control.state = self.proxyEnabled ? NSControlStateValueOn : NSControlStateValueOff;
    [self.trafficPanel showPendingWithEnabled:self.proxyEnabled];
    self.callback(2);
}

- (void)perform:(id)sender {
    if ([sender tag] == 4) {
        self.view.showsRates = !self.view.showsRates;
        [NSUserDefaults.standardUserDefaults setBool:!self.view.showsRates forKey:@"CageMenuHideRates"];
        self.rates.state = self.view.showsRates ? NSControlStateValueOn : NSControlStateValueOff;
        self.ratesRow.control.state = self.rates.state;
        self.item.length = [self.view statusItemLength];
        self.view.frame = self.item.button.bounds;
        [self.view setNeedsDisplay:YES];
    } else if ([sender tag] == 6) {
        [self setTrafficVisible:!self.trafficPanel.visible];
    } else if ([sender tag] == 2) {
        [self toggleProxy];
    } else if (self.callback) {
        self.callback((int)[sender tag]);
    }
}
// Left click opens the panel; right or Control-click opens the menu.
- (void)click:(id)sender {
    NSEvent *event = NSApp.currentEvent;
    BOOL secondary = event.type == NSEventTypeRightMouseUp
        || (event.modifierFlags & NSEventModifierFlagControl) != 0;
    if (secondary) {
        self.item.menu = self.menu;
        [self.item.button performClick:nil];
        self.item.menu = nil;
    } else if (self.callback) {
        self.callback(5);
    }
}
- (NSMenuItem *)entry:(NSString *)title tag:(NSInteger)tag menu:(NSMenu *)menu {
    NSMenuItem *entry = [[NSMenuItem alloc] initWithTitle:title action:@selector(perform:) keyEquivalent:@""];
    entry.target = self;
    entry.tag = tag;
    [menu addItem:entry];
    return entry;
}
@end

static StatusMenuController *Controller;

bool system_preferred_language(char *buffer, size_t capacity) {
    if (!buffer || capacity == 0) return false;
    @autoreleasepool {
        NSString *matched = nil;
        for (NSString *candidate in NSLocale.preferredLanguages) {
            NSString *lower = candidate.lowercaseString;
            if ([lower isEqualToString:@"zh"] || [lower hasPrefix:@"zh-"] || [lower hasPrefix:@"zh_"] ||
                [lower isEqualToString:@"en"] || [lower hasPrefix:@"en-"] || [lower hasPrefix:@"en_"]) {
                matched = candidate;
                break;
            }
        }
        NSString *preferred = matched ?: @"en";
        const char *utf8 = preferred.UTF8String;
        if (!utf8) return false;
        size_t len = strlen(utf8);
        if (len >= capacity) len = capacity - 1;
        memcpy(buffer, utf8, len);
        buffer[len] = '\0';
        return true;
    }
}

int traffic_panel_style(int requested) {
    if (!Controller) return -1;
    if (requested >= TrafficPanelStyleStandard && requested <= TrafficPanelStyleMinimal) {
        [Controller.trafficPanel applyTrafficStyle:requested];
        [NSUserDefaults.standardUserDefaults setInteger:requested forKey:@"CageTrafficPanelStyle"];
    }
    return (int)Controller.trafficPanel.trafficStyle;
}

void menu_create(void (*callback)(int)) {
    Controller = [StatusMenuController new];
    Controller.callback = callback;
    Controller.switchingText = @"Switching...";
    Controller.statusSummaryFormat = @"Cage, %@, Up %@, Down %@";
    Controller.pairingTitleText = @"Allow browser extension to connect to Cage?";
    Controller.pairingBodyFormat = @"Request code: %@. Verify this code in the extension before allowing.";
    Controller.denyText = @"Deny";
    Controller.allowText = @"Allow";
    Controller.toggleFailedTitleText = @"Failed to Toggle Proxy";
    Controller.okText = @"OK";
    Controller.view = [TrafficRateView new];
    Controller.view.upload = @"—";
    Controller.view.download = @"—";
    Controller.view.showsRates = ![NSUserDefaults.standardUserDefaults boolForKey:@"CageMenuHideRates"];
    Controller.item = [NSStatusBar.systemStatusBar statusItemWithLength:
        [Controller.view statusItemLength]];
    Controller.view.frame = Controller.item.button.bounds;
    Controller.view.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    [Controller.item.button addSubview:Controller.view];
    [Controller.item.button setAccessibilityLabel:@"Cage"];
    NSMenu *menu = [NSMenu new];
    menu.autoenablesItems = NO;
    Controller.status = [Controller entry:@"Checking status..." tag:0 menu:menu];
    Controller.status.enabled = NO;
    Controller.toggle = [Controller entry:@"Proxy" tag:2 menu:menu];
    Controller.toggleRow = [[MenuSwitchRow alloc] initWithTitle:Controller.toggle.title
        target:Controller tag:2];
    Controller.toggle.view = Controller.toggleRow;
    Controller.toggle.enabled = NO;
    [Controller.toggleRow setEnabled:NO];
    [menu addItem:NSMenuItem.separatorItem];
    Controller.showMainItem = [Controller entry:@"Show Main Window" tag:1 menu:menu];
    Controller.rates = [Controller entry:@"Show Live Speed" tag:4 menu:menu];
    Controller.ratesRow = [[MenuSwitchRow alloc] initWithTitle:Controller.rates.title
        target:Controller tag:4];
    Controller.rates.view = Controller.ratesRow;
    Controller.rates.state = Controller.view.showsRates ? NSControlStateValueOn : NSControlStateValueOff;
    Controller.ratesRow.control.state = Controller.rates.state;
    Controller.trafficItem = [Controller entry:@"Show Floating Panel" tag:6 menu:menu];
    __weak StatusMenuController *controller = Controller;
    Controller.trafficPanel = [[TrafficPanel alloc] initWithToggle:^{
        [controller toggleProxy];
    } dismiss:^{
        [controller setTrafficVisible:NO];
    }];
    NSInteger style = [NSUserDefaults.standardUserDefaults integerForKey:@"CageTrafficPanelStyle"];
    if (style >= TrafficPanelStyleStandard && style <= TrafficPanelStyleMinimal) {
        [Controller.trafficPanel applyTrafficStyle:style];
    }
    if ([NSUserDefaults.standardUserDefaults boolForKey:@"CageShowTrafficPanel"]) {
        [Controller setTrafficVisible:YES];
    }
    [menu addItem:NSMenuItem.separatorItem];
    Controller.quitItem = [Controller entry:@"Quit Cage" tag:3 menu:menu];
    Controller.menu = menu;
    Controller.item.button.target = Controller;
    Controller.item.button.action = @selector(click:);
    [Controller.item.button sendActionOn:NSEventMaskLeftMouseUp | NSEventMaskRightMouseUp];
}

void menu_set_strings(const MenuBarStrings *strings) {
    if (!Controller || !strings) return;
    NSString *loading = MenuUtf8(strings->loadingStatus, Controller.status.title);
    if (!Controller.hasReceivedStatus) {
        Controller.status.title = loading;
    }
    NSString *proxy = MenuUtf8(strings->proxy, Controller.toggle.title);
    Controller.toggle.title = proxy;
    [Controller.toggleRow setTitle:proxy];
    Controller.showMainItem.title = MenuUtf8(strings->showMainWindow, Controller.showMainItem.title);
    NSString *rates = MenuUtf8(strings->showLiveRates, Controller.rates.title);
    Controller.rates.title = rates;
    [Controller.ratesRow setTitle:rates];
    Controller.trafficItem.title = MenuUtf8(strings->showTrafficPanel, Controller.trafficItem.title);
    Controller.quitItem.title = MenuUtf8(strings->quitApp, Controller.quitItem.title);
    Controller.switchingText = MenuUtf8(strings->switching, Controller.switchingText);
    Controller.statusSummaryFormat = MenuUtf8(strings->statusSummaryFormat, Controller.statusSummaryFormat);
    Controller.pairingTitleText = MenuUtf8(strings->pairingTitle, Controller.pairingTitleText);
    Controller.pairingBodyFormat = MenuUtf8(strings->pairingBodyFormat, Controller.pairingBodyFormat);
    Controller.denyText = MenuUtf8(strings->deny, Controller.denyText);
    Controller.allowText = MenuUtf8(strings->allow, Controller.allowText);
    Controller.toggleFailedTitleText = MenuUtf8(strings->toggleFailedTitle, Controller.toggleFailedTitleText);
    Controller.okText = MenuUtf8(strings->ok, Controller.okText);
    [Controller.trafficPanel applyLocalizedStrings:&strings->trafficPanel];
}

bool menu_panel_origin(double width, double height, double *x, double *y) {
    NSStatusBarButton *button = Controller.item.button;
    NSWindow *window = button.window;
    NSScreen *primary = NSScreen.screens.firstObject;
    if (!window || !primary) return false;
    NSRect frame = [window convertRectToScreen:[button convertRect:button.bounds toView:nil]];
    NSRect visible = (window.screen ?: primary).visibleFrame;
    // Center under the icon, keep 8 pt from the screen edges, and leave a 4 pt gap below the menu bar.
    CGFloat left = MAX(NSMinX(visible) + 8, MIN(NSMidX(frame) - width / 2, NSMaxX(visible) - width - 8));
    CGFloat top = MAX(MIN(NSMinY(frame), NSMaxY(visible)) - 4, NSMinY(visible) + height);
    *x = left;
    *y = NSHeight(primary.frame) - top;
    return true;
}

void menu_update(const char *up, const char *down, const char *connections, const char *label,
                        const char *message, bool enabled, bool canToggle, bool busy, int appearance) {
    Controller.hasReceivedStatus = YES;
    Controller.view.upload = [NSString stringWithUTF8String:up];
    Controller.view.download = [NSString stringWithUTF8String:down];
    // Appearance decides whether rates are drawn, so set it before measuring the item.
    Controller.view.proxyAppearance = appearance;
    CGFloat length = [Controller.view statusItemLength];
    if (Controller.item.length != length) {
        Controller.item.length = length;
        Controller.view.frame = Controller.item.button.bounds;
    }
    Controller.status.title = [NSString stringWithUTF8String:label];
    Controller.status.toolTip = [NSString stringWithUTF8String:message];
    Controller.proxyEnabled = enabled;
    Controller.toggle.state = enabled ? NSControlStateValueOn : NSControlStateValueOff;
    Controller.toggleRow.control.state = Controller.toggle.state;
    Controller.toggle.enabled = canToggle;
    [Controller.toggleRow setEnabled:canToggle];
    [Controller.trafficPanel updateUpload:Controller.view.upload download:Controller.view.download
        connections:[NSString stringWithUTF8String:connections] status:busy ? Controller.switchingText : Controller.status.title
        enabled:enabled canToggle:canToggle appearance:appearance];
    NSString *description = [NSString stringWithFormat:Controller.statusSummaryFormat,
        Controller.status.title, Controller.view.upload, Controller.view.download];
    Controller.item.button.toolTip = description;
    [Controller.item.button setAccessibilityLabel:description];
    [Controller.view setNeedsDisplay:YES];
}

bool confirm_local_pairing(const char *code, uint64_t remainingSeconds) {
    NSString *number = [NSString stringWithUTF8String:code];
    __block BOOL accepted = NO;
    dispatch_sync(dispatch_get_main_queue(), ^{
        NSAlert *alert = [NSAlert new];
        alert.messageText = Controller.pairingTitleText ?: @"Allow browser extension to connect to Cage?";
        NSString *bodyFmt = Controller.pairingBodyFormat ?: @"Request code: %@.";
        alert.informativeText = [NSString stringWithFormat:bodyFmt, number];
        [alert addButtonWithTitle:Controller.denyText ?: @"Deny"];
        [alert addButtonWithTitle:Controller.allowText ?: @"Allow"];
        NSTimer *timeout = [NSTimer timerWithTimeInterval:remainingSeconds repeats:NO
            block:^(NSTimer *timer) { [NSApp stopModalWithCode:NSModalResponseAbort]; }];
        [[NSRunLoop mainRunLoop] addTimer:timeout forMode:NSModalPanelRunLoopMode];
        [NSApp activateIgnoringOtherApps:YES];
        accepted = [alert runModal] == NSAlertSecondButtonReturn;
        [timeout invalidate];
        [alert.window orderOut:nil];
    });
    return accepted;
}

void menu_error(const char *message) {
    NSAlert *alert = [NSAlert new];
    alert.messageText = Controller.toggleFailedTitleText ?: @"Failed to Toggle Proxy";
    alert.informativeText = [NSString stringWithUTF8String:message];
    [alert addButtonWithTitle:Controller.okText ?: @"OK"];
    [alert runModal];
}

// Keep overlay scrollbars in WKWebView even when an external mouse is attached
// or AppleShowScrollBars is set to Always, avoiding persistent legacy tracks.
void prefer_overlay_scrollbars(void) {
    @autoreleasepool {
        NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
        NSMutableDictionary *args = [([defaults volatileDomainForName:NSArgumentDomain] ?: @{}) mutableCopy];
        args[@"AppleShowScrollBars"] = @"WhenScrolling";
        [defaults setVolatileDomain:args forName:NSArgumentDomain];
    }
}
