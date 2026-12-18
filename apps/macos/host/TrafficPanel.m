#import "TrafficPanel.h"

static NSString *const FrameName = @"TrafficPanel";
static const NSSize PanelSize = {278, 112};

static NSSize SizeForStyle(TrafficPanelStyle style) {
    switch (style) {
        case TrafficPanelStyleCompact: return NSMakeSize(216, 72);
        case TrafficPanelStyleMinimal: return NSMakeSize(180, 36);
        default: return PanelSize;
    }
}

static NSRect KeepOnScreen(NSRect frame, NSRect visible) {
    frame.origin.x = MAX(NSMinX(visible), MIN(frame.origin.x, NSMaxX(visible) - frame.size.width));
    frame.origin.y = MAX(NSMinY(visible), MIN(frame.origin.y, NSMaxY(visible) - frame.size.height));
    return frame;
}

static NSString *Utf8OrDefault(const char *value, NSString *fallback) {
    if (!value) return fallback;
    NSString *str = [NSString stringWithUTF8String:value];
    return str ?: fallback;
}

@interface TrafficSwitch : NSSwitch
@end

@implementation TrafficSwitch
- (BOOL)acceptsFirstMouse:(NSEvent *)event { return YES; }
@end

@interface TrafficCloseButton : NSButton
@end

@implementation TrafficCloseButton
- (BOOL)acceptsFirstMouse:(NSEvent *)event { return YES; }
@end

static NSTextField *Label(NSString *text, NSFont *font, NSColor *color) {
    NSTextField *label = [NSTextField labelWithString:text];
    label.font = font;
    label.textColor = color;
    label.lineBreakMode = NSLineBreakByTruncatingTail;
    return label;
}

static NSStackView *Row(NSArray<NSView *> *views, CGFloat spacing) {
    NSStackView *row = [NSStackView stackViewWithViews:views];
    row.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    row.alignment = NSLayoutAttributeCenterY;
    row.spacing = spacing;
    return row;
}

static NSStackView *Metric(NSString *name, NSString *symbol, BOOL showCaption, NSTextField **value, NSTextField **caption) {
    NSImageView *icon = [NSImageView imageViewWithImage:
        [NSImage imageWithSystemSymbolName:symbol accessibilityDescription:nil]];
    icon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:10 weight:NSFontWeightMedium];
    icon.contentTintColor = NSColor.secondaryLabelColor;
    [icon setAccessibilityElement:NO];

    NSTextField *label = Label(name, [NSFont systemFontOfSize:10], NSColor.secondaryLabelColor);
    NSTextField *number = Label(@"—", [NSFont monospacedDigitSystemFontOfSize:13 weight:NSFontWeightSemibold],
        NSColor.labelColor);
    [number setAccessibilityLabel:name];
    *value = number;
    if (caption) *caption = showCaption ? label : nil;
    if (!showCaption) return Row(@[icon, number], 4);
    NSStackView *metric = [NSStackView stackViewWithViews:@[Row(@[icon, label], 4), number]];
    metric.orientation = NSUserInterfaceLayoutOrientationVertical;
    metric.alignment = NSLayoutAttributeLeading;
    metric.spacing = 4;
    return metric;
}

@interface TrafficPanel ()
@property(nonatomic, readwrite) TrafficPanelStyle trafficStyle;
@property(nonatomic, copy) void (^toggle)(void);
@property(nonatomic, copy) void (^dismiss)(void);
@property(nonatomic, strong) NSTextField *statusLabel;
@property(nonatomic, strong) NSTextField *uploadLabel;
@property(nonatomic, strong) NSTextField *downloadLabel;
@property(nonatomic, strong) NSTextField *connectionsLabel;
@property(nonatomic, strong) NSTextField *uploadCaption;
@property(nonatomic, strong) NSTextField *downloadCaption;
@property(nonatomic, strong) NSTextField *connectionsCaption;
@property(nonatomic, strong) NSButton *closeButton;
@property(nonatomic, strong) NSView *statusDot;
@property(nonatomic, strong) NSSwitch *proxySwitch;
@property(nonatomic, copy) NSString *latestUpload;
@property(nonatomic, copy) NSString *latestDownload;
@property(nonatomic, copy) NSString *latestConnections;
@property(nonatomic, copy) NSString *windowTitleText;
@property(nonatomic, copy) NSString *loadingStatusText;
@property(nonatomic, copy) NSString *switchingStatusText;
@property(nonatomic, copy) NSString *proxyLabelText;
@property(nonatomic, copy) NSString *hideTooltipText;
@property(nonatomic, copy) NSString *downloadLabelText;
@property(nonatomic, copy) NSString *uploadLabelText;
@property(nonatomic, copy) NSString *connectionsLabelText;
@property(nonatomic) BOOL hasReceivedStatus;
@end

@implementation TrafficPanel

- (instancetype)initWithToggle:(void (^)(void))toggle dismiss:(void (^)(void))dismiss {
    self = [super initWithContentRect:(NSRect){NSZeroPoint, PanelSize}
        styleMask:NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel
        backing:NSBackingStoreBuffered defer:NO];
    if (!self) return nil;
    _toggle = [toggle copy];
    _dismiss = [dismiss copy];
    _windowTitleText = @"Cage Traffic";
    _loadingStatusText = @"Checking status...";
    _switchingStatusText = @"Switching...";
    _proxyLabelText = @"Proxy";
    _hideTooltipText = @"Hide Panel";
    _downloadLabelText = @"Download";
    _uploadLabelText = @"Upload";
    _connectionsLabelText = @"Proxied";
    self.title = _windowTitleText;
    self.level = NSFloatingWindowLevel;
    self.floatingPanel = YES;
    self.hidesOnDeactivate = NO;
    self.movableByWindowBackground = YES;
    self.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces
        | NSWindowCollectionBehaviorFullScreenAuxiliary
        | NSWindowCollectionBehaviorIgnoresCycle;
    self.opaque = NO;
    self.backgroundColor = NSColor.clearColor;
    self.hasShadow = YES;
    self.releasedWhenClosed = NO;
    self.animationBehavior = NSWindowAnimationBehaviorUtilityWindow;
    [self buildContent];
    return self;
}

- (void)applyLocalizedStrings:(const TrafficPanelStrings *)strings {
    if (!strings) return;
    self.windowTitleText = Utf8OrDefault(strings->windowTitle, self.windowTitleText);
    self.loadingStatusText = Utf8OrDefault(strings->loadingStatus, self.loadingStatusText);
    self.switchingStatusText = Utf8OrDefault(strings->switchingStatus, self.switchingStatusText);
    self.proxyLabelText = Utf8OrDefault(strings->proxyLabel, self.proxyLabelText);
    self.hideTooltipText = Utf8OrDefault(strings->hideTooltip, self.hideTooltipText);
    self.downloadLabelText = Utf8OrDefault(strings->downloadLabel, self.downloadLabelText);
    self.uploadLabelText = Utf8OrDefault(strings->uploadLabel, self.uploadLabelText);
    self.connectionsLabelText = Utf8OrDefault(strings->connectionsLabel, self.connectionsLabelText);

    self.title = self.windowTitleText;
    [self.proxySwitch setAccessibilityLabel:self.proxyLabelText];
    self.closeButton.toolTip = self.hideTooltipText;
    [self.closeButton setAccessibilityLabel:self.hideTooltipText];
    self.downloadCaption.stringValue = self.downloadLabelText;
    [self.downloadLabel setAccessibilityLabel:self.downloadLabelText];
    self.uploadCaption.stringValue = self.uploadLabelText;
    [self.uploadLabel setAccessibilityLabel:self.uploadLabelText];
    self.connectionsCaption.stringValue = self.connectionsLabelText;
    [self.connectionsLabel setAccessibilityLabel:self.connectionsLabelText];
    if (!self.hasReceivedStatus) {
        [self setStatus:self.loadingStatusText];
    }
}

- (void)buildContent {
    BOOL standard = self.trafficStyle == TrafficPanelStyleStandard;
    BOOL minimal = self.trafficStyle == TrafficPanelStyleMinimal;
    CGFloat radius = standard ? 16 : minimal ? 12 : 14;
    CGFloat padding = standard ? 14 : minimal ? 9 : 12;
    NSVisualEffectView *card = [[NSVisualEffectView alloc]
        initWithFrame:(NSRect){NSZeroPoint, SizeForStyle(self.trafficStyle)}];
    card.material = NSVisualEffectMaterialPopover;
    card.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    card.state = NSVisualEffectStateActive;
    // The backdrop needs a material mask in addition to clipping the content layer.
    card.maskImage = [NSImage imageWithSize:card.bounds.size flipped:NO drawingHandler:^BOOL(NSRect rect) {
        [NSColor.blackColor setFill];
        [[NSBezierPath bezierPathWithRoundedRect:rect xRadius:radius yRadius:radius] fill];
        return YES;
    }];
    card.wantsLayer = YES;
    card.layer.cornerRadius = radius;
    card.layer.masksToBounds = YES;
    self.contentView = card;

    _statusLabel = Label(self.loadingStatusText, [NSFont systemFontOfSize:10], NSColor.secondaryLabelColor);
    _statusDot = [NSView new];
    _statusDot.wantsLayer = YES;
    _statusDot.layer.cornerRadius = 3;
    _statusDot.layer.backgroundColor = NSColor.tertiaryLabelColor.CGColor;
    [_statusDot.widthAnchor constraintEqualToConstant:6].active = YES;
    [_statusDot.heightAnchor constraintEqualToConstant:6].active = YES;

    _proxySwitch = [TrafficSwitch new];
    _proxySwitch.controlSize = NSControlSizeSmall;
    _proxySwitch.target = self;
    _proxySwitch.action = @selector(toggleProxy:);
    _proxySwitch.enabled = NO;
    [_proxySwitch setAccessibilityLabel:self.proxyLabelText];

    NSImage *closeIcon = [NSImage imageWithSystemSymbolName:@"xmark" accessibilityDescription:nil];
    NSButton *close = [TrafficCloseButton buttonWithImage:closeIcon target:self action:@selector(closePanel:)];
    close.bordered = NO;
    close.contentTintColor = NSColor.secondaryLabelColor;
    close.image = [closeIcon imageWithSymbolConfiguration:
        [NSImageSymbolConfiguration configurationWithPointSize:10 weight:NSFontWeightSemibold]];
    close.toolTip = self.hideTooltipText;
    [close setAccessibilityLabel:close.toolTip];
    [close.widthAnchor constraintEqualToConstant:20].active = YES;
    [close.heightAnchor constraintEqualToConstant:24].active = YES;
    _closeButton = close;

    NSStackView *controls = Row(@[_proxySwitch, close], standard ? 8 : 4);
    NSTextField *download;
    NSTextField *downloadCaption;
    NSTextField *upload;
    NSTextField *uploadCaption;
    NSTextField *connections;
    NSTextField *connectionsCaption;
    NSStackView *downloadMetric = Metric(self.downloadLabelText, @"arrow.down", standard, &download, &downloadCaption);
    _downloadLabel = download;
    _downloadCaption = downloadCaption;
    _uploadLabel = nil;
    _uploadCaption = nil;
    _connectionsLabel = nil;
    _connectionsCaption = nil;
    if (minimal) {
        NSStackView *readout = Row(@[_statusDot, downloadMetric], 6);
        // The status dot still has a text description for VoiceOver.
        [_statusDot setAccessibilityElement:YES];
        [_statusDot setAccessibilityRole:NSAccessibilityStaticTextRole];
        [self addPanelView:readout];
        [self addPanelView:controls];
        [NSLayoutConstraint activateConstraints:@[
            [readout.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:padding],
            [readout.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
            [readout.trailingAnchor constraintLessThanOrEqualToAnchor:controls.leadingAnchor constant:-5],
            [controls.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-6],
            [controls.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
        ]];
        return;
    }

    NSView *heading = Row(@[_statusDot, _statusLabel], 5);
    if (standard) {
        NSTextField *title = Label(@"Cage", [NSFont systemFontOfSize:14 weight:NSFontWeightSemibold], NSColor.labelColor);
        NSStackView *stack = [NSStackView stackViewWithViews:@[title, heading]];
        stack.orientation = NSUserInterfaceLayoutOrientationVertical;
        stack.alignment = NSLayoutAttributeLeading;
        stack.spacing = 3;
        heading = stack;
    }
    NSStackView *uploadMetric = Metric(self.uploadLabelText, @"arrow.up", standard, &upload, &uploadCaption);
    _uploadLabel = upload;
    _uploadCaption = uploadCaption;
    NSArray *columns = @[downloadMetric, uploadMetric];
    if (standard) {
        columns = [columns arrayByAddingObject:Metric(self.connectionsLabelText, @"link", YES, &connections, &connectionsCaption)];
        _connectionsLabel = connections;
        _connectionsCaption = connectionsCaption;
    }
    NSStackView *metrics = Row(columns, 10);
    metrics.distribution = NSStackViewDistributionFillEqually;
    NSBox *separator = [NSBox new];
    separator.boxType = NSBoxSeparator;
    for (NSView *view in @[heading, controls, separator, metrics]) [self addPanelView:view];
    [NSLayoutConstraint activateConstraints:@[
        [heading.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:padding],
        [heading.topAnchor constraintEqualToAnchor:card.topAnchor constant:standard ? 12 : 14],
        [heading.trailingAnchor constraintLessThanOrEqualToAnchor:controls.leadingAnchor constant:-8],
        [controls.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-10],
        [controls.centerYAnchor constraintEqualToAnchor:heading.centerYAnchor],
        [separator.leadingAnchor constraintEqualToAnchor:heading.leadingAnchor],
        [separator.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-padding],
        [separator.topAnchor constraintEqualToAnchor:heading.bottomAnchor constant:9],
        [separator.heightAnchor constraintEqualToConstant:1],
        [metrics.leadingAnchor constraintEqualToAnchor:separator.leadingAnchor],
        [metrics.trailingAnchor constraintEqualToAnchor:separator.trailingAnchor],
        [metrics.topAnchor constraintEqualToAnchor:separator.bottomAnchor constant:9],
    ]];
}

- (void)addPanelView:(NSView *)view {
    view.translatesAutoresizingMaskIntoConstraints = NO;
    [self.contentView addSubview:view];
}

- (void)applyTrafficStyle:(TrafficPanelStyle)style {
    if (style == self.trafficStyle) return;
    NSString *status = self.statusLabel.stringValue;
    BOOL enabled = self.proxySwitch.state == NSControlStateValueOn;
    BOOL canToggle = self.proxySwitch.enabled;
    CGColorRef color = CGColorRetain(self.statusDot.layer.backgroundColor);
    self.trafficStyle = style;
    NSRect frame = self.frame;
    frame.size = SizeForStyle(style);
    frame.origin = NSMakePoint(NSMaxX(self.frame) - frame.size.width, NSMaxY(self.frame) - frame.size.height);
    NSScreen *screen = self.screen;
    if (self.visible && screen) frame = KeepOnScreen(frame, screen.visibleFrame);
    [self setFrame:frame display:NO];
    [self buildContent];
    [self updateReadouts];
    [self setStatus:status];
    self.proxySwitch.state = enabled ? NSControlStateValueOn : NSControlStateValueOff;
    self.proxySwitch.enabled = canToggle;
    self.statusDot.layer.backgroundColor = color;
    CGColorRelease(color);
    [self invalidateShadow];
}

- (void)setStatus:(NSString *)status {
    self.statusLabel.stringValue = status;
    if (self.trafficStyle == TrafficPanelStyleMinimal) {
        [self.statusDot setAccessibilityValue:status];
        self.statusDot.toolTip = status;
    }
}

- (void)updateReadouts {
    self.uploadLabel.stringValue = self.latestUpload ?: @"—";
    self.downloadLabel.stringValue = self.latestDownload ?: @"—";
    self.connectionsLabel.stringValue = self.latestConnections ?: @"—";
}

- (void)showOnScreen:(NSScreen *)screen {
    if (self.visible) return;
    NSRect visibleFrame = screen.visibleFrame;
    NSSize size = SizeForStyle(self.trafficStyle);
    if (![self setFrameUsingName:FrameName]) {
        [self setFrameOrigin:NSMakePoint(NSMaxX(visibleFrame) - size.width - 16, NSMaxY(visibleFrame) - size.height - 16)];
    }
    // Recover saved positions if a display disappears or the work area moves.
    NSRect frame = self.frame;
    for (NSScreen *candidate in NSScreen.screens) {
        if (!NSIsEmptyRect(NSIntersectionRect(frame, candidate.visibleFrame))) {
            visibleFrame = candidate.visibleFrame;
            break;
        }
    }
    frame.size = size;
    [self setFrame:KeepOnScreen(frame, visibleFrame) display:NO];
    [self setFrameAutosaveName:FrameName];
    [self orderFrontRegardless];
}

- (void)toggleProxy:(id)sender {
    self.toggle();
}

- (void)closePanel:(id)sender {
    self.dismiss();
}

- (void)showPendingWithEnabled:(BOOL)enabled {
    [self setStatus:self.switchingStatusText];
    self.proxySwitch.state = enabled ? NSControlStateValueOn : NSControlStateValueOff;
    self.proxySwitch.enabled = NO;
}

- (void)updateUpload:(NSString *)upload
            download:(NSString *)download
         connections:(NSString *)connections
              status:(NSString *)status
             enabled:(BOOL)enabled
           canToggle:(BOOL)canToggle
          appearance:(NSInteger)appearance {
    self.hasReceivedStatus = YES;
    self.latestUpload = upload;
    self.latestDownload = download;
    self.latestConnections = connections;
    [self updateReadouts];
    [self setStatus:status];
    self.proxySwitch.state = enabled ? NSControlStateValueOn : NSControlStateValueOff;
    self.proxySwitch.enabled = canToggle;
    NSColor *color = appearance == 2 ? NSColor.systemOrangeColor :
        appearance == 1 ? NSColor.systemBlueColor : NSColor.tertiaryLabelColor;
    self.statusDot.layer.backgroundColor = color.CGColor;
}

@end
