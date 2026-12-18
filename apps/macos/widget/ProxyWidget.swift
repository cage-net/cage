import AppIntents
import SwiftUI
import WidgetKit

struct SetProxyIntent: AppIntent {
    static let title: LocalizedStringResource = "Toggle Proxy"
    static let openAppWhenRun = false

    @Parameter(title: "Turn On Proxy")
    var enabled: Bool

    init() {}

    init(enabled: Bool) {
        self.enabled = enabled
    }

    func perform() async throws -> some IntentResult {
        try await ProxyControl.setEnabled(enabled)
        return .result()
    }
}

private struct ProxyEntry: TimelineEntry {
    let date: Date
    let state: ProxyState

    static var sample: Self {
        Self(date: .now, state: ProxyState(
            revision: 0, phase: "connected", enabled: true, canToggle: true, backend: "macos"
        ))
    }
}

private struct ProxyTimeline: TimelineProvider {
    func placeholder(in context: Context) -> ProxyEntry { .sample }

    func getSnapshot(in context: Context, completion: @escaping (ProxyEntry) -> Void) {
        if context.isPreview {
            completion(.sample)
        } else {
            Task { completion(await currentEntry()) }
        }
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<ProxyEntry>) -> Void) {
        Task {
            let entry = await currentEntry()
            completion(Timeline(entries: [entry], policy: .after(entry.date.addingTimeInterval(15 * 60))))
        }
    }

    private func currentEntry() async -> ProxyEntry {
        let state = await ProxyControl.status()
        return ProxyEntry(date: .now, state: state)
    }
}

private struct ProxyWidgetView: View {
    @Environment(\.widgetFamily) private var family
    @Environment(\.colorScheme) private var scheme

    let state: ProxyState

    private var brand: Color {
        scheme == .dark ? Color(red: 0.36, green: 0.61, blue: 0.93)
                        : Color(red: 0.22, green: 0.49, blue: 0.87)
    }

    private var statusLabel: LocalizedStringResource {
        switch state.phase {
        case "connecting": return "Starting…"
        case "disconnecting": return "Stopping…"
        case "approval_required": return "Approval required"
        case "unavailable": return "Unavailable"
        case "error": return "Error"
        default: return state.enabled ? "Active" : "Stopped"
        }
    }

    private var statusColor: Color {
        if state.phase == "error" { return .red }
        return state.enabled ? brand : .secondary.opacity(0.6)
    }

    private var title: LocalizedStringResource {
        switch state.backend {
        case "macos-packet": return "VPN"
        case "macos": return "Transparent Proxy"
        default: return "Proxy"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Image("TrayMark")
                    .renderingMode(.template)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 19, height: 19)
                    .accessibilityHidden(true)
                Text("Cage").font(.subheadline.weight(.semibold))
            }
            .widgetAccentable()

            Spacer(minLength: 8)
            if family == .systemMedium {
                HStack {
                    status
                    Spacer(minLength: 8)
                    control
                }
            } else {
                status
                Spacer(minLength: 6)
                control
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .containerBackground(for: .widget) {
            Color(nsColor: .windowBackgroundColor)
        }
    }

    private var status: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.headline)
            HStack(spacing: 5) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 6, height: 6)
                    .widgetAccentable(state.enabled)
                    .accessibilityHidden(true)
                Text(statusLabel).font(.caption).foregroundStyle(.secondary)
            }
        }
        .lineLimit(1)
        .invalidatableContent()
    }

    @ViewBuilder private var control: some View {
        if state.allowsToggle {
            Button(intent: SetProxyIntent(enabled: !state.enabled)) {
                switchFace
            }
            .buttonStyle(.plain)
            .accessibilityLabel(state.enabled ? LocalizedStringResource("Turn Off Proxy") : LocalizedStringResource("Turn On Proxy"))
        } else {
            switchFace
                .opacity(0.55)
                .accessibilityHidden(true)
        }
    }

    private var switchFace: some View {
        Capsule()
            .fill(state.enabled ? brand : Color.primary.opacity(0.15))
            .frame(width: 42, height: 24)
            .overlay(alignment: state.enabled ? .trailing : .leading) {
                Circle()
                    .fill(.white)
                    .shadow(color: .black.opacity(0.16), radius: 1, y: 1)
                    .padding(2)
            }
            .widgetAccentable(state.enabled)
            .invalidatableContent()
    }
}

@main
struct ProxyWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "rs.cage.desktop.widget.proxy", provider: ProxyTimeline()) { entry in
            ProxyWidgetView(state: entry.state)
        }
        .configurationDisplayName("Cage Proxy")
        .description("View status and toggle the proxy.")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}
