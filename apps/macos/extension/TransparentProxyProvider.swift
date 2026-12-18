import Foundation
import Network
import NetworkExtension
import Security

/// `rawValue` matches the `domain_source` parameter of `engine_decide`.
enum DomainSource: UInt8 {
    case system = 1
    case sni = 2
    case dns = 3
    case http = 4
    case fakeIP = 5
}

/// Fake IP mapping status for a target address.
enum FakeIPMapping: Equatable {
    /// Address is outside the Fake IP pool.
    case real
    /// Fake IP has no mapped domain anymore; reject the flow so the app re-resolves.
    case missing
    case domain(String)

    var domain: String? {
        if case .domain(let name) = self { return name }
        return nil
    }

    static func lookup(_ host: String) -> FakeIPMapping {
        Array(host.utf8).withUnsafeBufferPointer { bytes in
            var domain: UnsafeMutablePointer<CChar>?
            let value = fake_ip_domain(bytes.baseAddress, bytes.count, &domain)
            defer { if let domain { free_string(domain) } }
            switch value {
            case 1: return domain.map { .domain(String(cString: $0)) } ?? .missing
            case 2: return .missing
            default: return .real
            }
        }
    }
}

/// Connection target: `host` is the destination address; `domain` is the hostname (if known) with provenance `source`.
struct FlowTarget {
    let host: String
    let port: UInt16
    var domain: String?
    var source: DomainSource?
    /// Original egress interface of the app flow; nil if unknown.
    var interface: FlowInterface? = nil
    /// Application protocol identified after interception; nil if not inspected or unrecognized.
    var appProtocol: AppProtocol? = nil
    /// Destination is a Fake IP virtual address: cannot be returned to the system, so the extension relays it directly even when egress is unknown.
    var fakeIP = false

    /// Direct egress interface; nil if unknown or unresolved.
    var exit: ExitInterface? { interface?.exit }
}

private func withFlowMetadata<R>(_ app: SourceApp, _ target: FlowTarget, _ body: (inout FlowMetadata) -> R) -> R {
    let host = Array(target.host.utf8)
    let domain = Array((target.domain ?? "").utf8)
    let appName = Array(app.name.utf8)
    let appIdentifier = Array(app.displayIdentifier.utf8)
    let appPath = Array(app.path.utf8)
    let signingID = Array(app.identifier.utf8)
    let executable = Array(app.executablePath.utf8)
    let owner = Array(app.ownerIdentifier.utf8)
    let appAncestors = Array(app.ancestors.joined(separator: "\0").utf8)
    var metadata = FlowMetadata()
    metadata.target_port = target.port
    metadata.domain_source = target.source?.rawValue ?? 0
    metadata.app_protocol = target.appProtocol?.rawValue ?? 0
    return host.withUnsafeBufferPointer { hostBuf in
        metadata.target_host = hostBuf.baseAddress
        metadata.target_host_length = hostBuf.count
        return domain.withUnsafeBufferPointer { domainBuf in
            metadata.domain = domainBuf.baseAddress
            metadata.domain_length = domainBuf.count
            return appName.withUnsafeBufferPointer { appNameBuf in
                metadata.app_name = appNameBuf.baseAddress
                metadata.app_name_length = appNameBuf.count
                return appIdentifier.withUnsafeBufferPointer { appIdBuf in
                    metadata.app_identifier = appIdBuf.baseAddress
                    metadata.app_identifier_length = appIdBuf.count
                    return appPath.withUnsafeBufferPointer { appPathBuf in
                        metadata.app_path = appPathBuf.baseAddress
                        metadata.app_path_length = appPathBuf.count
                        return appAncestors.withUnsafeBufferPointer { ancestorsBuf in
                            metadata.app_ancestors = ancestorsBuf.baseAddress
                            metadata.app_ancestors_length = ancestorsBuf.count
                            return signingID.withUnsafeBufferPointer { signingBuf in
                                metadata.app_signing_id = signingBuf.baseAddress
                                metadata.app_signing_id_length = signingBuf.count
                                return executable.withUnsafeBufferPointer { executableBuf in
                                    metadata.app_executable = executableBuf.baseAddress
                                    metadata.app_executable_length = executableBuf.count
                                    return owner.withUnsafeBufferPointer { ownerBuf in
                                        metadata.app_owner_bundle_id = ownerBuf.baseAddress
                                        metadata.app_owner_bundle_id_length = ownerBuf.count
                                        return body(&metadata)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Holds a single Rust connection context from admission through decision; released once a relay takes over.
private final class ProxyConnection {
    enum End: UInt8 { case closed, blocked, bypassed, decisionFailed, relayFailed }

    let handle: UnsafeMutableRawPointer
    let id: UInt64
    let epoch: UInt64
    let app: SourceApp
    let usesDomain: Bool
    let logID: String

    init(handle: UnsafeMutableRawPointer, id: UInt64, epoch: UInt64, app: SourceApp,
         usesDomain: Bool, logInstance: String) {
        self.handle = handle
        self.id = id
        self.epoch = epoch
        self.app = app
        self.usesDomain = usesDomain
        self.logID = "\(logInstance):\(id)"
    }

    deinit { connection_release(handle) }

    struct Decision {
        let value: Int32
        var protocolDependent = false
        var namedDirect = false
        var dns = false
    }

    func decide(_ target: FlowTarget, hinted: Bool = false, inspect: Bool = false) -> (FlowTarget, Decision) {
        // Explicit decisions only pass fields that sniffing may have populated.
        (target.domain ?? "").utf8.withContiguousStorageIfAvailable { bytes in
            decide(target, bytes: bytes, hinted: hinted, inspect: inspect)
        } ?? Array((target.domain ?? "").utf8).withUnsafeBufferPointer { bytes in
            decide(target, bytes: bytes, hinted: hinted, inspect: inspect)
        }
    }

    private func decide(_ target: FlowTarget, bytes: UnsafeBufferPointer<UInt8>,
                        hinted: Bool, inspect: Bool) -> (FlowTarget, Decision) {
        var output = ConnectionDecision(protocol_dependent: 0, named_direct: 0, dns: 0, domain: nil)
        let value = connection_decide(
            handle, bytes.baseAddress, bytes.count, target.source?.rawValue ?? 0,
            target.appProtocol?.rawValue ?? 0, hinted ? 1 : 0, inspect ? 1 : 0, &output
        )
        var resolved = target
        if let domain = output.domain {
            resolved.domain = String(cString: domain)
            resolved.source = target.fakeIP ? .fakeIP : .dns
            free_string(domain)
        }
        return (resolved, Decision(value: value, protocolDependent: output.protocol_dependent == 1,
                                   namedDirect: output.named_direct == 1, dns: output.dns == 1))
    }

    @discardableResult func finish(_ outcome: End) -> Bool { connection_finish(handle, outcome.rawValue) != 0 }

    func log(_ target: FlowTarget, _ routeKind: EventRouteKind, _ statusCode: String, _ status: String) {
        ConnectionLog.record(app: app, target: target, routeKind: routeKind, status: status, statusCode: statusCode, id: logID)
    }
}

private final class InspectionCancellation {
    let stop: () -> Void
    init(_ stop: @escaping () -> Void) { self.stop = stop }
}

@objc(TransparentProxyProvider) final class TransparentProxyProvider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling {
    private let lock = NSLock()
    private var engine: UnsafeMutableRawPointer?
    private let interfaces = InterfaceResolver()
    private var usesDomain = false
    private var stopping = false
    private var sessions: [UInt64: FlowSession] = [:]
    private var admissionEpoch: UInt64 = 0
    private let logInstance = UUID().uuidString
    /// Snapshot of bypass CIDRs, ports, and DNS capture protocols matching the applied exclusion rules.
    private var appliedScope: String?

    /// The proxy session acts as the background service: starts the runtime and restores the persisted toggle, letting the runtime apply interception rules accordingly.
    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        setTunnelNetworkSettings(Self.idleSettings()) { [self] error in
            if let error {
                completionHandler(error)
                return
            }
            let directory = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("Cage", isDirectory: true)
            let callbacks = RuntimeCallbacks(
                context: Unmanaged.passUnretained(self).toOpaque(),
                activate: { context, engine, token, done in
                    guard let context, let engine else { done?(token, -1); return }
                    Unmanaged<TransparentProxyProvider>.fromOpaque(context).takeUnretainedValue()
                        .activate(engine, token: token, done: done)
                },
                update: { context, engine in
                    guard let context, let engine else { return }
                    Unmanaged<TransparentProxyProvider>.fromOpaque(context).takeUnretainedValue().update(engine)
                },
                deactivate: { context, token, done in
                    guard let context else { done?(token, -1); return }
                    Unmanaged<TransparentProxyProvider>.fromOpaque(context).takeUnretainedValue()
                        .deactivate(token: token, done: done)
                }
            )
            let failure = directory.path.withCString { runtime_start($0, callbacks) }
            if let failure {
                let message = String(cString: failure)
                free_string(failure)
                completionHandler(NSError(domain: "Cage", code: 1, userInfo: [NSLocalizedDescriptionKey: message]))
                return
            }
            completionHandler(nil)
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        lock.lock()
        stopping = true
        lock.unlock()
        // Stopping the runtime waits for proxy threads to exit; keep it off the system callback thread.
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            runtime_stop()
            releaseEngine()
            completionHandler()
        }
    }

    private func activate(_ created: UnsafeMutableRawPointer, token: UnsafeMutableRawPointer?, done: runtime_done?) {
        guard let settings = Self.networkSettings(engine: created) else {
            engine_destroy(created)
            done?(token, -1)
            return
        }
        let scope = Self.captureScope(engine: created)
        setTunnelNetworkSettings(settings) { [self] error in
            guard error == nil else {
                engine_destroy(created)
                done?(token, -1)
                return
            }
            lock.lock()
            appliedScope = scope
            lock.unlock()
            replace(created)
            ConnectionLog.record(app: nil, host: "", port: 0, routeKind: .system, status: "Started", statusCode: "systemStarted")
            done?(token, 0)
        }
    }

    /// Swaps in a new engine and reapplies system-level exclusion rules if the bypass scope changed, without disrupting active flows.
    /// Until settings apply, newly added exclusions are returned at admission while removed exclusions temporarily pass through at the system layer.
    private func update(_ created: UnsafeMutableRawPointer) {
        let scope = Self.captureScope(engine: created)
        let settings = Self.networkSettings(engine: created)
        lock.lock()
        let changed = scope != appliedScope
        if changed { appliedScope = scope }
        lock.unlock()
        replace(created)
        guard changed else {
            ConnectionLog.record(app: nil, host: "", port: 0, routeKind: .system, status: "Rules updated", statusCode: "rulesUpdated")
            return
        }
        guard let settings else {
            ConnectionLog.record(app: nil, host: "", port: 0, routeKind: .system, status: "Exclude rules failed", statusCode: "excludeRulesUpdateFailed")
            return
        }
        setTunnelNetworkSettings(settings) { [self] error in
            if error != nil {
                // Force reapplication on the next update.
                lock.lock()
                appliedScope = nil
                lock.unlock()
            }
            ConnectionLog.record(app: nil, host: "", port: 0, routeKind: .system,
                                 status: error == nil ? "Rules updated" : "Exclude rules failed",
                                 statusCode: error == nil ? "rulesUpdated" : "excludeRulesUpdateFailed")
        }
    }

    /// Releases the engine before clearing rules so flows arriving in between return to the system; the OS clears rules on session teardown.
    private func deactivate(token: UnsafeMutableRawPointer?, done: runtime_done?) {
        releaseEngine()
        lock.lock()
        let stopping = self.stopping
        appliedScope = nil
        lock.unlock()
        if stopping {
            done?(token, 0)
            return
        }
        setTunnelNetworkSettings(Self.idleSettings()) { error in
            ConnectionLog.record(app: nil, host: "", port: 0, routeKind: .system, status: "Stopped", statusCode: "systemStopped")
            done?(token, error == nil ? 0 : -1)
        }
    }

    private func replace(_ created: UnsafeMutableRawPointer) {
        lock.lock()
        let old = engine
        engine = created
        usesDomain = engine_uses_domain(created) == 1
        lock.unlock()
        if let old { engine_destroy(old) }
    }

    private static func idleSettings() -> NETransparentProxyNetworkSettings {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.includedNetworkRules = []
        return settings
    }

    private static func captureScope(engine: UnsafeMutableRawPointer) -> String? {
        guard let cidrs = engine_bypass_cidr_json(engine) else { return nil }
        defer { free_string(cidrs) }
        guard let ports = engine_bypass_ports_json(engine) else { return nil }
        defer { free_string(ports) }
        return "\(String(cString: cidrs))|\(String(cString: ports))|\(engine_dns_capture_protocols(engine))"
    }

    private static func networkSettings(engine: UnsafeMutableRawPointer) -> NETransparentProxyNetworkSettings? {
        guard let json = engine_bypass_cidr_json(engine) else { return nil }
        defer { free_string(json) }
        guard let data = String(cString: json).data(using: .utf8),
              let cidrs = try? JSONDecoder().decode([String].self, from: data) else { return nil }
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.includedNetworkRules = [
            NENetworkRule(remoteNetworkEndpoint: nil, remotePrefix: 0,
                          localNetworkEndpoint: nil, localPrefix: 0,
                          protocol: .any, direction: .outbound)
        ]
        // Exclusion rules take precedence and cannot carve out a DNS exception for an entire CIDR at the OS layer.
        // Defer protocols with DNS capture to admission-time checks; keep excluding the other protocol at the OS layer.
        let dnsProtocols = engine_dns_capture_protocols(engine)
        // Derive the enum type from the property to avoid colliding with Swift's `Protocol` keyword.
        let ruleProtocol = type(of: settings.includedNetworkRules![0].matchProtocol)
        let excludedProtocols = dnsProtocols == 0 ? [ruleProtocol.any] :
            (dnsProtocols == 1 ? [.UDP] : (dnsProtocols == 2 ? [.TCP] : []))
        // Split /0 into two /1 routes and use an in-subnet host address to avoid wildcard endpoints on all-port rules.
        let networks = cidrs.flatMap { cidr -> [String] in
            if cidr == "0.0.0.0/0" { return ["0.0.0.0/1", "128.0.0.0/1"] }
            if cidr == "::/0" { return ["::/1", "8000::/1"] }
            return [cidr]
        }
        var excluded = DHCPBypass.networkRules()
        for cidr in networks {
            let parts = cidr.split(separator: "/")
            guard parts.count == 2, let prefix = Int(parts[1]) else { return nil }
            var address = String(parts[0])
            if address == "0.0.0.0", prefix < 32 { address = "0.0.0.1" }
            if address == "::", prefix < 128 { address = "::1" }
            let endpoint = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(address), port: Network.NWEndpoint.Port(rawValue: 0)!)
            for proto in excludedProtocols {
                excluded.append(NENetworkRule(remoteNetworkEndpoint: endpoint, remotePrefix: prefix,
                                              localNetworkEndpoint: nil, localPrefix: 0,
                                              protocol: proto, direction: .outbound))
            }
        }
        guard let portsJson = engine_bypass_ports_json(engine) else { return nil }
        defer { free_string(portsJson) }
        guard let portsData = String(cString: portsJson).data(using: .utf8),
              let ports = try? JSONDecoder().decode([UInt16].self, from: portsData) else { return nil }
        for port in ports {
            // Preserve DNS capture on port 53 for enabled protocols; push all other bypass ports down to system exclusion rules.
            let protocols = [ruleProtocol.TCP, .UDP].filter {
                port != 53 || (dnsProtocols & ($0 == .TCP ? 1 : 2)) == 0
            }
            for address in ["0.0.0.0", "::"] {
                let endpoint = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(address),
                                                          port: Network.NWEndpoint.Port(rawValue: port)!)
                for proto in protocols {
                    excluded.append(NENetworkRule(remoteNetworkEndpoint: endpoint, remotePrefix: 0,
                                                  localNetworkEndpoint: nil, localPrefix: 0,
                                                  protocol: proto, direction: .outbound))
                }
            }
        }
        settings.excludedNetworkRules = excluded
        return settings
    }

    /// Signing identifiers always returned to the system. Because identifiers can be spoofed, callers must also satisfy the Apple code-signing anchor.
    private static let systemProcesses: Set<String> = [
        // Sync and debugging connections between Mac and iOS devices.
        "com.apple.usbmuxd",
        // LAN discovery and wireless sync for iOS devices.
        "com.apple.AMPDeviceDiscoveryAgent",
    ]
    private static let systemRequirement: SecRequirement? = {
        let identifiers = systemProcesses.sorted().map { "identifier \"\($0)\"" }.joined(separator: " or ")
        var requirement: SecRequirement?
        let text = "anchor apple and (\(identifiers))" as CFString
        return SecRequirementCreateWithString(text, [], &requirement) == errSecSuccess ? requirement : nil
    }()

    private static func isSystemProcess(_ flow: NEAppProxyFlow) -> Bool {
        guard systemProcesses.contains(flow.metaData.sourceAppSigningIdentifier),
              let token = flow.metaData.sourceAppAuditToken, !token.isEmpty,
              let requirement = systemRequirement
        else { return false }
        var code: SecCode?
        let attributes = [kSecGuestAttributeAudit: token as CFData] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess,
              let code
        else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    /// Builds a flow target, preferring the system-provided hostname over a Fake IP domain mapping.
    private static func target(host: String, port: UInt16, isAddress: Bool, remoteHostname: String?,
                               fake: FakeIPMapping, interface: FlowInterface?) -> FlowTarget {
        let systemDomain = [remoteHostname, isAddress ? nil : host].lazy
            .compactMap { $0 }.first { !$0.isEmpty }
        let domain = systemDomain ?? fake.domain
        var target = FlowTarget(host: host, port: port, domain: domain,
                                source: systemDomain != nil ? .system : (domain == nil ? nil : .fakeIP),
                                interface: interface)
        target.fakeIP = fake != .real
        return target
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        if InterfaceResolver.bypassesSystemInterface(flow.networkInterface) { return false }
        if Self.isSystemProcess(flow) { return false }
        if HostApplicationBypass.shared.matches(identifier: flow.metaData.sourceAppSigningIdentifier,
                                                auditToken: flow.metaData.sourceAppAuditToken) { return false }
        guard let tcp = flow as? NEAppProxyTCPFlow,
              case .hostPort(let host, let port) = tcp.remoteFlowEndpoint
        else { return false }

        let (hostString, isAddress) = Self.describe(host)
        if bypassesDestination(hostString, port: port.rawValue) { return false }
        let app = SourceApp(flow: flow)
        // Fake IP destinations cannot be returned to the system and ignore process capture filters.
        let fake = isAddress ? FakeIPMapping.lookup(hostString) : .real
        guard fake != .real || capturesProcess(app) else { return false }
        let reader = ClientReader(flow: tcp)
        let target = Self.target(host: hostString, port: port.rawValue, isAddress: isAddress,
                                 remoteHostname: flow.remoteHostname, fake: fake,
                                 interface: interfaces.resolve(tcp.networkInterface))

        guard let conn = createConnection(target, app: app, udp: false) else { return false }
        if fake == .missing {
            conn.finish(.blocked)
            conn.log(target, .reject, "addressExpired", "Address expired")
            close(tcp)
            return true
        }

        // Prefer sniffing the real hostname for HTTP/HTTPS before falling back to DNS hints.
        if conn.usesDomain, [80, 443].contains(target.port), target.domain == nil, target.exit != nil {
            return inspectStream(tcp, reader: reader, target: target, conn: conn)
        }
        let hint = conn.usesDomain && target.domain == nil && isAddress
        return route(tcp, reader: reader, target: target, conn: conn, sniffed: nil, hint: hint)
    }

    private func inspectStream(_ tcp: NEAppProxyTCPFlow, reader: ClientReader,
                               target: FlowTarget, conn: ProxyConnection) -> Bool {
        let inspector = StreamInspector(flow: tcp, reader: reader) { [weak self] data, inspection, closed in
            guard let self else { return }
            guard self.takeInspector(conn) else { self.close(tcp); return }
            connection_inspection(conn.handle, closed ? 2 : 1)
            if closed {
                conn.finish(.closed)
                conn.log(target, .system, "appClosed", "App closed")
                self.close(tcp)
                return
            }
            let inspected = target.inspected(inspection)
            _ = self.route(tcp, reader: reader, target: inspected, conn: conn,
                           sniffed: data, hint: inspected.domain == nil)
        }
        return addInspector(conn, inspector, start: inspector.start)
    }

    private func inspectDatagrams(_ flow: NEAppProxyUDPFlow, target: FlowTarget,
                                  conn: ProxyConnection) -> Bool {
        let inspector = DatagramInspector(flow: flow) { [weak self] datagrams, inspection, closed in
            guard let self else { return }
            guard self.takeInspector(conn) else { self.close(flow); return }
            connection_inspection(conn.handle, closed ? 2 : 1)
            if closed {
                conn.finish(.closed)
                conn.log(target, .system, "appClosed", "App closed")
                self.close(flow)
                return
            }
            let inspected = target.inspected(inspection)
            _ = self.routeUDP(flow, target: inspected, conn: conn, initial: datagrams,
                              hint: inspected.domain == nil)
        }
        return addInspector(conn, inspector, start: inspector.start)
    }

    private static func describe(_ host: Network.NWEndpoint.Host) -> (host: String, isAddress: Bool) {
        switch host {
        case .name(let name, _): return (name, false)
        case .ipv4(let addr): return ("\(addr)", true)
        case .ipv6(let addr): return ("\(addr)", true)
        @unknown default: return ("\(host)", true)
        }
    }

    private func capturesProcess(_ app: SourceApp) -> Bool {
        // Display name and signing ID cannot substitute for the executable filename; treat unknown identity as unmatched.
        let name = app.executablePath.isEmpty ? "" : URL(fileURLWithPath: app.executablePath).lastPathComponent
        return Array(name.utf8).withUnsafeBufferPointer { bytes in
            lock.lock()
            defer { lock.unlock() }
            guard let engine else { return false }
            return engine_captures_process(engine, bytes.baseAddress, bytes.count) == 1
        }
    }

    private func bypassesDestination(_ host: String, port: UInt16, udp: Bool = false) -> Bool {
        Array(host.utf8).withUnsafeBufferPointer { bytes in
            lock.lock()
            defer { lock.unlock() }
            guard let engine else { return false }
            return engine_bypasses_destination(engine, bytes.baseAddress, bytes.count,
                                                       port, udp ? 1 : 0) == 1
        }
    }

    private func createConnection(_ target: FlowTarget, app: SourceApp, udp: Bool) -> ProxyConnection? {
        let interface = Array((target.interface?.name ?? "").utf8)
        let process = Array((app.executablePath.isEmpty ? app.processName : "").utf8)
        return withFlowMetadata(app, target) { metadata in
            interface.withUnsafeBufferPointer { interface in
                process.withUnsafeBufferPointer { process in
                    lock.lock()
                    defer { lock.unlock() }
                    guard !stopping, let engine else { return nil }
                    var id: UInt64 = 0
                    guard let handle = connection_create(
                        engine, &metadata, udp ? 1 : 0, interface.baseAddress, interface.count,
                        target.interface?.type ?? 0, process.baseAddress, process.count, &id
                    ) else { return nil }
                    return ProxyConnection(handle: handle, id: id, epoch: admissionEpoch, app: app,
                                           usesDomain: usesDomain, logInstance: logInstance)
                }
            }
        }
    }

    private func close(_ flow: NEAppProxyFlow) {
        flow.closeReadWithError(nil)
        flow.closeWriteWithError(nil)
    }

    private func resolve(_ target: FlowTarget, conn: ProxyConnection, hint: Bool,
                         inspect: Bool) -> (FlowTarget, ProxyConnection.Decision) {
        if hint {
            let hinted = conn.decide(target, hinted: true)
            if hinted.1.value != -1 { return hinted }
        }
        return conn.decide(target, inspect: inspect)
    }

    /// Routes a TCP flow; if sniffing already opened the flow, a pass-through decision is relayed directly by the extension.
    private func route(_ tcp: NEAppProxyTCPFlow, reader: ClientReader, target: FlowTarget,
                       conn: ProxyConnection, sniffed: Data?, hint: Bool) -> Bool {
        let (target, decision) = resolve(target, conn: conn, hint: hint,
                                         inspect: sniffed == nil && target.exit != nil)
        if decision.protocolDependent {
            return inspectStream(tcp, reader: reader, target: target, conn: conn)
        }
        switch decision.value {
        case 1:
            conn.finish(.blocked)
            conn.log(target, .reject, "blocked", "Blocked")
        case 2...:
            let routeKind: EventRouteKind = decision.namedDirect ? .direct : .proxy
            if startRelay(tcp, reader: reader, directExit: nil, routeKind: routeKind,
                          target: target, conn: conn, sniffed: sniffed) { return true }
            conn.finish(.relayFailed)
            conn.log(target, routeKind, "forwardFailed", "Forward failed")
        case -2, 0:
            if decision.value == 0, sniffed == nil {
                guard conn.finish(.bypassed) else { close(tcp); return true }
                conn.log(target, .pass, "passed", "Passed")
                return false
            }
            let fallback: ExitInterface? = (target.fakeIP || decision.dns) ? .system : nil
            guard let exit = target.exit ?? fallback else {
                if sniffed == nil {
                    guard conn.finish(.bypassed) else { close(tcp); return true }
                    conn.log(target, .pass, "passedUnknownEgress", "Passed (unknown egress)")
                    return false
                }
                conn.finish(.relayFailed)
                conn.log(target, .direct, "egressUnknown", "Unknown egress")
                close(tcp)
                return true
            }
            let routeKind: EventRouteKind = decision.dns ? .dns : .direct
            if startRelay(tcp, reader: reader, directExit: exit, routeKind: routeKind,
                          target: target, conn: conn, sniffed: sniffed) { return true }
            conn.finish(.relayFailed)
            conn.log(target, routeKind, "forwardFailed", "Forward failed")
        default:
            conn.finish(.decisionFailed)
            conn.log(target, .reject, "ruleEvalFailed", "Rule evaluation failed")
        }
        close(tcp)
        return true
    }

    private func startRelay(_ tcp: NEAppProxyTCPFlow, reader: ClientReader, directExit: ExitInterface?,
                            routeKind: EventRouteKind, target: FlowTarget, conn: ProxyConnection, sniffed: Data?) -> Bool {
        let id = conn.id
        let logID = conn.logID
        let app = conn.app
        let relay = TCPRelay(flow: tcp, reader: reader, directExit: directExit,
                             initialData: sniffed, flowOpened: sniffed != nil,
                             onEvent: { event in
                                 ConnectionLog.record(app: app, target: target, routeKind: routeKind,
                                                      status: event.text, statusCode: event.code, id: logID)
                             },
                             onStop: { [weak self] in self?.removeSession(id) })
        return startRelay(conn, relay, target: target, routeKind: routeKind) {
            relay.start(connection: conn.handle)
        }
    }

    /// IPv6 pass-through flows may return to the system; IPv4 or hostname flows stay relayed directly to support dual-stack sockets.
    /// Unconnected UDP flows may send to multiple destinations; routing rules are evaluated on the initial remote endpoint.
    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint endpoint: Network.NWEndpoint) -> Bool {
        if InterfaceResolver.bypassesSystemInterface(flow.networkInterface) { return false }
        if Self.isSystemProcess(flow) { return false }
        if HostApplicationBypass.shared.matches(identifier: flow.metaData.sourceAppSigningIdentifier,
                                                auditToken: flow.metaData.sourceAppAuditToken) { return false }
        guard case .hostPort(let host, let port) = endpoint else { return false }
        let (hostString, isAddress) = Self.describe(host)
        let app = SourceApp(flow: flow)
        let fake = isAddress ? FakeIPMapping.lookup(hostString) : .real
        guard fake != .real || capturesProcess(app) else { return false }
        let target = Self.target(host: hostString, port: port.rawValue, isAddress: isAddress,
                                 remoteHostname: flow.remoteHostname, fake: fake,
                                 interface: interfaces.resolve(flow.networkInterface))
        let returnable = if case .ipv6(let address) = host { fake == .real && !address.isIPv4Mapped } else { false }
        let bypass = fake != .missing && bypassesDestination(hostString, port: port.rawValue, udp: true)
        if returnable, bypass { return false }
        guard let conn = createConnection(target, app: app, udp: true) else { return false }
        if fake == .missing {
            conn.finish(.blocked)
            conn.log(target, .reject, "addressExpired", "Address expired")
            close(flow)
            return true
        }
        let hint = !bypass && conn.usesDomain && target.domain == nil && isAddress
        if hint, target.port == 443 {
            return inspectDatagrams(flow, target: target, conn: conn)
        }
        return routeUDP(flow, target: target, conn: conn, initial: nil, hint: hint,
                        returnable: returnable, bypass: bypass)
    }

    private func routeUDP(_ flow: NEAppProxyUDPFlow, target: FlowTarget, conn: ProxyConnection,
                          initial: [DatagramInspector.Datagram]?, hint: Bool,
                          returnable: Bool = false, bypass: Bool = false) -> Bool {
        let (target, decision) = bypass
            ? (target, ProxyConnection.Decision(value: 0))
            : resolve(target, conn: conn, hint: hint, inspect: initial == nil)
        if decision.protocolDependent {
            return inspectDatagrams(flow, target: target, conn: conn)
        }
        switch decision.value {
        case 1:
            conn.finish(.blocked)
            conn.log(target, .reject, "blocked", "Blocked")
        case 2...:
            let routeKind: EventRouteKind = decision.namedDirect ? .direct : .proxy
            if startUDPRelay(flow, interface: 0, isDirect: decision.namedDirect, routeKind: routeKind, target: target, conn: conn, initial: initial) {
                return true
            }
            conn.finish(.relayFailed)
            conn.log(target, routeKind, "forwardFailed", "Forward failed")
        case -2, 0:
            if decision.value == 0, initial == nil, returnable {
                guard conn.finish(.bypassed) else { close(flow); return true }
                conn.log(target, .pass, "passed", "Passed")
                return false
            }
            var interface: UInt32 = 0
            if case .bound(let index) = (interfaces.resolve(flow.networkInterface)?.exit ?? target.exit) {
                interface = index
            }
            let routeKind: EventRouteKind = decision.dns ? .dns : .direct
            if startUDPRelay(flow, interface: interface, isDirect: true, routeKind: routeKind, target: target, conn: conn, initial: initial) {
                return true
            }
            if initial == nil {
                guard conn.finish(.bypassed) else { close(flow); return true }
                conn.log(target, .pass, "passed", "Passed")
                return false
            }
            conn.finish(.relayFailed)
            conn.log(target, routeKind, "forwardFailed", "Forward failed")
        default:
            conn.finish(.decisionFailed)
            conn.log(target, .reject, "ruleEvalFailed", "Rule evaluation failed")
        }
        close(flow)
        return true
    }

    private func startUDPRelay(_ flow: NEAppProxyUDPFlow, interface: UInt32, isDirect: Bool, routeKind: EventRouteKind, target: FlowTarget,
                               conn: ProxyConnection, initial: [DatagramInspector.Datagram]?) -> Bool {
        let id = conn.id
        let logID = conn.logID
        let app = conn.app
        let relay = UDPRelay(flow: flow, interface: interface, isDirect: isDirect, initial: initial,
                             onEvent: { event in
                                 ConnectionLog.record(app: app, target: target, routeKind: routeKind,
                                                      status: event.text, statusCode: event.code, id: logID)
                             },
                             onStop: { [weak self] in self?.removeSession(id) })
        return startRelay(conn, relay, target: target, routeKind: routeKind) {
            relay.start(connection: conn.handle)
        }
    }

    // Serialize teardown and registration under the same lock. Hot reloads do not disrupt flows already in the pipeline.
    private func startRelay(_ conn: ProxyConnection, _ relay: FlowSession, target: FlowTarget,
                            routeKind: EventRouteKind, start: () -> Bool) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard conn.epoch == admissionEpoch, engine != nil, !stopping else { return false }
        sessions[conn.id] = relay
        conn.log(target, routeKind, "connecting", "Connecting")
        guard start() else {
            sessions.removeValue(forKey: conn.id)
            return false
        }
        return true
    }

    private func addInspector(_ conn: ProxyConnection, _ inspector: FlowSession, start: () -> Void) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard conn.epoch == admissionEpoch, engine != nil, !stopping else { return false }
        sessions[conn.id] = inspector
        connection_inspection(conn.handle, 0)
        let id = conn.id
        let cancellation = InspectionCancellation { [weak self, weak inspector] in
            guard let self, let inspector else { return }
            self.lock.lock()
            let current = self.sessions[id] === inspector
            if current { self.sessions.removeValue(forKey: id) }
            self.lock.unlock()
            if current { inspector.stop() }
        }
        connection_watch_inspection(conn.handle, Unmanaged.passRetained(cancellation).toOpaque()) { context, cancelled in
            guard let context else { return }
            let cancellation = Unmanaged<InspectionCancellation>.fromOpaque(context).takeRetainedValue()
            if cancelled != 0 { cancellation.stop() }
        }
        start()
        return true
    }

    private func takeInspector(_ conn: ProxyConnection) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let registered = sessions.removeValue(forKey: conn.id) != nil
        return registered && conn.epoch == admissionEpoch && engine != nil && !stopping
    }

    private func removeSession(_ id: UInt64) {
        lock.lock()
        sessions.removeValue(forKey: id)
        lock.unlock()
    }

    private func releaseEngine() {
        lock.lock()
        let old = engine
        engine = nil
        admissionEpoch &+= 1
        let active = Array(sessions.values)
        sessions.removeAll()
        lock.unlock()
        active.forEach { $0.stop() }
        if let old { engine_destroy(old) }
    }
}
