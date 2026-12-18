import Darwin
import Foundation
import Network
import NetworkExtension

/// The output callback only copies packet bytes; a bounded queue reinjects them in batches on a separate queue and must never block waiting for the core to stop.
private final class PacketWriter {
    private let flow: NEPacketTunnelFlow
    private let failure: () -> Void
    private let queue = DispatchQueue(label: "rs.cage.packet-output")
    private let lock = NSLock()
    private var pending: [Data] = []
    private var scheduled = false
    private var active = true
    private var droppedPackets: UInt64 = 0
    var dropped: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return droppedPackets
    }

    init(flow: NEPacketTunnelFlow, failure: @escaping () -> Void) {
        self.flow = flow
        self.failure = failure
    }

    func append(_ bytes: UnsafePointer<UInt8>, count: Int) -> Int32 {
        lock.lock()
        defer { lock.unlock() }
        guard active else { return 1 }
        guard pending.count < 256 else { droppedPackets += 1; return 1 }
        pending.append(Data(bytes: bytes, count: count))
        if !scheduled {
            scheduled = true
            queue.async { [self] in flush() }
        }
        return 1
    }

    func close() {
        lock.lock()
        active = false
        pending.removeAll()
        lock.unlock()
    }

    private func flush() {
        lock.lock()
        guard active, !pending.isEmpty else {
            scheduled = false
            lock.unlock()
            return
        }
        let batch = Array(pending.prefix(64))
        pending.removeFirst(batch.count)
        lock.unlock()
        let families = batch.map { NSNumber(value: ($0.first! >> 4) == 6 ? AF_INET6 : AF_INET) }
        if !flow.writePackets(batch, withProtocols: families) {
            close()
            failure()
            return
        }
        queue.async { [self] in flush() }
    }
}

@objc(PacketTunnelProvider) final class PacketTunnelProvider: NEPacketTunnelProvider {
    private struct Route: Decodable {
        let address: String
        let prefix: Int
        let ipv6: Bool
    }
    private struct Plan: Decodable {
        let inclusions: [Route]
        let exclusions: [Route]
        let dns: [String]
    }

    private let lifecycle = DispatchQueue(label: "rs.cage.packet-lifecycle")
    // Prohibit virtual interfaces so neither this tunnel nor another VPN is chosen as the physical egress.
    private let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.other])
    private var exitIndex: UInt32 = 0
    private var boundIndex: UInt32 = 0
    private var engine: UnsafeMutableRawPointer?
    private var core: UnsafeMutableRawPointer?
    private var writer: PacketWriter?
    private var timer: DispatchSourceTimer?
    private var stopping = false
    private var retiring = false
    private var retirementWaiters: [() -> Void] = []
    private var reading = false
    private var epoch: UInt64 = 0
    private var inputDropped: UInt64 = 0
    /// Last applied route plan.
    private var appliedPlan: String?

    override func startTunnel(options: [String: NSObject]? = nil, completionHandler: @escaping (Error?) -> Void) {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            lifecycle.async { [self] in
                let selected = path.status == .satisfied ? path.availableInterfaces.first {
                    $0.type != .other && $0.type != .loopback && path.usesInterfaceType($0.type)
                } : nil
                self.exitIndex = selected.map { UInt32($0.index) } ?? 0
                if self.core != nil && self.boundIndex != self.exitIndex {
                    // Existing connections remain bound to the old interface; restart the core so they do not keep using a stale egress.
                    self.retire { [weak self] in self?.restart() }
                }
            }
        }
        monitor.start(queue: lifecycle)
        setTunnelNetworkSettings(Self.settings(plan: nil)) { [self] error in
            if let error { monitor.cancel(); completionHandler(error); return }
            let directory = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("Cage", isDirectory: true)
            let callbacks = RuntimeCallbacks(
                context: Unmanaged.passUnretained(self).toOpaque(),
                activate: { context, engine, token, done in
                    guard let context, let engine else { done?(token, -1); return }
                    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(context).takeUnretainedValue()
                    provider.lifecycle.async { provider.activate(engine, token: token, done: done) }
                },
                update: { context, engine in
                    guard let context, let engine else { return }
                    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(context).takeUnretainedValue()
                    provider.lifecycle.async { provider.update(engine) }
                },
                deactivate: { context, token, done in
                    guard let context else { done?(token, -1); return }
                    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(context).takeUnretainedValue()
                    provider.lifecycle.async { provider.deactivate(token: token, done: done) }
                }
            )
            let failure = directory.path.withCString { runtime_start_packet($0, callbacks) }
            if let failure {
                let message = String(cString: failure)
                free_string(failure)
                monitor.cancel()
                completionHandler(Self.error(message))
                return
            }
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        lifecycle.async { [self] in
            stopping = true
            monitor.cancel()
            // runtime_stop waits for the deactivate callback, so run it off the lifecycle queue.
            DispatchQueue.global(qos: .userInitiated).async {
                runtime_stop()
                completionHandler()
            }
        }
    }

    private static func error(_ message: String) -> NSError {
        NSError(domain: "Cage", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    private static func settings(plan: Plan?) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = 1500
        let v4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.255.255"])
        let v6 = NEIPv6Settings(addresses: ["fd00:6361:6765:1::2"], networkPrefixLengths: [128])
        func ipv4(_ route: Route) -> NEIPv4Route {
            let mask: UInt32 = route.prefix == 0 ? 0 : UInt32.max << (32 - route.prefix)
            let text = [24, 16, 8, 0].map { String((mask >> $0) & 255) }.joined(separator: ".")
            return NEIPv4Route(destinationAddress: route.address, subnetMask: text)
        }
        func ipv6(_ route: Route) -> NEIPv6Route {
            NEIPv6Route(destinationAddress: route.address, networkPrefixLength: NSNumber(value: route.prefix))
        }
        v4.includedRoutes = plan?.inclusions.filter { !$0.ipv6 }.map(ipv4) ?? []
        v6.includedRoutes = plan?.inclusions.filter { $0.ipv6 }.map(ipv6) ?? []
        v4.excludedRoutes = plan?.exclusions.filter { !$0.ipv6 }.map(ipv4) ?? [.default()]
        v6.excludedRoutes = plan?.exclusions.filter { $0.ipv6 }.map(ipv6) ?? [.default()]
        settings.ipv4Settings = v4
        settings.ipv6Settings = v6
        if let plan, !plan.dns.isEmpty {
            let dns = NEDNSSettings(servers: plan.dns)
            dns.matchDomains = [""]
            dns.matchDomainsNoSearch = true
            settings.dnsSettings = dns
        }
        return settings
    }

    private func activate(_ created: UnsafeMutableRawPointer, token: UnsafeMutableRawPointer?, done: runtime_done?) {
        guard !stopping, !retiring, let json = packet_tunnel_routes(created) else {
            engine_destroy(created); done?(token, -1); return
        }
        defer { free_string(json) }
        let text = String(cString: json)
        guard let data = text.data(using: .utf8), let plan = try? JSONDecoder().decode(Plan.self, from: data) else {
            engine_destroy(created); done?(token, -1); return
        }
        appliedPlan = text
        replace(created)
        do { try startCore() } catch {
            releaseEngine()
            ConnectionLog.record(app: nil, host: "", port: 0, routeKind: .system, status: error.localizedDescription)
            done?(token, -1)
            return
        }
        setTunnelNetworkSettings(Self.settings(plan: plan)) { [self] error in
            lifecycle.async { [self] in
                if error != nil || stopping {
                    retire { [self] in releaseEngine(); done?(token, -1) }
                } else {
                    read()
                    ConnectionLog.record(app: nil, host: "", port: 0, routeKind: .system, status: "Started", statusCode: "systemStarted")
                    done?(token, 0)
                }
            }
        }
    }

    /// Swaps in a new engine; reapplies tunnel routes if bypass CIDRs changed, without disrupting existing connections.
    private func update(_ created: UnsafeMutableRawPointer) {
        let text = packet_tunnel_routes(created).map { json in
            defer { free_string(json) }
            return String(cString: json)
        }
        replace(created)
        guard core != nil, !stopping, let text, text != appliedPlan,
              let plan = try? JSONDecoder().decode(Plan.self, from: Data(text.utf8)) else { return }
        appliedPlan = text
        setTunnelNetworkSettings(Self.settings(plan: plan)) { [self] error in
            guard error != nil else { return }
            lifecycle.async { [self] in
                appliedPlan = nil
                ConnectionLog.record(app: nil, host: "", port: 0, routeKind: .system, status: "Route update failed", statusCode: "routeUpdateFailed")
            }
        }
    }

    private func replace(_ created: UnsafeMutableRawPointer) {
        if let core { packet_update_engine(core, created) }
        if let engine { engine_destroy(engine) }
        engine = created
    }

    private func releaseEngine() {
        if let engine { engine_destroy(engine) }
        engine = nil
    }

    private func startCore() throws {
        guard let engine, exitIndex != 0 else { throw Self.error("Physical egress interface is unavailable") }
        let generation = epoch + 1
        let output = PacketWriter(flow: packetFlow) { [weak self] in
            guard let self else { return }
            lifecycle.async {
                guard self.epoch == generation, self.core != nil else { return }
                self.fail("Failed to inject network packets")
            }
        }
        var error = [UInt8](repeating: 0, count: 2048)
        let handle = error.withUnsafeMutableBufferPointer { buffer in
            packet_start_engine(engine, exitIndex, Unmanaged.passUnretained(output).toOpaque(), { context, bytes, count in
                guard let context, let bytes else { return 0 }
                return Unmanaged<PacketWriter>.fromOpaque(context).takeUnretainedValue().append(bytes, count: count)
            }, buffer.baseAddress, buffer.count)
        }
        guard let handle else {
            let message = String(decoding: error.prefix { $0 != 0 }, as: UTF8.self)
            throw Self.error(message.isEmpty ? "Failed to start VPN" : message)
        }
        writer = output
        core = handle
        boundIndex = exitIndex
        inputDropped = 0
        epoch += 1
        let timer = DispatchSource.makeTimerSource(queue: lifecycle)
        timer.schedule(deadline: .now() + .milliseconds(500), repeating: .milliseconds(500))
        timer.setEventHandler { [weak self] in
            guard let self, let core = self.core, let error = packet_error(core) else { return }
            let message = String(cString: error)
            free_string(error)
            self.fail(message)
        }
        self.timer = timer
        timer.resume()
    }

    private func read() {
        guard core != nil, !stopping, !reading else { return }
        reading = true
        let generation = epoch
        packetFlow.readPackets { [weak self] packets, families in
            guard let self else { return }
            lifecycle.async { [self] in
                self.reading = false
                if generation == self.epoch, let core = self.core, !self.stopping {
                    for (packet, family) in zip(packets, families) {
                        let expected = family.int32Value == AF_INET ? 4 : (family.int32Value == AF_INET6 ? 6 : 0)
                        guard packet.count <= 1500, let first = packet.first, Int(first >> 4) == expected else { continue }
                        let result = packet.withUnsafeBytes {
                            packet_input(core, $0.baseAddress?.assumingMemoryBound(to: UInt8.self), packet.count)
                        }
                        if result == 0 { self.inputDropped += 1 }
                        if result < 0 { self.fail("Failed to process network packets"); return }
                    }
                }
                self.read()
            }
        }
    }

    private func retire(_ completion: @escaping () -> Void) {
        if retiring { retirementWaiters.append(completion); return }
        timer?.cancel()
        timer = nil
        epoch += 1
        let handle = core
        core = nil
        let output = writer
        writer = nil
        output?.close()
        let dropped = inputDropped + (output?.dropped ?? 0)
        if dropped > 0 {
            ConnectionLog.record(app: nil, host: "", port: 0, routeKind: .system,
                                 status: "Network congestion", statusCode: "networkCongestion",
                                 result: "Dropped \(dropped) packets", resultCode: "droppedPackets",
                                 resultParams: ["count": "\(dropped)"])
        }
        guard let handle else { completion(); return }
        retiring = true
        retirementWaiters.append(completion)
        DispatchQueue.global(qos: .userInitiated).async { [self, output] in
            packet_stop(handle)
            // Keep the output context alive until packet_stop returns.
            withExtendedLifetime(output) {}
            lifecycle.async { [self] in
                retiring = false
                let waiters = retirementWaiters
                retirementWaiters.removeAll()
                waiters.forEach { $0() }
            }
        }
    }

    private func restart() {
        guard engine != nil, !stopping else { return }
        do { try startCore(); read() } catch { fail(error.localizedDescription) }
    }

    private func deactivate(token: UnsafeMutableRawPointer?, done: runtime_done?) {
        releaseEngine()
        retire { [self] in
            if stopping { done?(token, 0); return }
            setTunnelNetworkSettings(Self.settings(plan: nil)) { error in done?(token, error == nil ? 0 : -1) }
        }
    }

    private func fail(_ message: String) {
        guard !stopping else { return }
        stopping = true
        cancelTunnelWithError(Self.error(message))
    }
}
