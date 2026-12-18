import Darwin
import Foundation
import Network
import NetworkExtension

private func relay(_ context: UnsafeMutableRawPointer?) -> UDPRelay {
    Unmanaged<UDPRelay>.fromOpaque(context!).takeUnretainedValue()
}

/// Bridges an application UDP flow and a Rust session: Rust handles upstream sessions and protocols; this class only reads and writes the flow.
/// UDP tolerates packet loss: reads from the app do not back-pressure on upstream, and downlink datagrams are dropped when the outbox is full.
///
/// For extension-managed direct flows, binds to the `interface` index (0 = unbound).
/// Non-nil `initial` indicates the app flow is already open and initial datagrams were read (see `DatagramInspector`) and must be forwarded once upstream is ready.
final class UDPRelay: FlowSession {
    /// Maximum number of queued downlink datagrams awaiting write to the app.
    private static let maxOutbox = 512

    private let queue = DispatchQueue(label: "rs.cage.udp-relay")
    private let flow: NEAppProxyUDPFlow
    private let interface: UInt32
    private let isDirect: Bool
    private var initial: [DatagramInspector.Datagram]?
    private let onEvent: ((code: String, text: String)) -> Void
    private let onStop: () -> Void
    private var session: UnsafeMutableRawPointer?
    private var retainedSelf: Unmanaged<UDPRelay>?
    private var opened = false
    private var finished = false
    private var outbox: [(data: Data, endpoint: nw_endpoint_t)] = []
    private var writing = false
    /// Cached endpoint for the most recent source address to avoid rebuilding it on every datagram.
    private var lastSource: (host: String, port: UInt16, endpoint: nw_endpoint_t)?

    init(flow: NEAppProxyUDPFlow, interface: UInt32 = 0, isDirect: Bool, initial: [DatagramInspector.Datagram]? = nil,
         onEvent: @escaping ((code: String, text: String)) -> Void, onStop: @escaping () -> Void) {
        self.flow = flow
        self.interface = interface
        self.isDirect = isDirect
        self.initial = initial
        self.onEvent = onEvent
        self.onStop = onStop
    }

    /// Starts establishing the upstream session. Returns `false` if session creation failed, in which case no callbacks will fire.
    func start(connection: UnsafeMutableRawPointer) -> Bool {
        let retained = Unmanaged.passRetained(self)
        let callbacks = UdpCallbacks(
            context: retained.toOpaque(),
            on_ready: { relay($0).ready() },
            on_datagram: { context, host, hostLength, port, bytes, length in
                let relay = relay(context)
                let source = String(decoding: UnsafeBufferPointer(start: host, count: hostLength), as: UTF8.self)
                let data = Data(bytes: bytes!, count: length)
                relay.queue.async { relay.received(data, from: source, port: port) }
            },
            on_closed: { context, reason in relay(context).closed(reason: reason) })
        // Assign the session handle on `queue` so callbacks dispatched to `queue` always observe it.
        return queue.sync {
            let handle = connection_open_udp(connection, interface, callbacks)
            guard let handle else {
                retained.release()
                return false
            }
            session = handle
            retainedSelf = retained
            return true
        }
    }

    func stop() {
        queue.async { [self] in cancel() }
    }

    // The following methods run on `queue`; callback threads hop here via `queue.async`.

    private func cancel() {
        if let session, !finished { udp_cancel(session) }
    }

    private func ready() {
        queue.async { [self] in
            guard !finished else { return }
            if let pending = initial {
                initial = nil
                opened = true
                onEvent(("udpEstablished", "UDP established"))
                for datagram in pending { forward(datagram.data, to: datagram.endpoint) }
                read()
                return
            }
            flow.open(withLocalFlowEndpoint: nil) { [self] error in
                queue.async { [self] in
                    guard !finished else { return }
                    guard error == nil else { onEvent(("appOpenFailed", "App open failed")); cancel(); return }
                    opened = true
                    onEvent(("udpEstablished", "UDP established"))
                    read()
                }
            }
        }
    }

    private func read() {
        flow.__readDatagramsAndFlowEndpoints { [self] datagrams, endpoints, error in
            queue.async { [self] in
                guard !finished else { return }
                // An empty datagram batch means the app closed the flow; continuing to read would return immediately in a busy loop.
                guard error == nil, let datagrams, let endpoints, !datagrams.isEmpty else { cancel(); return }
                for (datagram, endpoint) in zip(datagrams, endpoints) { forward(datagram, to: endpoint) }
                read()
            }
        }
    }

    /// Forwards a datagram from the app to the upstream session.
    private func forward(_ datagram: Data, to endpoint: nw_endpoint_t) {
        guard let (host, port) = parseEndpoint(endpoint) else { return }
        let host8 = Array(host.utf8)
        datagram.withUnsafeBytes { bytes in
            _ = udp_send(session, host8, host8.count, port,
                                 bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
    }

    private func received(_ data: Data, from host: String, port: UInt16) {
        guard opened, !finished, outbox.count < Self.maxOutbox else { return }
        let endpoint: nw_endpoint_t
        if let lastSource, lastSource.host == host, lastSource.port == port {
            endpoint = lastSource.endpoint
        } else {
            endpoint = Self.endpoint(host: host, port: port)
            lastSource = (host, port, endpoint)
        }
        outbox.append((data, endpoint))
        flush()
    }

    /// Keeps at most one write batch in flight, queuing datagrams that arrive in the meantime.
    private func flush() {
        guard !writing, !outbox.isEmpty else { return }
        writing = true
        let batch = outbox
        outbox.removeAll()
        flow.__writeDatagrams(batch.map(\.data), sentByFlow: batch.map(\.endpoint)) { [self] error in
            queue.async { [self] in
                guard !finished else { return }
                writing = false
                if error != nil { cancel(); return }
                flush()
            }
        }
    }

    private static func endpoint(host: String, port: UInt16) -> nw_endpoint_t {
        var v4 = sockaddr_in()
        if inet_pton(AF_INET, host, &v4.sin_addr) == 1 {
            v4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            v4.sin_family = sa_family_t(AF_INET)
            v4.sin_port = port.bigEndian
            return withUnsafePointer(to: &v4) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { nw_endpoint_create_address($0) }
            }
        }
        var v6 = sockaddr_in6()
        if inet_pton(AF_INET6, host, &v6.sin6_addr) == 1 {
            v6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            v6.sin6_family = sa_family_t(AF_INET6)
            v6.sin6_port = port.bigEndian
            return withUnsafePointer(to: &v6) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { nw_endpoint_create_address($0) }
            }
        }
        return nw_endpoint_create_host(host, String(port))
    }

    private func closed(reason: UInt8) {
        queue.async { [self] in
            guard !finished else { return }
            finished = true
            switch reason {
            case 1: onEvent(("timeout", "Timed out"))
            case 2: onEvent(isDirect ? ("serverDisconnected", "Server disconnected") : ("proxyDisconnected", "Proxy disconnected"))
            case 3: onEvent(("proxyRefused", "Proxy refused"))
            case 4: onEvent(("addressInvalid", "Invalid target"))
            case 7: onEvent(("proxyUdpUnsupported", "UDP unsupported"))
            default: break
            }
            flow.closeReadWithError(nil)
            flow.closeWriteWithError(nil)
            udp_release(session)
            session = nil
            retainedSelf?.release()
            retainedSelf = nil
            outbox.removeAll()
            onEvent(("udpClosed", "UDP closed"))
            onStop()
        }
    }
}
