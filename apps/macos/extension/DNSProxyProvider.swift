import Darwin
import Foundation
import Network
import NetworkExtension

func parseEndpoint(_ endpoint: nw_endpoint_t) -> (String, UInt16)? {
    let port = nw_endpoint_get_port(endpoint)
    switch nw_endpoint_get_type(endpoint) {
    case nw_endpoint_type_host:
        let host = String(cString: nw_endpoint_get_hostname(endpoint))
        return (host, port)
    case nw_endpoint_type_address:
        let addrPtr = nw_endpoint_copy_address_string(endpoint)
        let host = String(cString: addrPtr)
        free(addrPtr)
        return (host, port)
    default:
        return nil
    }
}

@objc(DNSProxyProvider) final class DNSProxyProvider: NEDNSProxyProvider {
    private let lock = NSLock()
    private var relays: [UUID: AnyObject] = [:]

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        ConnectionLog.record(app: nil, host: "", port: 0, routeKind: .dns, status: "DNS log enabled", statusCode: "dnsLogEnabled")
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        lock.lock()
        let active = Array(relays.values)
        relays.removeAll()
        lock.unlock()
        DispatchQueue.main.async {
            active.forEach { ($0 as? DNSRelay)?.stop() }
            completionHandler()
        }
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let id = UUID()
        let app = SourceApp(flow: flow)
        let onStop: () -> Void = { [weak self] in self?.remove(id) }
        let relay: DNSRelay
        if let udp = flow as? NEAppProxyUDPFlow {
            relay = DNSUDPRelay(flow: udp, app: app, onStop: onStop)
        } else if let tcp = flow as? NEAppProxyTCPFlow {
            guard let tcpRelay = DNSTCPRelay(flow: tcp, app: app, onStop: onStop) else {
                ConnectionLog.record(app: app, host: "", port: 0, routeKind: .dns, status: "Invalid target", statusCode: "addressInvalid")
                return false
            }
            relay = tcpRelay
        } else {
            ConnectionLog.record(app: app, host: "", port: 0, routeKind: .dns, status: "Unsupported connection", statusCode: "unsupportedConnection")
            return false
        }
        lock.lock()
        relays[id] = relay
        lock.unlock()
        DispatchQueue.main.async { relay.start() }
        return true
    }

    private func remove(_ id: UUID) {
        lock.lock()
        relays.removeValue(forKey: id)
        lock.unlock()
    }
}

protocol DNSRelay: AnyObject {
    func start()
    func stop()
}

private final class DNSUDPRelay: DNSRelay {
    private let flow: NEAppProxyUDPFlow
    private let app: SourceApp
    private let onStop: () -> Void
    private var connections: [UUID: NWConnection] = [:]
    private var stopped = false

    init(flow: NEAppProxyUDPFlow, app: SourceApp, onStop: @escaping () -> Void) {
        self.flow = flow
        self.app = app
        self.onStop = onStop
    }

    func start() {
        flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            DispatchQueue.main.async {
                guard let self, !self.stopped else { return }
                if error != nil { self.stop() } else { self.read() }
            }
        }
    }

    private func read() {
        flow.__readDatagramsAndFlowEndpoints { [weak self] datagrams, endpoints, error in
            DispatchQueue.main.async {
                guard let self, !self.stopped else { return }
                // An empty datagram batch means the app closed the flow; continuing to read would return immediately in a busy loop.
                guard error == nil, let datagrams, let endpoints, !datagrams.isEmpty else { self.stop(); return }
                for (message, endpoint) in zip(datagrams, endpoints) {
                    self.forward(message, to: endpoint)
                }
                self.read()
            }
        }
    }

    private func forward(_ message: Data, to endpoint: nw_endpoint_t) {
        let question = DNSResponse.question(message) ?? DNSQuestion(name: "", type: nil)
        let name = question.name
        guard let (host, port) = parseEndpoint(endpoint),
              let endpointPort = Network.NWEndpoint.Port(rawValue: port)
        else {
            ConnectionLog.record(app: app, host: name, port: 0, routeKind: .dns,
                                 status: "Invalid target", statusCode: "addressInvalid",
                                 queryType: question.type)
            return
        }
        let id = UUID()
        let connection = NWConnection(host: Network.NWEndpoint.Host(host), port: endpointPort, using: .udp)
        connections[id] = connection
        ConnectionLog.record(app: app, host: name, port: 0, routeKind: .dns,
                             status: "Querying", statusCode: "dnsQuerying",
                             id: id.uuidString, queryType: question.type)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, !self.stopped else { return }
            switch state {
            case .ready:
                connection.send(content: message, completion: .contentProcessed { [weak self] error in
                    guard let self, !self.stopped else { return }
                    if error != nil { self.finish(id, question: question, status: "Forward failed", statusCode: "dnsForwardFailed"); return }
                    connection.receiveMessage { [weak self] response, _, _, error in
                        guard let self, !self.stopped else { return }
                        guard error == nil, let response else {
                            self.finish(id, question: question, status: "Query failed", statusCode: "dnsQueryFailed")
                            return
                        }
                        self.flow.__writeDatagrams([response], sentByFlow: [endpoint]) { [weak self] error in
                            DispatchQueue.main.async {
                                guard let self, !self.stopped else { return }
                                self.finish(id, question: question,
                                            status: error == nil ? "Responded" : "Response failed",
                                            statusCode: error == nil ? "dnsResponded" : "dnsResponseFailed",
                                            result: error == nil ? DNSResponse.parsedResult(response) : nil)
                            }
                        }
                    }
                })
            case .failed:
                self.finish(id, question: question, status: "Forward failed", statusCode: "dnsForwardFailed")
            default:
                break
            }
        }
        connection.start(queue: .main)
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak self] in
            guard let self, self.connections[id] != nil else { return }
            self.finish(id, question: question, status: "Query timed out", statusCode: "dnsTimeout")
        }
    }

    private func finish(_ id: UUID, question: DNSQuestion, status: String, statusCode: String, result: DNSResult? = nil) {
        guard let connection = connections.removeValue(forKey: id) else { return }
        connection.stateUpdateHandler = nil
        connection.cancel()
        ConnectionLog.record(app: app, host: question.name, port: 0, routeKind: .dns,
                             status: status, statusCode: statusCode,
                             result: result?.text, resultCode: result?.code, resultParams: result?.params,
                             id: id.uuidString, queryType: question.type)
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        connections.values.forEach { $0.cancel() }
        connections.removeAll()
        flow.closeReadWithError(nil)
        flow.closeWriteWithError(nil)
        onStop()
    }
}
