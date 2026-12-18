import Foundation
import Network
import NetworkExtension

final class DNSTCPRelay: DNSRelay {
    private let flow: NEAppProxyTCPFlow
    private let app: SourceApp
    private let onStop: () -> Void
    private let targetHost: Network.NWEndpoint.Host
    private let targetPort: Network.NWEndpoint.Port
    private var connections: [UUID: NWConnection] = [:]
    private var queryBuffer = Data()
    private var responses: [(Data, DNSQuestion, DNSResult, UUID)] = []
    private var writing = false
    private var stopped = false
    private var clientDone = false

    init?(flow: NEAppProxyTCPFlow, app: SourceApp, onStop: @escaping () -> Void) {
        guard case .hostPort(let host, let port) = flow.remoteFlowEndpoint else { return nil }
        self.flow = flow
        self.app = app
        self.onStop = onStop
        self.targetHost = host
        self.targetPort = port
    }

    func start() {
        flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            DispatchQueue.main.async {
                guard let self, !self.stopped else { return }
                if error != nil { self.stop() } else { self.readClient() }
            }
        }
    }

    private func readClient() {
        flow.readData { [weak self] data, error in
            DispatchQueue.main.async {
                guard let self, !self.stopped else { return }
                guard error == nil else { self.stop(); return }
                guard let data, !data.isEmpty else {
                    self.clientDone = true
                    self.flow.closeReadWithError(nil)
                    self.finishIfDone()
                    return
                }
                self.queryBuffer.append(data)
                while self.queryBuffer.count >= 2 {
                    let length = Int(self.queryBuffer[0]) << 8 | Int(self.queryBuffer[1])
                    guard length > 0 else { self.stop(); return }
                    if self.queryBuffer.count < length + 2 { break }
                    let message = self.queryBuffer.subdata(in: 2..<(length + 2))
                    self.queryBuffer.removeSubrange(0..<(length + 2))
                    self.forward(message, question: DNSResponse.question(message) ?? DNSQuestion(name: "", type: nil))
                }
                self.readClient()
            }
        }
    }

    private func forward(_ message: Data, question: DNSQuestion) {
        let id = UUID()
        let connection = NWConnection(host: targetHost, port: targetPort, using: .udp)
        connections[id] = connection
        ConnectionLog.record(app: app, host: question.name, port: 0, routeKind: .dns,
                             status: "Querying", statusCode: "dnsQuerying",
                             id: id.uuidString, queryType: question.type)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, !self.stopped else { return }
            switch state {
            case .ready:
                connection.send(content: message, completion: .contentProcessed { [weak self] error in
                    guard let self, !self.stopped else { return }
                    if error != nil { self.finish(id, question: question, response: nil); return }
                    connection.receiveMessage { [weak self] response, _, _, error in
                        guard let self, !self.stopped else { return }
                        self.finish(id, question: question, response: error == nil ? response : nil)
                    }
                })
            case .failed:
                self.finish(id, question: question, response: nil)
            default:
                break
            }
        }
        connection.start(queue: .main)
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak self] in
            guard let self, self.connections[id] != nil else { return }
            self.finish(id, question: question, response: nil)
        }
    }

    private func finish(_ id: UUID, question: DNSQuestion, response: Data?) {
        guard let connection = connections.removeValue(forKey: id) else { return }
        connection.stateUpdateHandler = nil
        connection.cancel()
        if let response, response.count <= 65535 {
            let length = UInt16(response.count)
            var framed = Data([UInt8(length >> 8), UInt8(length & 0xff)])
            framed.append(response)
            responses.append((framed, question, DNSResponse.parsedResult(response), id))
            writeNext()
        } else {
            ConnectionLog.record(app: app, host: question.name, port: 0, routeKind: .dns,
                                 status: "Query failed", statusCode: "dnsQueryFailed",
                                 id: id.uuidString, queryType: question.type)
            finishIfDone()
        }
    }

    private func writeNext() {
        guard !writing, !responses.isEmpty else { return }
        writing = true
        let (response, question, result, id) = responses.removeFirst()
        flow.write(response) { [weak self] error in
            DispatchQueue.main.async {
                guard let self, !self.stopped else { return }
                self.writing = false
                if error != nil { self.stop(); return }
                let truncated = response.count >= 6 && (response[4] & 0x02) != 0
                ConnectionLog.record(app: self.app, host: question.name, port: 0, routeKind: .dns,
                                     status: truncated ? "Truncated" : "Responded",
                                     statusCode: truncated ? "dnsTruncated" : "dnsResponded",
                                     result: result.text, resultCode: result.code, resultParams: result.params,
                                     id: id.uuidString, queryType: question.type)
                self.writeNext()
                self.finishIfDone()
            }
        }
    }

    private func finishIfDone() {
        if clientDone && connections.isEmpty && responses.isEmpty && !writing { stop() }
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        connections.values.forEach { $0.cancel() }
        connections.removeAll()
        if !clientDone { flow.closeReadWithError(nil) }
        flow.closeWriteWithError(nil)
        onStop()
    }
}
