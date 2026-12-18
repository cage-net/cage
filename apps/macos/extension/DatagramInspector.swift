import Foundation
import Network
import NetworkExtension

/// Reads initial datagrams after intercepting a UDP flow to identify the application protocol (currently QUIC only) and extract the SNI when the system omits the hostname.
/// Already-read datagrams must be replayed verbatim to the upstream.
final class DatagramInspector: FlowSession {
    typealias Datagram = (data: Data, endpoint: nw_endpoint_t)

    /// `datagrams` holds datagrams already read that must be forwarded; `inspection` is nil if unrecognized; `closed` indicates the app closed early or errored.
    typealias Completion = (_ datagrams: [Datagram], _ inspection: Inspection?, _ closed: Bool) -> Void

    /// Timeout for receiving a complete ClientHello; finishes immediately without waiting if the first datagram is not a QUIC Initial.
    private static let timeout: TimeInterval = 1
    private static let maxDatagrams = 8
    private static let maxBytes = 32 * 1024

    private let queue = DispatchQueue(label: "rs.cage.datagram-inspector")
    private let flow: NEAppProxyUDPFlow
    private var inspector: UnsafeMutableRawPointer? = datagram_inspector_new()
    private var datagrams: [Datagram] = []
    private var bytes = 0
    private var finished = false
    private var completion: Completion?

    init(flow: NEAppProxyUDPFlow, completion: @escaping Completion) {
        self.flow = flow
        self.completion = completion
    }

    deinit {
        release()
    }

    func start() {
        flow.open(withLocalFlowEndpoint: nil) { [self] error in
            queue.async { [self] in
                guard !finished else { return }
                guard error == nil else { finish(nil, closed: true); return }
                readMore()
            }
        }
        queue.asyncAfter(deadline: .now() + Self.timeout) { [self] in
            finish(nil, closed: false)
        }
    }

    func stop() {
        queue.async { [self] in
            guard !finished else { return }
            finished = true
            completion = nil
            release()
            flow.closeReadWithError(nil)
            flow.closeWriteWithError(nil)
        }
    }

    // The following methods all run on `queue`.

    private func readMore() {
        flow.__readDatagramsAndFlowEndpoints { [self] batch, endpoints, error in
            queue.async { [self] in
                guard !finished else { return }
                // An empty datagram batch indicates the app closed the flow.
                guard error == nil, let batch, let endpoints, !batch.isEmpty else { finish(nil, closed: true); return }
                for (data, endpoint) in zip(batch, endpoints) {
                    datagrams.append((data, endpoint))
                    bytes += data.count
                    switch push(data) {
                    case .done(let inspection): finish(inspection, closed: false); return
                    case .unknown: finish(nil, closed: false); return
                    case .incomplete: break
                    }
                }
                if datagrams.count >= Self.maxDatagrams || bytes >= Self.maxBytes {
                    finish(nil, closed: false)
                } else {
                    readMore()
                }
            }
        }
    }

    private func finish(_ inspection: Inspection?, closed: Bool) {
        guard !finished else { return }
        finished = true
        release()
        let completion = completion
        self.completion = nil
        completion?(datagrams, inspection, closed)
    }

    private func release() {
        if let inspector { datagram_inspector_free(inspector) }
        inspector = nil
    }

    private func push(_ data: Data) -> Inspection.Outcome {
        guard let inspector else { return .unknown }
        return data.withUnsafeBytes { input in
            Inspection.call {
                datagram_inspector_push(inspector, input.bindMemory(to: UInt8.self).baseAddress, input.count,
                                                $0, $1, $2, $3)
            }
        }
    }
}
