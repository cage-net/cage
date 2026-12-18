import Foundation
import NetworkExtension

/// Reads initial bytes after intercepting a TCP flow to identify the application protocol and extract the hostname when the system omits the domain.
final class StreamInspector: FlowSession {
    /// `data` holds already-read bytes that must be forwarded verbatim; `inspection` is nil if unrecognized; `closed` indicates the app closed early or errored.
    typealias Completion = (_ data: Data, _ inspection: Inspection?, _ closed: Bool) -> Void

    private static let timeout: TimeInterval = 2
    /// Timeout waiting for the client's first bytes. Server-speaks-first protocols (such as SMTP) send nothing in this window and abandon inspection on timeout.
    private static let firstDataTimeout: TimeInterval = 0.3

    private let flow: NEAppProxyTCPFlow
    private let reader: ClientReader
    private var buffer = Data()
    private var finished = false
    private var completion: Completion?

    init(flow: NEAppProxyTCPFlow, reader: ClientReader, completion: @escaping Completion) {
        self.flow = flow
        self.reader = reader
        self.completion = completion
    }

    func start() {
        flow.open(withLocalFlowEndpoint: nil) { [self] error in
            reader.queue.async { [self] in
                guard !finished else { return }
                guard error == nil else { finish(nil, closed: true); return }
                readMore()
            }
        }
        reader.queue.asyncAfter(deadline: .now() + Self.firstDataTimeout) { [self] in
            if buffer.isEmpty { finish(nil, closed: false) }
        }
        reader.queue.asyncAfter(deadline: .now() + Self.timeout) { [self] in
            finish(nil, closed: false)
        }
    }

    func stop() {
        reader.queue.async { [self] in
            guard !finished else { return }
            finished = true
            completion = nil
            reader.abandon()
            flow.closeReadWithError(nil)
            flow.closeWriteWithError(nil)
        }
    }

    // The following methods all run on `reader.queue`.

    private func readMore() {
        reader.read { [self] data, error in
            guard !finished else { return }
            guard error == nil, let data, !data.isEmpty else { finish(nil, closed: true); return }
            buffer.append(data)
            switch Self.inspect(buffer) {
            case .done(let inspection): finish(inspection, closed: false)
            case .incomplete: readMore()
            case .unknown: finish(nil, closed: false)
            }
        }
    }

    private func finish(_ inspection: Inspection?, closed: Bool) {
        guard !finished else { return }
        finished = true
        reader.abandon()
        let completion = completion
        self.completion = nil
        completion?(buffer, inspection, closed)
    }

    private static func inspect(_ data: Data) -> Inspection.Outcome {
        data.withUnsafeBytes { input in
            Inspection.call {
                inspect_stream(input.bindMemory(to: UInt8.self).baseAddress, input.count, $0, $1, $2, $3)
            }
        }
    }
}
