import Foundation
import Network
import NetworkExtension

protocol FlowSession: AnyObject {
    func stop()
}

protocol TCPFlow: AnyObject {
    func open(withLocalFlowEndpoint endpoint: Network.NWEndpoint?, completionHandler: @escaping (Error?) -> Void)
    func readData(completionHandler: @escaping (Data?, Error?) -> Void)
    func write(_ data: Data, withCompletionHandler completionHandler: @escaping @Sendable (Error?) -> Void)
    func closeReadWithError(_ error: Error?)
    func closeWriteWithError(_ error: Error?)
}

extension NEAppProxyTCPFlow: TCPFlow {}

private func relay(_ context: UnsafeMutableRawPointer?) -> TCPRelay {
    Unmanaged<TCPRelay>.fromOpaque(context!).takeUnretainedValue()
}

/// Bridges an application TCP flow and a Rust session: Rust handles upstream dialing, handshakes, and relaying; this class only reads and writes the flow.
/// Both Swift and Rust callbacks hop onto `queue` before accessing session state.
final class TCPRelay: FlowSession, @unchecked Sendable {
    private let queue = DispatchQueue(label: "rs.cage.tcp-relay")
    private let flow: any TCPFlow
    private let reader: ClientReader
    private let directExit: ExitInterface?
    private let initialData: Data
    private var flowOpened: Bool
    private let onEvent: ((code: String, text: String)) -> Void
    private let onStop: () -> Void
    private var session: UnsafeMutableRawPointer?
    private var retainedSelf: Unmanaged<TCPRelay>?
    private var clientDone = false
    private var serverDone = false
    private var finished = false
    /// Upstream has sent EOF; close the flow's write side once buffered downlink data finishes writing.
    private var upstreamEnded = false
    /// Pending downlink chunks for the app flow; chunks arriving while a write is in flight are coalesced.
    private var pending: [Data] = []
    /// Uplink buffers handed to the Rust session without copying; the most recent buffer must stay alive until the next write completion, while older ones are released on ack.
    private var written: [NSData] = []
    private var writing = false
    /// Pending close reason after a clean session end while draining remaining downlink writes.
    private var closing: UInt8?

    /// `initialData` holds bytes already read from the app and not yet sent upstream; `flowOpened` indicates the app flow is already open.
    init(flow: any TCPFlow, reader: ClientReader, directExit: ExitInterface?,
          initialData: Data? = nil, flowOpened: Bool = false,
          onEvent: @escaping ((code: String, text: String)) -> Void, onStop: @escaping () -> Void) {
        self.flow = flow
        self.reader = reader
        self.directExit = directExit
        self.initialData = initialData ?? Data()
        self.flowOpened = flowOpened
        self.onEvent = onEvent
        self.onStop = onStop
    }

    /// Starts connecting upstream. Returns `false` if session creation failed, in which case no callbacks will fire.
    func start(connection: UnsafeMutableRawPointer) -> Bool {
        var interface: UInt32 = 0
        if case .bound(let index)? = directExit { interface = index }
        let retained = Unmanaged.passRetained(self)
        let callbacks = SessionCallbacks(
            context: retained.toOpaque(),
            on_connected: { relay($0).connected() },
            on_data: { context, bytes, length, capacity in
                let relay = relay(context)
                // Take ownership of the Rust buffer and return it on deallocation.
                let data = Data(bytesNoCopy: bytes!, count: length, deallocator: .custom { pointer, _ in
                    session_buffer_free(pointer.assumingMemoryBound(to: UInt8.self), capacity)
                })
                relay.queue.async { relay.received(data) }
            },
            on_eof: { relay($0).serverEnded() },
            on_write_done: { relay($0).writeCompleted() },
            on_closed: { context, reason in relay(context).closed(reason: reason) })
        // Assign the session handle on `queue` so callbacks dispatched to `queue` always observe it.
        return queue.sync {
            let handle = initialData.withUnsafeBytes { initial in
                connection_open_tcp(
                    connection, interface,
                    initial.bindMemory(to: UInt8.self).baseAddress, initial.count, callbacks
                )
            }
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

    private var isDirect: Bool {
        directExit != nil
    }

    // The following methods run on `queue`; callback threads hop here via `queue.async`.

    private func cancel() {
        if let closing { finish(reason: closing); return }
        if let session, !finished { session_cancel(session) }
    }

    private func connected() {
        queue.async { [self] in
            guard !finished else { return }
            guard !flowOpened else { begin(); return }
            flow.open(withLocalFlowEndpoint: nil) { [self] error in
                queue.async { [self] in
                    guard !finished else { return }
                    guard error == nil else { onEvent(("appOpenFailed", "App open failed")); cancel(); return }
                    flowOpened = true
                    begin()
                }
            }
        }
    }

    /// App flow is open: tell Rust to begin forwarding and start reading from the app.
    private func begin() {
        onEvent(isDirect ? ("directConnected", "Direct connected") : ("proxyConnected", "Proxy connected"))
        session_start(session)
        readClient()
    }

    private func readClient() {
        reader.read { [self] data, error in
            queue.async { [self] in
                guard !finished else { return }
                guard error == nil else { cancel(); return }
                guard let data, !data.isEmpty else {
                    clientDone = true
                    flow.closeReadWithError(nil)
                    session_close_write(session)
                    return
                }
                // Read the next chunk after the session signals writeCompleted. NSData's byte pointer remains stable for its lifetime.
                let buffer = data as NSData
                written.append(buffer)
                session_write(session, buffer.bytes.assumingMemoryBound(to: UInt8.self), buffer.length)
            }
        }
    }

    private func writeCompleted() {
        queue.async { [self] in
            guard !finished else { return }
            // This acknowledgment confirms that previous chunks have been written.
            if written.count > 1 { written.removeFirst(written.count - 1) }
            readClient()
        }
    }

    private func received(_ data: Data) {
        guard !finished else { return }
        pending.append(data)
        writeToApp()
    }

    /// Keeps at most one flow write in flight; acknowledges written byte count on completion so Rust resumes reading.
    private func writeToApp() {
        guard !writing else { return }
        guard !pending.isEmpty else {
            if upstreamEnded, !serverDone {
                serverDone = true
                flow.closeWriteWithError(nil)
            }
            if let closing { finish(reason: closing) }
            return
        }
        let data: Data
        if pending.count == 1 {
            data = pending[0]
        } else {
            var joined = Data(capacity: pending.reduce(0) { $0 + $1.count })
            for part in pending { joined.append(part) }
            data = joined
        }
        pending.removeAll()
        writing = true
        flow.write(data) { [weak self] error in
            self?.queue.async { [weak self] in
                guard let self, !finished else { return }
                writing = false
                guard error == nil else { cancel(); return }
                session_ack(session, data.count)
                writeToApp()
            }
        }
    }

    private func serverEnded() {
        queue.async { [self] in
            guard !finished else { return }
            upstreamEnded = true
            writeToApp()
        }
    }

    private func closed(reason: UInt8) {
        queue.async { [self] in
            guard !finished else { return }
            // On a clean close, finish writing any already-received downlink data first.
            if reason == 0, writing || !pending.isEmpty {
                closing = reason
                return
            }
            finish(reason: reason)
        }
    }

    private func finish(reason: UInt8) {
        finished = true
        reader.stop()
        pending.removeAll()
        switch reason {
        case 1: onEvent(("timeout", "Timed out"))
        case 2: onEvent(isDirect ? ("serverDisconnected", "Server disconnected") : ("proxyDisconnected", "Proxy disconnected"))
        case 3: onEvent(("proxyRefused", "Proxy refused"))
        case 4: onEvent(("addressInvalid", "Invalid target"))
        default: break
        }
        if !clientDone { flow.closeReadWithError(nil) }
        if !serverDone { flow.closeWriteWithError(nil) }
        session_release(session)
        session = nil
        written.removeAll()
        retainedSelf?.release()
        retainedSelf = nil
        onEvent(("closed", "Closed"))
        onStop()
    }
}
