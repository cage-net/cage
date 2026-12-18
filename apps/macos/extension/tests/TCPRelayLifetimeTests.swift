import Foundation
import Network

private final class PendingTCPFlow: TCPFlow {
    let readStarted = DispatchSemaphore(value: 0)
    let writeStarted = DispatchSemaphore(value: 0)
    var pendingRead: ClientReader.Completion?
    var pendingWrite: (@Sendable (Error?) -> Void)?

    func open(withLocalFlowEndpoint endpoint: NWEndpoint?, completionHandler: @escaping (Error?) -> Void) {
        completionHandler(nil)
    }

    func readData(completionHandler: @escaping (Data?, Error?) -> Void) {
        precondition(pendingRead == nil)
        pendingRead = completionHandler
        readStarted.signal()
    }

    func write(_ data: Data, withCompletionHandler completionHandler: @escaping @Sendable (Error?) -> Void) {
        pendingWrite = completionHandler
        writeStarted.signal()
    }

    // Simulates the OS retaining completion callbacks even after closing the flow.
    func closeReadWithError(_ error: Error?) {}
    func closeWriteWithError(_ error: Error?) {}
}

// Controls Rust-side connect and close callbacks from the test using the real bridging header callback types.
private var sessionCallbacks: SessionCallbacks?

func connection_open_tcp(_ connection: UnsafeMutableRawPointer?, _ interface: UInt32,
                         _ initial: UnsafePointer<UInt8>?, _ length: Int,
                         _ callbacks: SessionCallbacks) -> UnsafeMutableRawPointer? {
    sessionCallbacks = callbacks
    return connection
}

func session_start(_ handle: UnsafeRawPointer?) {}
func session_release(_ handle: UnsafeRawPointer?) {}
func session_buffer_free(_ buffer: UnsafeMutablePointer<UInt8>?, _ capacity: Int) {
    buffer?.deallocate()
}
func session_cancel(_ handle: UnsafeRawPointer?) { preconditionFailure("session already closed") }
func session_close_write(_ handle: UnsafeRawPointer?) { preconditionFailure("session already closed") }
func session_ack(_ handle: UnsafeRawPointer?, _ length: Int) { preconditionFailure("session already closed") }
func session_write(_ handle: UnsafeRawPointer?, _ bytes: UnsafePointer<UInt8>?, _ length: Int) {
    preconditionFailure("session already closed")
}

@main
struct TCPRelayLifetimeTests {
    static func main() {
        verifyRelease(reason: 0, pendingWrite: false)
        verifyRelease(reason: 6, pendingWrite: true)
        print("PASS: TCPRelay and ClientReader released before pending flow callbacks")
    }

    private static func verifyRelease(reason: UInt8, pendingWrite: Bool) {
        let flow = PendingTCPFlow()
        let stopped = DispatchSemaphore(value: 0)
        weak var observedRelay: TCPRelay?
        weak var observedReader: ClientReader?
        do {
            let reader = ClientReader(flow: flow)
            let relay = TCPRelay(flow: flow, reader: reader, directExit: nil, flowOpened: true,
                                 onEvent: { _ in }, onStop: { stopped.signal() })
            observedRelay = relay
            observedReader = reader
            let handle = Unmanaged.passUnretained(flow).toOpaque()
            precondition(relay.start(connection: handle))
        }

        let callbacks = sessionCallbacks!
        sessionCallbacks = nil
        callbacks.on_connected(callbacks.context)
        precondition(flow.readStarted.wait(timeout: .now() + 2) == .success)
        if pendingWrite {
            let bytes = UnsafeMutablePointer<UInt8>.allocate(capacity: 32)
            bytes.initialize(repeating: 0, count: 32)
            callbacks.on_data(callbacks.context, bytes, 32, 32)
            precondition(flow.writeStarted.wait(timeout: .now() + 2) == .success)
        }
        callbacks.on_closed(callbacks.context, reason)
        precondition(stopped.wait(timeout: .now() + 2) == .success)

        let deadline = DispatchTime.now() + .seconds(2)
        while (observedRelay != nil || observedReader != nil) && DispatchTime.now() < deadline {
            Thread.sleep(forTimeInterval: 0.001)
        }
        precondition(observedRelay == nil, "pending flow callback still retains TCPRelay")
        precondition(observedReader == nil, "pending read callback still retains ClientReader")

        precondition(flow.pendingRead != nil)
        precondition((flow.pendingWrite != nil) == pendingWrite)
        flow.pendingRead?(Data([1]), nil)
        flow.pendingWrite?(nil)
    }
}
