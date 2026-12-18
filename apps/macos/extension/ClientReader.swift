import Foundation

/// Serializes reads from an application connection. Because `flow.readData` cannot be canceled,
/// an in-flight read abandoned during sniffing is buffered for the next reader, avoiding data loss or concurrent reads.
final class ClientReader {
    typealias Completion = (Data?, Error?) -> Void

    let queue = DispatchQueue(label: "rs.cage.client-reader")
    private let flow: any TCPFlow
    private var stopped = false
    private var outstanding = false
    private var waiter: Completion?
    private var early: (Data?, Error?)?

    init(flow: any TCPFlow) {
        self.flow = flow
    }

    /// Only one reader is allowed at a time; `completion` is invoked on `queue`.
    func read(_ completion: @escaping Completion) {
        queue.async { [self] in
            guard !stopped else { return }
            if let early {
                self.early = nil
                completion(early.0, early.1)
                return
            }
            waiter = completion
            guard !outstanding else { return }
            outstanding = true
            flow.readData { [weak self] data, error in
                self?.queue.async { [weak self] in
                    guard let self, !stopped else { return }
                    outstanding = false
                    if let waiter {
                        self.waiter = nil
                        waiter(data, error)
                    } else {
                        early = (data, error)
                    }
                }
            }
        }
    }

    /// Abandons the current pending wait. Must be called on `queue`.
    func abandon() {
        waiter = nil
    }

    /// Marks the connection as ended, releases any waiter and buffered data, and ignores subsequent read completions.
    func stop() {
        queue.async { [self] in
            stopped = true
            waiter = nil
            early = nil
        }
    }
}
