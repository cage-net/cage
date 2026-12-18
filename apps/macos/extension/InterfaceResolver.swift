import Darwin
import Foundation
import Network

/// Egress interface choice for direct connections.
enum ExitInterface {
    /// Physical interface (associated value is interface index): direct connections must bind to it to avoid looping back through local TUN.
    case bound(UInt32)
    /// Virtual interface (e.g., TUN): cannot be bound directly; follows system routing, matching pass-through behavior.
    case system
}

/// Original egress interface of an application flow.
struct FlowInterface {
    let name: String
    /// Matches the `interface_type` parameter of `engine_decide_with_rule`.
    let type: UInt8
    /// Direct egress target; nil if unresolved.
    let exit: ExitInterface?
}

/// Resolves a flow's `nw_interface_t` into a `FlowInterface`.
final class InterfaceResolver {
    /// Apple peer-to-peer interfaces keep their original socket, interface, and IPv6 scope and are handled by the system.
    static func bypassesSystemInterface(_ interface: nw_interface_t?) -> Bool {
        guard let interface else { return false }
        switch String(cString: nw_interface_get_name(interface)) {
        case "awdl0", "llw0": return true
        default: return false
        }
    }

    private let queue = DispatchQueue(label: "rs.cage.interfaces")
    private let monitor = NWPathMonitor()
    private let lock = NSLock()
    private var indices: [String: UInt32] = [:]

    init() {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let latest = Dictionary(path.availableInterfaces.map { ($0.name, UInt32($0.index)) },
                                    uniquingKeysWith: { first, _ in first })
            self.lock.lock()
            self.indices = latest
            self.lock.unlock()
        }
        monitor.start(queue: queue)
    }

    deinit {
        monitor.cancel()
    }

    func resolve(_ interface: nw_interface_t?) -> FlowInterface? {
        guard let interface else { return nil }
        let name = String(cString: nw_interface_get_name(interface))
        let kind = nw_interface_get_type(interface)
        let type: UInt8
        switch kind {
        case nw_interface_type_wifi: type = 1
        case nw_interface_type_wired: type = 2
        case nw_interface_type_cellular: type = 3
        case nw_interface_type_other: type = 4
        default: type = 0
        }
        return FlowInterface(name: name, type: type,
                             exit: kind == nw_interface_type_other ? .system : index(of: name).map(ExitInterface.bound))
    }

    private func index(of name: String) -> UInt32? {
        lock.lock()
        let cached = indices[name]
        lock.unlock()
        if let cached { return cached }
        // Fall back to direct lookup by name if the path monitor has not seen the interface yet (e.g., newly attached).
        let index = if_nametoindex(name)
        return index == 0 ? nil : index
    }
}
