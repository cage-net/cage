import Foundation

/// Application-layer protocol; `rawValue` matches the protocol code returned by the Rust inspector.
enum AppProtocol: UInt8 {
    case tls = 1
    case quic = 2
    case http = 3
    case ssh = 4
    case socks4 = 5
    case socks5 = 6
    case httpConnect = 7
}

/// Protocol inspection result from the connection's initial bytes.
struct Inspection {
    let appProtocol: AppProtocol
    /// Extracted from SNI for TLS/QUIC or the `Host` header for HTTP; nil if unavailable.
    let host: String?

    enum Outcome {
        case done(Inspection), incomplete, unknown
    }

    /// Invokes the Rust inspection FFI; `body` receives output pointers for the protocol code, hostname buffer, buffer capacity, and written hostname length.
    static func call(_ body: (UnsafeMutablePointer<UInt8>, UnsafeMutablePointer<UInt8>, Int, UnsafeMutablePointer<Int>) -> Int32) -> Outcome {
        var code: UInt8 = 0
        var length = 0
        var output = [UInt8](repeating: 0, count: 256)
        let result = output.withUnsafeMutableBufferPointer { buffer in
            body(&code, buffer.baseAddress!, buffer.count, &length)
        }
        switch result {
        case 0: return .incomplete
        case 1:
            guard let appProtocol = AppProtocol(rawValue: code) else { return .unknown }
            let host = length > 0 ? String(bytes: output.prefix(length), encoding: .utf8) : nil
            return .done(Inspection(appProtocol: appProtocol, host: host))
        default: return .unknown
        }
    }
}

extension FlowTarget {
    /// Populates the domain from the inspected hostname and records the application protocol.
    func inspected(_ inspection: Inspection?) -> FlowTarget {
        guard let inspection else { return self }
        var target = self
        if let host = inspection.host {
            target.domain = host
            target.source = inspection.appProtocol == .http ? .http : .sni
        }
        target.appProtocol = inspection.appProtocol
        return target
    }
}
