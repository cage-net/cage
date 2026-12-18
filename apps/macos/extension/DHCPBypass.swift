import Network
import NetworkExtension

enum DHCPBypass {
    static func networkRules() -> [NENetworkRule] {
        // DHCP must use the original socket to preserve source port, broadcast, and interface binding.
        // Transparent proxy exclusion rules do not support local port filters, so exclude DHCP UDP ports per address family.
        [("0.0.0.0", [UInt16(67), 68]), ("::", [UInt16(546), 547])].flatMap { address, ports in
            ports.map { port in
                NENetworkRule(remoteNetworkEndpoint: .hostPort(host: .init(address), port: .init(rawValue: port)!),
                              remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0,
                              protocol: .UDP, direction: .outbound)
            }
        }
    }
}
