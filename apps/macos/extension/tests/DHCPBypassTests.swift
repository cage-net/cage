import Network
import NetworkExtension

@main
struct DHCPBypassTests {
    static func main() {
        let rules = DHCPBypass.networkRules()
        let expected: [(String, UInt16)] = [("0.0.0.0", 67), ("0.0.0.0", 68), ("::", 546), ("::", 547)]
        assert(rules.count == expected.count)
        for (rule, (address, port)) in zip(rules, expected) {
            guard case .hostPort(let host, let remotePort) = rule.matchRemoteHostOrNetworkEndpoint else {
                fatalError("DHCP exclusion rule is missing a remote host/port endpoint")
            }
            assert(host == NWEndpoint.Host(address))
            assert(remotePort.rawValue == port)
            assert(rule.matchRemotePrefix == 0)
            assert(rule.matchLocalNetworkEndpoint == nil)
            assert(rule.matchProtocol == .UDP)
            assert(rule.matchDirection == .outbound)
        }
        print("DHCP network rule tests passed")
    }
}
