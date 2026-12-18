import Foundation
import NetworkExtension

// The logging XPC Mach service name (including version) is injected into Info.plist at build time.
if let name = (Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any])?["NEMachServiceName"] as? String {
    log_start_listener(name)
}
NEProvider.startSystemExtensionMode()
RunLoop.main.run()
