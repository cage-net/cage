import Foundation
import Security

@main
struct HostApplicationBypassTests {
    static func code(_ process: Process) throws -> SecCode {
        var result: SecCode?
        let attributes = [kSecGuestAttributePid: NSNumber(value: process.processIdentifier)] as CFDictionary
        precondition(SecCodeCopyGuestWithAttributes(nil, attributes, [], &result) == errSecSuccess)
        return result!
    }

    static func start(_ url: URL) throws -> Process {
        let process = Process()
        process.executableURL = url
        try process.run()
        return process
    }

    static func main() throws {
        let trustedURL = URL(fileURLWithPath: CommandLine.arguments[1])
        let impostorURL = URL(fileURLWithPath: CommandLine.arguments[2])
        let trusted = try start(trustedURL)
        let impostor = try start(impostorURL)
        defer {
            if trusted.isRunning { trusted.terminate(); trusted.waitUntilExit() }
            if impostor.isRunning { impostor.terminate(); impostor.waitUntilExit() }
        }
        let bypass = HostApplicationBypass(applicationURL: trustedURL)
        let trustedCode = try code(trusted)
        let impostorCode = try code(impostor)
        let identifier = HostApplicationBypass.identifier
        precondition(bypass.matches(identifier: identifier, code: trustedCode), "legitimately signed code should be bypassed")
        precondition(!bypass.matches(identifier: identifier, code: impostorCode), "other code with the same identifier must not be bypassed")
        precondition(!bypass.matches(identifier: "other", code: trustedCode), "other applications must not be bypassed")
        precondition(!bypass.matches(identifier: identifier, auditToken: nil), "missing audit token must not be bypassed")
        precondition(!bypass.matches(identifier: identifier, auditToken: Data([0])), "invalid audit token must not be bypassed")
        precondition(!HostApplicationBypass(applicationURL: nil).matches(identifier: identifier, code: trustedCode))

        // When the binary at the same path is replaced by one with the same identifier but a different signature, existing trust must not transfer.
        trusted.terminate()
        trusted.waitUntilExit()
        try FileManager.default.removeItem(at: trustedURL)
        try FileManager.default.copyItem(at: impostorURL, to: trustedURL)
        let replacement = try start(trustedURL)
        defer { replacement.terminate(); replacement.waitUntilExit() }
        let replacementCode = try code(replacement)
        precondition(!bypass.matches(identifier: identifier, code: replacementCode), "matching path alone does not make code trusted")
        print("PASS: trusted host, impostor identifier, replacement signature, and missing/invalid audit token")
    }
}
