import AppKit
import Foundation
import Security

/// Outbound traffic from the host app (e.g., updates) must bypass the proxy; connectivity checks are performed by the extension. Verifies callers against the installed app's designated code-signing requirement.
struct HostApplicationBypass {
    static let identifier = "rs.cage.desktop"
    static let shared = HostApplicationBypass(applicationURL: installedApplicationURL())

    private let applicationURL: URL?
    private let requirement: SecRequirement?

    init(applicationURL: URL?) {
        self.applicationURL = applicationURL?.resolvingSymlinksInPath().standardizedFileURL
        var requirement: SecRequirement?
        if let url = self.applicationURL {
            var code: SecStaticCode?
            if SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess,
               let code,
               SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess {
                SecCodeCopyDesignatedRequirement(code, [], &requirement)
            }
        }
        self.requirement = requirement
    }

    func matches(identifier: String, auditToken: Data?) -> Bool {
        guard identifier == Self.identifier, let auditToken, !auditToken.isEmpty else { return false }
        var code: SecCode?
        let attributes = [kSecGuestAttributeAudit: auditToken as CFData] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess,
              let code else { return false }
        return matches(identifier: identifier, code: code)
    }

    /// Validates the running code; the path check also prevents another app with the same bundle ID elsewhere from reusing the bypass.
    func matches(identifier: String, code: SecCode) -> Bool {
        guard identifier == Self.identifier, let applicationURL, let requirement,
              SecCodeCheckValidity(code, [], requirement) == errSecSuccess else { return false }
        var staticCode: SecStaticCode?
        var path: CFURL?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
              let staticCode,
              SecCodeCopyPath(staticCode, [], &path) == errSecSuccess,
              let path else { return false }
        return (path as URL).resolvingSymlinksInPath().standardizedFileURL == applicationURL
    }

    private static func installedApplicationURL() -> URL? {
        // Default install location is /Applications; also check ~/Applications and any other registered install path.
        let candidates = [
            URL(fileURLWithPath: "/Applications/Cage.app", isDirectory: true),
            FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/Cage.app"),
        ].compactMap { $0 }
        if let installed = candidates.first(where: { Bundle(url: $0)?.bundleIdentifier == identifier }) {
            return installed
        }
        return NSWorkspace.shared.urlForApplication(withBundleIdentifier: identifier)
    }
}
