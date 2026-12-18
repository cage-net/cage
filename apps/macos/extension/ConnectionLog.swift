import Foundation
import NetworkExtension
import Security

struct SourceApp {
    /// Owning application name and bundle path for display; falls back to the originating process when no owner is identified.
    let name: String
    /// Signing identifier of the originating process, used for rule matching.
    let identifier: String
    let path: String
    let processName: String
    let executablePath: String
    /// Executable paths of ancestor processes, ordered from nearest to farthest.
    let ancestors: [String]
    /// Bundle identifier of the owning application; empty if unidentified.
    let ownerIdentifier: String

    /// Application identifier for display and statistics, preferring the owning application.
    var displayIdentifier: String { ownerIdentifier.isEmpty ? identifier : ownerIdentifier }

    private struct Owner {
        let name: String
        let identifier: String
        let path: String
    }

    private static let cacheLock = NSLock()
    private static var cache: [Data: SourceApp] = [:]
    private static var owners: [String: Owner] = [:]

    init(flow: NEAppProxyFlow) {
        let metaIdentifier = flow.metaData.sourceAppSigningIdentifier
        guard let tokenData = flow.metaData.sourceAppAuditToken, !tokenData.isEmpty else {
            self.identifier = metaIdentifier.isEmpty ? "unknown" : metaIdentifier
            self.name = metaIdentifier
            self.path = ""
            self.processName = metaIdentifier.isEmpty ? "" : metaIdentifier
            self.executablePath = ""
            self.ancestors = []
            self.ownerIdentifier = ""
            return
        }

        SourceApp.cacheLock.lock()
        if let cached = SourceApp.cache[tokenData] {
            SourceApp.cacheLock.unlock()
            self = cached
            return
        }
        SourceApp.cacheLock.unlock()

        var resolvedName: String?
        var resolvedIdentifier: String = metaIdentifier
        var resolvedPath: String = ""
        var resolvedProcessName: String?
        var resolvedExecutablePath: String = ""
        let pid: pid_t = tokenData.withUnsafeBytes { bytes in
            audit_token_source_pid(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }

        // 1. Primary: Use Security.framework with the audit token to avoid PID recycling race conditions
        let attributes: [CFString: Any] = [
            kSecGuestAttributeAudit: tokenData as CFData
        ]
        var secCode: SecCode?
        if SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &secCode) == errSecSuccess,
           let code = secCode {
            var staticCode: SecStaticCode?
            if SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
               let sCode = staticCode {
                var urlRef: CFURL?
                if SecCodeCopyPath(sCode, SecCSFlags(), &urlRef) == errSecSuccess,
                   let url = urlRef as URL? {
                    resolvedPath = url.path
                }

                var signingInfoCF: CFDictionary?
                if SecCodeCopySigningInformation(sCode, SecCSFlags(), &signingInfoCF) == errSecSuccess,
                   let info = signingInfoCF as? [String: Any] {
                    if let ident = info[kSecCodeInfoIdentifier as String] as? String, !ident.isEmpty {
                        resolvedIdentifier = ident
                    }
                    if let plist = info[kSecCodeInfoPList as String] as? [String: Any] {
                        resolvedName = (plist["CFBundleDisplayName"] as? String)
                            ?? (plist["CFBundleName"] as? String)
                        if let exec = plist["CFBundleExecutable"] as? String, !exec.isEmpty {
                            resolvedProcessName = exec
                        }
                    }
                    if let mainExecURL = (info[kSecCodeInfoMainExecutable as String] as? URL)
                           ?? (info[kSecCodeInfoMainExecutable as String] as? NSURL as URL?) {
                        resolvedExecutablePath = mainExecURL.path
                        if resolvedProcessName == nil { resolvedProcessName = mainExecURL.lastPathComponent }
                    }
                }
            }
        }

        // 2. If name wasn't in plist but we have a bundle/file path from SecCodeCopyPath
        if !resolvedPath.isEmpty {
            let url = URL(fileURLWithPath: resolvedPath)
            if resolvedPath.hasSuffix(".app") {
                let bundle = Bundle(url: url)
                if resolvedName == nil {
                    resolvedName = (bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
                        ?? (bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String)
                        ?? url.deletingPathExtension().lastPathComponent
                }
                if resolvedProcessName == nil {
                    resolvedProcessName = (bundle?.object(forInfoDictionaryKey: "CFBundleExecutable") as? String)
                        ?? url.deletingPathExtension().lastPathComponent
                }
            } else {
                if resolvedName == nil {
                    resolvedName = url.lastPathComponent
                }
                if resolvedProcessName == nil {
                    resolvedProcessName = url.lastPathComponent
                }
            }
        }

        // 3. Fallback: If SecCode failed (e.g. unsigned ad-hoc binary or transient lookup error)
        if resolvedName == nil || resolvedPath.isEmpty || resolvedProcessName == nil || resolvedExecutablePath.isEmpty {
            if pid > 0 {
                var pathBuf = [CChar](repeating: 0, count: process_path_capacity())
                if process_path(pid, &pathBuf, pathBuf.count) > 0 {
                    let procPath = String(cString: pathBuf)
                    if resolvedExecutablePath.isEmpty { resolvedExecutablePath = procPath }
                    if resolvedPath.isEmpty { resolvedPath = procPath }
                    if resolvedProcessName == nil && !procPath.isEmpty {
                        resolvedProcessName = URL(fileURLWithPath: procPath).lastPathComponent
                    }
                    if let appRange = procPath.range(of: ".app/") {
                        let bundlePath = String(procPath[..<appRange.upperBound].dropLast())
                        if resolvedPath.isEmpty || !resolvedPath.hasSuffix(".app") {
                            resolvedPath = bundlePath
                        }
                        let bundle = Bundle(path: bundlePath)
                        if resolvedName == nil {
                            resolvedName = (bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
                                ?? (bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String)
                                ?? URL(fileURLWithPath: bundlePath).deletingPathExtension().lastPathComponent
                        }
                        if resolvedProcessName == nil {
                            resolvedProcessName = bundle?.object(forInfoDictionaryKey: "CFBundleExecutable") as? String
                        }
                    } else if resolvedName == nil && !procPath.isEmpty {
                        resolvedName = URL(fileURLWithPath: procPath).lastPathComponent
                    }
                }
            }
        }

        let finalName = resolvedName ?? resolvedIdentifier
        let finalIdentifier = resolvedIdentifier.isEmpty ? "unknown" : resolvedIdentifier
        let finalPath = resolvedPath
        let finalProcessName = resolvedProcessName
            ?? (!resolvedPath.isEmpty
                ? (resolvedPath.hasSuffix(".app")
                    ? URL(fileURLWithPath: resolvedPath).deletingPathExtension().lastPathComponent
                    : URL(fileURLWithPath: resolvedPath).lastPathComponent)
                : (resolvedName ?? ""))

        let owner = SourceApp.owner(codePath: finalPath.isEmpty ? resolvedExecutablePath : finalPath, pid: pid)
        self.name = owner?.name ?? finalName
        self.identifier = finalIdentifier
        self.path = owner?.path ?? finalPath
        self.ownerIdentifier = owner?.identifier ?? ""
        self.processName = finalProcessName
        self.executablePath = resolvedExecutablePath
        self.ancestors = SourceApp.ancestors(of: pid)

        SourceApp.cacheLock.lock()
        if SourceApp.cache.count >= 512 {
            SourceApp.cache.removeAll(keepingCapacity: true)
        }
        SourceApp.cache[tokenData] = self
        SourceApp.cacheLock.unlock()
    }

    /// Helpers, extensions, and XPC services inside an app bundle are attributed to the outermost app bundle;
    /// XPC services in system frameworks (such as the WebKit networking process) live outside any app bundle
    /// and are attributed via their responsible process. CLI tools are excluded so they are not attributed to the terminal that launched them.
    private static func owner(codePath: String, pid: pid_t) -> Owner? {
        if let bundle = outermostApplication(codePath) { return owner(bundle: bundle) }
        guard codePath.contains(".xpc"), let responsible = responsibleProcessPath(pid),
              let bundle = outermostApplication(responsible) else { return nil }
        return owner(bundle: bundle)
    }

    /// Outermost app bundle in the path; apps under Contents/Applications (such as Simulator inside Xcode) count as standalone apps.
    static func outermostApplication(_ path: String) -> String? {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        var owner: Int?
        for (index, part) in parts.enumerated() where part.hasSuffix(".app") {
            if let current = owner,
               !(index == current + 3 && parts[current + 1] == "Contents" && parts[current + 2] == "Applications") { continue }
            owner = index
        }
        return owner.map { parts[...$0].joined(separator: "/") }
    }

    private static func owner(bundle path: String) -> Owner {
        cacheLock.lock()
        if let cached = owners[path] {
            cacheLock.unlock()
            return cached
        }
        cacheLock.unlock()
        let info = NSDictionary(contentsOfFile: path + "/Contents/Info.plist") as? [String: Any] ?? [:]
        let text = { (key: String) in (info[key] as? String).flatMap { $0.isEmpty ? nil : $0 } }
        let owner = Owner(name: text("CFBundleDisplayName") ?? text("CFBundleName")
                              ?? URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent,
                          identifier: text("CFBundleIdentifier") ?? "",
                          path: path)
        cacheLock.lock()
        if owners.count >= 256 { owners.removeAll(keepingCapacity: true) }
        owners[path] = owner
        cacheLock.unlock()
        return owner
    }

    /// Responsible process used by macOS for attribution; private API, nil if unavailable. Handle -2 is RTLD_DEFAULT.
    private static let responsibleProcess: (@convention(c) (pid_t) -> pid_t)? =
        dlsym(UnsafeMutableRawPointer(bitPattern: -2), "responsibility_get_pid_responsible_for_pid")
            .map { unsafeBitCast($0, to: (@convention(c) (pid_t) -> pid_t).self) }

    private static func responsibleProcessPath(_ pid: pid_t) -> String? {
        guard pid > 0, let query = responsibleProcess else { return nil }
        let responsible = query(pid)
        var parent: pid_t = 0
        var serviceStart: UInt64 = 0
        var start: UInt64 = 0
        var buffer = [CChar](repeating: 0, count: process_path_capacity())
        // A PID may have been reused after the responsible process exited; ignore if it started after this service.
        guard responsible > 0, responsible != pid,
              process_parent(pid, &parent, &serviceStart) != 0,
              process_parent(responsible, &parent, &start) != 0, start <= serviceStart,
              process_path(responsible, &buffer, buffer.count) > 0 else { return nil }
        return String(cString: buffer)
    }

    /// Walks ancestor process executable paths up to launchd. Runs synchronously on new connections, reading paths only without signature verification.
    private static func ancestors(of pid: pid_t) -> [String] {
        var current: pid_t = 0
        var childStart: UInt64 = 0
        guard process_parent(pid, &current, &childStart) != 0 else { return [] }
        var paths: [String] = []
        var buffer = [CChar](repeating: 0, count: process_path_capacity())
        while current > 1, paths.count < 16 {
            var parent: pid_t = 0
            var start: UInt64 = 0
            // A PID may have been reused after the parent exited; stop if it started after the child process.
            guard process_parent(current, &parent, &start) != 0, start <= childStart,
                  process_path(current, &buffer, buffer.count) > 0 else { break }
            paths.append(String(cString: buffer))
            childStart = start
            current = parent
        }
        return paths
    }
}

enum EventRouteKind: String {
    case direct
    case proxy
    case pass
    case reject
    case system
    case dns

    var label: String {
        switch self {
        case .direct: "Direct"
        case .proxy: "Proxy"
        case .pass: "Pass"
        case .reject: "Reject"
        case .system: "System"
        case .dns: "DNS"
        }
    }
}

enum ConnectionLog {
    private static let queue = DispatchQueue(label: "rs.cage.log-ipc", qos: .utility)
    private static let lock = NSLock()
    private static var pending = 0

    static func record(app: SourceApp?, target: FlowTarget, routeKind: EventRouteKind,
                       route: String? = nil, status: String, statusCode: String? = nil,
                       id: String = UUID().uuidString) {
        record(app: app, host: target.host, port: target.port, routeKind: routeKind,
               route: route, status: status, statusCode: statusCode,
               domain: target.domain, domainSource: target.source, id: id)
    }

    /// Events sharing the same `id` are treated as state updates for the same entry and overwritten in place by the log receiver.
    static func record(app: SourceApp?, host: String, port: UInt16, routeKind: EventRouteKind,
                       route: String? = nil, status: String, statusCode: String? = nil,
                       result: String? = nil, resultCode: String? = nil, resultParams: [String: String]? = nil,
                       domain: String? = nil, domainSource: DomainSource? = nil,
                       id: String = UUID().uuidString, queryType: String? = nil) {
        var event: [String: Any] = ["id": id,
                                    "timestamp": Int(Date().timeIntervalSince1970 * 1000),
                                    "appName": app?.name ?? "Cage",
                                    "appIdentifier": app?.displayIdentifier ?? "",
                                    "appPath": app?.path ?? "",
                                    "targetHost": host,
                                    "targetPort": port,
                                    "route": route ?? routeKind.label,
                                    "routeKind": routeKind.rawValue,
                                    "status": status]
        if let statusCode { event["statusCode"] = statusCode }
        if let result { event["result"] = result }
        if let resultCode { event["resultCode"] = resultCode }
        if let resultParams, !resultParams.isEmpty { event["resultParams"] = resultParams }
        if let queryType { event["queryType"] = queryType }
        if let domain {
            event["domain"] = domain
            event["domainSource"] = switch domainSource {
            case .sni: "sni"
            case .http: "http"
            case .dns: "dns"
            case .fakeIP: "fakeIp"
            default: "system"
            }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: event),
              let json = String(data: data, encoding: .utf8) else { return }
        NSLog("Cage event %@", json)
        lock.lock()
        guard pending < 1024 else { lock.unlock(); return }
        pending += 1
        lock.unlock()
        queue.async {
            defer {
                lock.lock()
                pending -= 1
                lock.unlock()
            }
            data.withUnsafeBytes { bytes in
                log_publish(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
            }
        }
    }
}
