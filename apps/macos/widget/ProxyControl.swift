import Foundation
import XPC

struct ProxyState: Decodable {
    let revision: UInt64
    let phase: String
    let enabled: Bool
    let canToggle: Bool
    let backend: String

    static let unavailable = Self(
        revision: 0, phase: "unavailable", enabled: false, canToggle: false, backend: ""
    )

    var allowsToggle: Bool {
        canToggle && phase != "connecting" && phase != "disconnecting"
    }
}

enum ProxyControl {
    enum Failure: LocalizedError {
        case unavailable
        case operationFailed

        var errorDescription: String? {
            switch self {
            case .unavailable: return String(localized: "Background service unavailable.")
            case .operationFailed: return String(localized: "Unable to toggle proxy. Open Cage to check status.")
            }
        }
    }

    private struct Action: Encodable {
        let action: String
        var expectedRevision: UInt64?
    }

    private struct Request: Encodable {
        let protocolVersion = 1
        let requestId = UUID().uuidString
        let action: Action
    }

    private struct Reply: Decodable {
        let requestId: String
        let status: ProxyState
        let error: String?
    }

    static func status() async -> ProxyState {
        do {
            return try await withConnection { connection in
                try await send(Action(action: "status"), over: connection)
            }
        } catch {
            return .unavailable
        }
    }

    static func setEnabled(_ enabled: Bool) async throws {
        try await withConnection { connection in
            let state = try await send(Action(action: "status"), over: connection)
            guard state.allowsToggle else { throw Failure.operationFailed }
            guard state.enabled != enabled else { return }
            let action = Action(action: enabled ? "enable" : "disable", expectedRevision: state.revision)
            let updated = try await send(action, over: connection)
            guard updated.enabled == enabled else { throw Failure.operationFailed }
        }
    }

    private static func withConnection<T>(
        _ work: (xpc_connection_t) async throws -> T
    ) async throws -> T {
        // The packager copies the sibling network extension's versioned service name.
        guard let name = Bundle.main.object(forInfoDictionaryKey: "CageRuntimeMachService") as? String,
              name.hasPrefix("group.rs.cage.desktop.logs.") else {
            throw Failure.unavailable
        }
        let connection = xpc_connection_create_mach_service(
            name, nil, UInt64(XPC_CONNECTION_MACH_SERVICE_PRIVILEGED)
        )
        xpc_connection_set_event_handler(connection) { _ in }
        xpc_connection_resume(connection)
        // Cancelling the connection also completes outstanding reply handlers.
        let timeout = Task {
            do {
                try await Task.sleep(for: .seconds(8))
                xpc_connection_cancel(connection)
            } catch {}
        }
        defer {
            timeout.cancel()
            xpc_connection_cancel(connection)
        }
        return try await work(connection)
    }

    private static func send(_ action: Action, over connection: xpc_connection_t) async throws -> ProxyState {
        let request = Request(action: action)
        let data = try JSONEncoder().encode(request)
        let message = xpc_dictionary_create(nil, nil, 0)
        xpc_dictionary_set_string(message, "action", "runtime")
        try data.withUnsafeBytes { buffer in
            guard let bytes = buffer.baseAddress else { throw Failure.operationFailed }
            xpc_dictionary_set_data(message, "request", bytes, buffer.count)
        }

        let response: Reply = try await withCheckedThrowingContinuation { continuation in
            xpc_connection_send_message_with_reply(connection, message, nil) { reply in
                guard xpc_get_type(reply) == XPC_TYPE_DICTIONARY,
                      let json = xpc_dictionary_get_string(reply, "response"),
                      let response = try? JSONDecoder().decode(Reply.self, from: Data(bytes: json, count: strlen(json))),
                      response.requestId == request.requestId else {
                    continuation.resume(throwing: Failure.unavailable)
                    return
                }
                continuation.resume(returning: response)
            }
        }
        guard response.error == nil else { throw Failure.operationFailed }
        return response.status
    }
}
