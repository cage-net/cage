import Darwin
import Foundation

struct DNSQuestion {
    let name: String
    let type: String?
}

struct DNSResult: Equatable {
    let text: String
    let code: String?
    let params: [String: String]?

    init(_ text: String, code: String? = nil, params: [String: String]? = nil) {
        self.text = text
        self.code = code
        self.params = params
    }
}

enum DNSResponse {
    /// Parses the question section of a DNS query packet: domain name and record type.
    static func question(_ message: Data) -> DNSQuestion? {
        guard message.count >= 17, let (host, end) = name(message, at: 12), !host.isEmpty,
              end + 4 <= message.count, let type = number(message, at: end)
        else { return nil }
        return DNSQuestion(name: host, type: typeName(type))
    }

    static func typeName(_ type: Int) -> String {
        switch type {
        case 1: "A"
        case 2: "NS"
        case 5: "CNAME"
        case 6: "SOA"
        case 12: "PTR"
        case 15: "MX"
        case 16: "TXT"
        case 28: "AAAA"
        case 33: "SRV"
        case 35: "NAPTR"
        case 43: "DS"
        case 46: "RRSIG"
        case 47: "NSEC"
        case 48: "DNSKEY"
        case 52: "TLSA"
        case 64: "SVCB"
        case 65: "HTTPS"
        case 255: "ANY"
        case 257: "CAA"
        default: "TYPE\(type)"
        }
    }

    static func result(_ message: Data) -> String {
        parsedResult(message).text
    }

    static func parsedResult(_ message: Data) -> DNSResult {
        guard message.count >= 12, message[2] & 0x80 != 0 else {
            return DNSResult("Malformed response", code: "dnsMalformedResponse")
        }
        let code = Int(message[3] & 0x0f)
        if code != 0 {
            return switch code {
            case 1: DNSResult("Format error (FORMERR)", code: "dnsFormatError")
            case 2: DNSResult("Server failure (SERVFAIL)", code: "dnsServerFailure")
            case 3: DNSResult("Non-existent domain (NXDOMAIN)", code: "dnsNxDomain")
            case 4: DNSResult("Not implemented (NOTIMP)", code: "dnsNotImplemented")
            case 5: DNSResult("Refused (REFUSED)", code: "dnsRefused")
            default: DNSResult("DNS error (code \(code))", code: "dnsErrorCode", params: ["code": "\(code)"])
            }
        }

        let questionCount = number(message, at: 4)!
        let answerCount = number(message, at: 6)!
        guard questionCount <= 64, answerCount <= 256 else {
            return DNSResult("Malformed response", code: "dnsMalformedResponse")
        }
        var offset = 12
        for _ in 0..<questionCount {
            guard let (_, end) = name(message, at: offset), end + 4 <= message.count else {
                return DNSResult("Malformed response", code: "dnsMalformedResponse")
            }
            offset = end + 4
        }

        var answers: [String] = []
        for _ in 0..<answerCount {
            guard let (_, end) = name(message, at: offset), end + 10 <= message.count,
                  let type = number(message, at: end),
                  let length = number(message, at: end + 8)
            else { return DNSResult("Malformed response", code: "dnsMalformedResponse") }
            let start = end + 10
            guard length <= message.count - start else {
                return DNSResult("Malformed response", code: "dnsMalformedResponse")
            }
            if answers.count < 8, let value = value(message, type: type, start: start, end: start + length) {
                answers.append(value)
            }
            offset = start + length
        }
        guard !answers.isEmpty else {
            return answerCount == 0
                ? DNSResult("No records", code: "dnsNoRecords")
                : DNSResult("Unparsed records", code: "dnsUnparsedRecords")
        }
        let joined = answers.joined(separator: "; ")
        let limited = String(joined.prefix(500))
        return DNSResult(limited + (joined.count > 500 || answerCount > 8 ? "…" : ""))
    }

    private static func number(_ data: Data, at offset: Int) -> Int? {
        guard offset >= 0, offset + 2 <= data.count else { return nil }
        return Int(data[offset]) << 8 | Int(data[offset + 1])
    }

    private static func name(_ data: Data, at start: Int) -> (String, Int)? {
        var offset = start
        var continuation: Int?
        var labels: [String] = []
        var visited: Set<Int> = []
        var size = 0
        while offset < data.count {
            guard visited.insert(offset).inserted, visited.count <= 128 else { return nil }
            let length = Int(data[offset])
            if length & 0xc0 == 0xc0 {
                guard offset + 1 < data.count else { return nil }
                let pointer = (length & 0x3f) << 8 | Int(data[offset + 1])
                if continuation == nil { continuation = offset + 2 }
                offset = pointer
            } else if length == 0 {
                return (labels.joined(separator: "."), continuation ?? offset + 1)
            } else {
                guard length <= 63, offset + 1 + length <= data.count else { return nil }
                size += length + 1
                guard size <= 255,
                      let label = String(data: data[(offset + 1)..<(offset + 1 + length)], encoding: .utf8)
                else { return nil }
                labels.append(label)
                offset += 1 + length
            }
        }
        return nil
    }

    private static func value(_ data: Data, type: Int, start: Int, end: Int) -> String? {
        switch type {
        case 1 where end - start == 4:
            return "A " + data[start..<end].map(String.init).joined(separator: ".")
        case 28 where end - start == 16:
            var address = in6_addr()
            _ = withUnsafeMutableBytes(of: &address) { destination in
                data[start..<end].copyBytes(to: destination)
            }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &address, &buffer, socklen_t(buffer.count)) != nil else { return nil }
            return "AAAA " + String(cString: buffer)
        case 2, 5, 12:
            guard let (host, next) = name(data, at: start), next == end else { return nil }
            let label = type == 2 ? "NS" : type == 5 ? "CNAME" : "PTR"
            return "\(label) \(host)"
        case 15:
            guard let priority = number(data, at: start),
                  let (host, next) = name(data, at: start + 2), next == end else { return nil }
            return "MX \(priority) \(host)"
        case 16:
            var cursor = start
            var parts: [String] = []
            while cursor < end {
                let length = Int(data[cursor])
                cursor += 1
                guard length <= end - cursor,
                      let part = String(data: data[cursor..<(cursor + length)], encoding: .utf8)
                else { return nil }
                parts.append(part)
                cursor += length
            }
            return "TXT " + parts.joined()
        default:
            return typeName(type)
        }
    }
}
