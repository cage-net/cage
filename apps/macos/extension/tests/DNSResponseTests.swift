import Foundation

@main
struct DNSResponseTests {
    static func main() {
        // A response with a compressed answer name.
        let question = Data([7]) + Data("example".utf8) + Data([3]) + Data("com".utf8) + Data([0, 0, 1, 0, 1])
        let header = Data([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
        let answer = Data([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4])
        assert(DNSResponse.result(header + question + answer) == "A 1.2.3.4")

        let aaaa = Data([0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16])
            + Data([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        assert(DNSResponse.result(header + question + aaaa) == "AAAA 2001:db8::1")

        let txt = Data([0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, 6, 5]) + Data("hello".utf8)
        assert(DNSResponse.result(header + question + txt) == "TXT hello")

        let cname = Data([0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 8, 5])
            + Data("alias".utf8) + Data([0xc0, 0x0c])
        let cnameHeader = Data([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
        assert(DNSResponse.result(cnameHeader + question + cname) == "CNAME alias.example.com")

        let missing = Data([0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0])
        assert(DNSResponse.parsedResult(missing + question) == DNSResult("Non-existent domain (NXDOMAIN)", code: "dnsNxDomain"))
        let empty = Data([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0])
        assert(DNSResponse.parsedResult(empty + question) == DNSResult("No records", code: "dnsNoRecords"))
        assert(DNSResponse.parsedResult(header + question + Data([0xc0, 0xff]) + answer.dropFirst(2)) == DNSResult("Malformed response", code: "dnsMalformedResponse"))

        // Question section: domain name and record type (including unlisted types).
        let queryHeader = Data([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
        assert(DNSResponse.question(queryHeader + question)?.name == "example.com")
        assert(DNSResponse.question(queryHeader + question)?.type == "A")
        let httpsQuery = Data([7]) + Data("example".utf8) + Data([3]) + Data("com".utf8) + Data([0, 0, 65, 0, 1])
        assert(DNSResponse.question(queryHeader + httpsQuery)?.type == "HTTPS")
        let unknownQuery = Data([7]) + Data("example".utf8) + Data([3]) + Data("com".utf8) + Data([0, 0x03, 0xe8, 0, 1])
        assert(DNSResponse.question(queryHeader + unknownQuery)?.type == "TYPE1000")
        assert(DNSResponse.question(queryHeader + question.dropLast(2)) == nil)

        print("DNS response parsing tests passed")
    }
}
