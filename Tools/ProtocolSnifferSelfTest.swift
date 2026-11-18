import Foundation

/// ProtocolSniffer 的域名提取自检：HTTP Host / TLS SNI / IPv6 字面量。
/// 纯逻辑，不需要 NE 或网络。
@main
struct ProtocolSnifferSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ got: String?, _ want: String?) {
        if got == want {
            passed += 1
            print("  PASS  \(name) = \(want ?? "nil")")
        } else {
            failed += 1
            print("  FAIL  \(name): got \(got ?? "nil"), want \(want ?? "nil")")
        }
    }

    private static func clientHello(sni: String) -> Data {
        let name = Array(sni.utf8)
        var ext = Data()
        let listLen = 1 + 2 + name.count
        ext.append(contentsOf: [0x00, 0x00])
        ext.append(contentsOf: [UInt8((listLen + 2) >> 8), UInt8((listLen + 2) & 0xFF)])
        ext.append(contentsOf: [UInt8(listLen >> 8), UInt8(listLen & 0xFF)])
        ext.append(0x00)
        ext.append(contentsOf: [UInt8(name.count >> 8), UInt8(name.count & 0xFF)])
        ext.append(contentsOf: name)

        var body = Data([0x03, 0x03])
        body.append(contentsOf: [UInt8](repeating: 0x11, count: 32))
        body.append(0)
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01])
        body.append(contentsOf: [0x01, 0x00])
        body.append(contentsOf: [UInt8((ext.count + 2) >> 8), UInt8((ext.count + 2) & 0xFF)])
        body.append(contentsOf: ext)

        var hs = Data([0x01])
        hs.append(contentsOf: [UInt8((body.count >> 16) & 0xFF),
                               UInt8((body.count >> 8) & 0xFF),
                               UInt8(body.count & 0xFF)])
        hs.append(body)
        var rec = Data([0x16, 0x03, 0x01])
        rec.append(contentsOf: [UInt8(hs.count >> 8), UInt8(hs.count & 0xFF)])
        rec.append(hs)
        return rec
    }

    static func main() {
        print("ProtocolSnifferSelfTest")
        check("HTTP Host:port",
              ProtocolSniffer.sniffHost(
                payload: Data("GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n".utf8),
                isTCP: true),
              "example.com")
        check("HTTP IPv6",
              ProtocolSniffer.sniffHost(
                payload: Data("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n".utf8),
                isTCP: true),
              "::1")
        check("TLS SNI",
              ProtocolSniffer.sniffHost(payload: clientHello(sni: "cdn.example.net"),
                                        isTCP: true),
              "cdn.example.net")
        check("garbage",
              ProtocolSniffer.sniffHost(payload: Data([0x00, 0x01, 0x02, 0x03]),
                                        isTCP: true),
              nil)

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
