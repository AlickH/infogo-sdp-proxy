import Foundation
import Tsbridge

/// Snell v4 的 Swift 端到端自检（需本机 mihomo Snell 服务端 + HTTP 目标）。
@main
struct SnellEndToEndTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== Snell v4 端到端自检 ===")
        let config = #"{"type":"snell","server":"127.0.0.1","port":14447,"psk":"testpass","version":4}"#
        var handle: Int32 = -1
        var error: NSError?
        guard TsbridgeSnellNew(config, &handle, &error), handle > 0 else {
            print("FAIL SnellNew \(error?.localizedDescription ?? "")")
            exit(1)
        }
        defer { TsbridgeSnellClose(handle) }
        let conn = TsbridgeSnellDial(handle, "127.0.0.1", 18080, 5000)
        guard conn > 0 else {
            print("FAIL SnellDial")
            exit(1)
        }
        defer { TsbridgeConnClose(conn) }
        _ = TsbridgeConnWrite(conn, Data("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".utf8))
        var data = Data()
        let deadline = Date().addingTimeInterval(10)
        while Date() < deadline && data.count < 120 {
            guard let chunk = TsbridgeConnRead(conn, 4096), !chunk.isEmpty else { break }
            data.append(chunk)
        }
        let text = String(data: data, encoding: .utf8) ?? ""
        guard text.hasPrefix("HTTP/1.0 200") || text.hasPrefix("HTTP/1.1 200") else {
            print("FAIL 响应: \(text.prefix(120))")
            exit(1)
        }
        print("PASS Snell v4: \(text.split(separator: "\r\n").first ?? "")")
        exit(0)
    }
}
