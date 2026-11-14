import Foundation
import Tsbridge

/// VLESS REALITY + xtls-rprx-vision 的 Swift 端到端自检（需本机 Xray 服务端）。
@main
struct XrayRealityEndToEndTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== Xray REALITY 端到端自检 ===")
        let config = #"{"type":"vless","server":"127.0.0.1","port":14443,"uuid":"3239849c-9691-49ed-84c5-78d6a9ae5221","flow":"xtls-rprx-vision","servername":"www.apple.com","network":"tcp","reality-opts":{"public-key":"ye2oY-pOGHWeBEQwwLK0_Fe0gk2KoXh86P-ig2TlT2w","short-id":"ec3b78d399484d77"}}"#
        var handle: Int32 = -1
        var error: NSError?
        guard TsbridgeXrayNew(config, &handle, &error), handle > 0 else {
            print("FAIL XrayNew \(error?.localizedDescription ?? "")")
            exit(1)
        }
        defer { TsbridgeXrayClose(handle) }

        let conn = TsbridgeXrayDial(handle, "1.1.1.1", 80, 10000)
        guard conn > 0 else {
            print("FAIL XrayDial")
            exit(1)
        }
        defer { TsbridgeConnClose(conn) }
        let request = "GET / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n"
        _ = TsbridgeConnWrite(conn, Data(request.utf8))
        var data = Data()
        let deadline = Date().addingTimeInterval(10)
        while Date() < deadline && data.count < 200 {
            guard let chunk = TsbridgeConnRead(conn, 4096), !chunk.isEmpty else { break }
            data.append(chunk)
        }
        let text = String(data: data, encoding: .utf8) ?? ""
        guard text.hasPrefix("HTTP/1.1 301") else {
            print("FAIL 响应: \(text.prefix(120))")
            exit(1)
        }
        print("PASS REALITY: \(text.split(separator: "\r\n").first ?? "")")
        exit(0)
    }
}
