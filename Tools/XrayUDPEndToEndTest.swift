import Foundation
import Tsbridge

/// VLESS REALITY 的 UDP 端到端自检（需本机 Xray REALITY 服务端）。
@main
struct XrayUDPEndToEndTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== Xray REALITY UDP 自检 ===")
        let config = #"{"type":"vless","server":"127.0.0.1","port":14443,"uuid":"3239849c-9691-49ed-84c5-78d6a9ae5221","flow":"xtls-rprx-vision","servername":"www.apple.com","network":"tcp","reality-opts":{"public-key":"ye2oY-pOGHWeBEQwwLK0_Fe0gk2KoXh86P-ig2TlT2w","short-id":"ec3b78d399484d77"}}"#
        var handle: Int32 = -1
        var error: NSError?
        guard TsbridgeXrayNew(config, &handle, &error), handle > 0 else {
            print("FAIL XrayNew \(error?.localizedDescription ?? "")")
            exit(1)
        }
        defer { TsbridgeXrayClose(handle) }
        guard let transport = GoXrayUDPTransport(proxyHandle: handle,
                                                 targetHost: "1.1.1.1", targetPort: 53) else {
            print("FAIL UDP dial")
            exit(1)
        }
        defer { transport.close() }
        let query = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
                          0x00, 0x00, 0x00, 0x00, 0x07, 0x65, 0x78, 0x61,
                          0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d,
                          0x00, 0x00, 0x01, 0x00, 0x01])
        if let error = transport.send(query, host: "1.1.1.1", port: 53) {
            print("FAIL send \(error.localizedDescription)")
            exit(1)
        }
        final class Box: @unchecked Sendable { var data: Data? }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            box.data = transport.receive()?.payload
            sem.signal()
        }
        if sem.wait(timeout: .now() + 8) == .timedOut {
            print("FAIL UDP 响应超时")
            exit(1)
        }
        guard let reply = box.data, reply.count > 12,
              reply[0] == 0x12, reply[1] == 0x34 else {
            print("FAIL UDP 响应无效: \(box.data?.count ?? 0) bytes")
            exit(1)
        }
        print("PASS Xray UDP: \(reply.count) bytes (DNS ID 0x1234)")
        exit(0)
    }
}
