import Foundation
import Network

/// Trojan UDP 端到端自检（需要本地 sing-box trojan 服务端 + UDP echo）。
@main
struct TrojanUDPEndToEndTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== Trojan UDP 端到端自检 ===")
        let dialer = TrojanDialer(name: "test", config: [
            "server": "127.0.0.1", "port": "14444", "password": "testpass",
            "sni": "www.bing.com", "skip-cert-verify": "true",
        ])
        let queue = DispatchQueue(label: "trojan.udp.test")
        guard let transport = dialer.udpTransport(host: "127.0.0.1", port: 14535,
                                                  queue: queue) else {
            print("FAIL UDP associate")
            exit(1)
        }
        defer { transport.close() }
        let payload = Data("hello-trojan-udp".utf8)
        if let error = transport.send(payload, host: "127.0.0.1", port: 14535) {
            print("FAIL send \(error.localizedDescription)")
            exit(1)
        }
        final class Box: @unchecked Sendable { var reply: Data? }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            box.reply = transport.receive()?.payload
            sem.signal()
        }
        if sem.wait(timeout: .now() + 10) == .timedOut {
            print("FAIL 等待 UDP 响应超时")
            exit(1)
        }
        guard let reply = box.reply,
              String(data: reply, encoding: .utf8) == "pong:hello-trojan-udp" else {
            print("FAIL 响应: \(box.reply.map { String(decoding: $0, as: UTF8.self) } ?? "nil")")
            exit(1)
        }
        print("PASS Trojan UDP: \(String(decoding: reply, as: UTF8.self))")
        exit(0)
    }
}
