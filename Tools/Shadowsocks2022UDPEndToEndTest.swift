import Foundation
import Network

/// Shadowsocks 2022 UDP 端到端自检（本地 sing-box SS2022 + UDP echo）。
@main
struct Shadowsocks2022UDPEndToEndTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== Shadowsocks 2022 UDP 端到端自检 ===")
        let psk = try! String(contentsOfFile: "/tmp/sing-box-test/psk.txt", encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let dialer = ShadowsocksDialer(name: "test", config: [
            "server": "127.0.0.1", "port": "14446",
            "cipher": "2022-blake3-aes-128-gcm", "password": psk,
        ])
        let queue = DispatchQueue(label: "ss2022.udp.test")
        guard let transport = dialer.udpTransport(host: "127.0.0.1", port: 14535,
                                                  queue: queue) else {
            print("FAIL UDP transport")
            exit(1)
        }
        defer { transport.close() }
        let payload = Data("hello-ss2022-udp".utf8)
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
              String(data: reply, encoding: .utf8) == "pong:hello-ss2022-udp" else {
            print("FAIL 响应: \(box.reply.map { String(decoding: $0, as: UTF8.self) } ?? "nil")")
            exit(1)
        }
        print("PASS SS2022 UDP: \(String(decoding: reply, as: UTF8.self))")
        exit(0)
    }
}
