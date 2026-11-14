import Foundation
import Tsbridge

/// HY2 UDP 端到端自检：官方本地 hysteria 服务端 + UDP echo，
/// 走 Go 桥创建 HyUDPConn，再用 Hy2UDPFlow 发/收回程 IP 包。
@main
struct Hy2UDPEndToEndTest {
    final class Box: @unchecked Sendable {
        private let lock = NSLock()
        private var packets: [Data] = []
        func append(_ d: Data) { lock.lock(); packets.append(d); lock.unlock() }
        func first() -> Data? { lock.lock(); defer { lock.unlock() }; return packets.first }
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== HY2 UDP 端到端自检 ===")
        let config = #"{"type":"hysteria2","server":"127.0.0.1","port":14520,"password":"testpass","sni":"www.bing.com","skip-cert-verify":"true"}"#
        var proxy: Int32 = -1
        var error: NSError?
        guard TsbridgeHy2New(config, &proxy, &error), proxy > 0 else {
            print("FAIL Hy2New \(error?.localizedDescription ?? "")")
            exit(1)
        }
        defer { TsbridgeHy2Close(proxy) }
        guard let transport = GoHy2UDPTransport(proxyHandle: proxy) else {
            print("FAIL Hy2UDPNew")
            exit(1)
        }

        let box = Box()
        let got = DispatchSemaphore(value: 0)
        guard let flow = Hy2UDPFlow(
            key: "e2e", transport: transport,
            targetHost: "127.0.0.1", targetPort: 14535,
            targetIP: [127, 0, 0, 1], clientIP: [10, 0, 0, 2], clientPort: 12345,
            outbound: { packet in box.append(packet); got.signal() }
        ) else {
            print("FAIL flow init")
            exit(1)
        }
        flow.start()
        if let sendError = flow.send(Data("hello-e2e".utf8)) {
            print("FAIL send \(sendError.localizedDescription)")
            exit(1)
        }
        if got.wait(timeout: .now() + 8) == .timedOut {
            print("FAIL 等待 UDP 响应超时")
            exit(1)
        }
        guard let packet = box.first(), let parsed = UDPPacket.parse(packet) else {
            print("FAIL 响应包解析")
            exit(1)
        }
        let payload = String(data: parsed.payload, encoding: .utf8) ?? ""
        print("回复: \(parsed.source):\(parsed.sourcePort) -> \(parsed.destination):\(parsed.destinationPort) \(payload)")
        guard payload == "pong:hello-e2e",
              parsed.source == [127, 0, 0, 1], parsed.sourcePort == 14535,
              parsed.destination == [10, 0, 0, 2], parsed.destinationPort == 12345,
              UDPPacket.verifyChecksums(packet) else {
            print("FAIL 响应内容/校验和")
            exit(1)
        }
        flow.close()
        print("PASS HY2 UDP 端到端")
        exit(0)
    }
}
