import Foundation
import Network

/// TUIC v5 UDP（Packet over QUIC datagram）自检：
/// 本地 sing-box TUIC 服务端 + 127.0.0.1 UDP echo。
@main
struct TUICUDPSelfTest {
    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        guard let uuid = env["TUIC_TEST_UUID"], !uuid.isEmpty else {
            print("FAIL 缺少 TUIC_TEST_UUID"); exit(1)
        }
        let config: [String: String] = [
            "server": env["TUIC_TEST_HOST"] ?? "127.0.0.1",
            "port": env["TUIC_TEST_PORT"] ?? "14520",
            "uuid": uuid,
            "password": "testpass",
            "skip-cert-verify": "true",
            "alpn": "h3",
        ]
        let dialer = TUICDialer(name: "tuic-udp", config: config)
        guard let transport = dialer.udpTransport(host: "127.0.0.1", port: 19999,
                                                  queue: .global()) else {
            print("FAIL 无法创建 UDP transport"); exit(1)
        }
        let payload = Data("hello-tuic-udp".utf8)
        if let error = transport.send(payload, host: "127.0.0.1", port: 19999) {
            print("FAIL send: \(error)"); exit(1)
        }
        let result = await withTimeout(seconds: 10) { transport.receive() }
        transport.close()
        guard let result else { print("FAIL receive 超时"); exit(1) }
        if result.payload == payload {
            print("PASS TUIC UDP echo from \(result.address)")
            exit(0)
        }
        print("FAIL payload \(result.payload.map { String(format: "%02x", $0) }.joined())")
        exit(1)
    }

    private static func withTimeout<T>(seconds: UInt64,
                                       operation: @escaping () async -> T?) async -> T? {
        await withTaskGroup(of: T?.self) { group in
            group.addTask { await operation() }
            group.addTask {
                try? await Task.sleep(for: .seconds(seconds))
                return nil
            }
            let result = await group.next() ?? nil
            group.cancelAll()
            return result
        }
    }
}
