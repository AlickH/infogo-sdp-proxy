import Foundation
import Network

/// Trojan 传输变体自检：tcp / ws / grpc / h2（真实 sing-box trojan 服务端）。
@main
struct TrojanTransportSelfTest {
    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        let network = env["TROJAN_NETWORK"] ?? "tcp"
        let port = env["TROJAN_PORT"] ?? "14430"
        let targetPort = env["TROJAN_TARGET_PORT"] ?? "19999"
        var config: [String: String] = [
            "server": env["TROJAN_SERVER"] ?? "127.0.0.1",
            "port": port,
            "password": env["TROJAN_PASSWORD"] ?? "testpass",
            "network": network,
            "skip-cert-verify": "true",
            "sni": env["TROJAN_SNI"] ?? "example.com",
        ]
        var maps: [String: [String: String]] = [:]
        if let publicKey = env["TROJAN_REALITY_PUBLIC_KEY"], !publicKey.isEmpty {
            maps["reality-opts"] = [
                "public-key": publicKey,
                "short-id": env["TROJAN_REALITY_SHORT_ID"] ?? "",
            ]
        }
        if let path = env["TROJAN_WS_PATH"], !path.isEmpty { config["ws-path"] = path }
        if let service = env["TROJAN_GRPC_SERVICE"], !service.isEmpty {
            config["grpc-service-name"] = service
        }
        if let h2Path = env["TROJAN_H2_PATH"], !h2Path.isEmpty { config["h2-path"] = h2Path }
        if let h2Host = env["TROJAN_H2_HOST"], !h2Host.isEmpty { config["h2-host"] = h2Host }

        let dialer = TrojanDialer(name: "trojan-\(network)", config: config, maps: maps)
        guard TrojanDialer.supports(config: config, maps: maps) else {
            print("FAIL supports 拒绝 network=\(network)"); exit(1)
        }
        let stream: ProxyStream
        do {
            stream = try await withCheckedThrowingContinuation { continuation in
                dialer.connect(host: "127.0.0.1", port: UInt16(targetPort) ?? 19999,
                               queue: .global()) {
                    continuation.resume(with: $0)
                }
            }
        } catch {
            print("FAIL network=\(network) 连接失败: \(error)"); exit(1)
        }

        var payload = Data()
        while payload.count < 64 * 1024 { payload.append(UInt8(payload.count & 0xff)) }
        do {
            try await send(stream, payload)
            let echoed = try await receive(stream, expected: payload.count)
            stream.cancel()
            if echoed == payload {
                print("PASS trojan network=\(network) 回显 \(payload.count) 字节")
                exit(0)
            }
            print("FAIL network=\(network) 回显不一致：\(echoed.count) 字节")
            exit(1)
        } catch {
            stream.cancel()
            print("FAIL network=\(network) \(error)")
            exit(1)
        }
    }

    private static func send(_ stream: ProxyStream, _ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            stream.send(data) { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
        }
    }

    private static func receive(_ stream: ProxyStream, expected: Int) async throws -> Data {
        var received = Data()
        while received.count < expected {
            let chunk: Data? = try await withCheckedThrowingContinuation { continuation in
                stream.receive(maximumLength: expected - received.count) { data, eof, error in
                    if let error { continuation.resume(throwing: error); return }
                    if eof { continuation.resume(returning: nil); return }
                    continuation.resume(returning: data)
                }
            }
            guard let chunk, !chunk.isEmpty else {
                throw DialerError.transport("回显提前结束（\(received.count)/\(expected)）")
            }
            received.append(chunk)
        }
        return received
    }
}
