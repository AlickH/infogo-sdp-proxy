import Foundation
import Network

/// SS2022 多用户（SIP023 EIH）自检：连自写的规范参考服务端，回显校验。
///
/// 覆盖 ChaCha20-Poly1305 的多用户身份头链（身份头用 AES-256-ECB）。
@main
struct SS2022MultiUserSelfTest {
    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        guard let password = env["SS2022_PSKS"], password.contains(":") else {
            print("FAIL 缺少 SS2022_PSKS（冒号分隔的身份/用户 PSK）"); exit(1)
        }
        let host = env["SS2022_HOST"] ?? "127.0.0.1"
        let port = env["SS2022_PORT"] ?? "18388"
        let method = env["SS2022_METHOD"] ?? "2022-blake3-chacha20-poly1305"

        let dialer = ShadowsocksDialer(name: "ss2022-eih", config: [
            "server": host, "port": port, "cipher": method, "password": password,
        ])
        let stream: ProxyStream
        do {
            stream = try await withCheckedThrowingContinuation { continuation in
                dialer.connect(host: "127.0.0.1", port: 19999, queue: .global()) {
                    continuation.resume(with: $0)
                }
            }
        } catch {
            print("FAIL 连接失败: \(error)"); exit(1)
        }

        var payload = Data()
        while payload.count < 96 * 1024 {
            payload.append(UInt8(payload.count & 0xff))
        }

        do {
            try await send(stream, payload)
            stream.finishSend()
            let echoed = try await receive(stream, expected: payload.count)
            stream.cancel()
            if echoed == payload {
                print("PASS \(method) EIH 回显 \(payload.count) 字节")
                exit(0)
            }
            print("FAIL 回显内容不一致：收到 \(echoed.count) 字节")
            exit(1)
        } catch {
            stream.cancel()
            print("FAIL \(error)")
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
