import Foundation

/// SwiftQUIC 阶段 1 自检：真实 aioquic 服务端上的 1-RTT 握手 + 双向流回显。
///
/// 环境变量：
///   QUIC_TEST_HOST   默认 127.0.0.1
///   QUIC_TEST_PORT   必需
///   QUIC_TEST_ALPN   默认 echo
///   QUIC_TEST_SNI    默认空（自签证书用 insecure）
///   QUIC_QLOG        可选，qlog 输出路径
@main
struct SwiftQUICSelfTest {
    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment

        guard checkInitialKeys() else {
            print("FAIL RFC 9001 Initial 密钥向量不匹配")
            exit(1)
        }
        print("PASS RFC 9001 Initial 密钥派生")

        guard let portText = env["QUIC_TEST_PORT"],
              let port = UInt16(portText) else {
            print("FAIL 缺少 QUIC_TEST_PORT")
            exit(1)
        }
        let host = env["QUIC_TEST_HOST"] ?? "127.0.0.1"
        let alpn = env["QUIC_TEST_ALPN"] ?? "echo"

        var configuration = SwiftQUICConnection.Configuration(alpn: [alpn])
        configuration.serverName = env["QUIC_TEST_SNI"]
        configuration.insecure = true
        configuration.idleTimeout = 20
        configuration.handshakeTimeout = 15
        configuration.qlogPath = env["QUIC_QLOG"]

        let connection = SwiftQUICConnection(host: host, port: port,
                                        configuration: configuration)
        do {
            try await withTimeout(seconds: 20) {
                try await connect(connection)
            }
            print("PASS QUIC 1-RTT 握手（alpn=\(alpn)）")

            try await runEchoTest(connection: connection, streamIndex: 0,
                                  byteCount: 1024)
            try await runEchoTest(connection: connection, streamIndex: 1,
                                  byteCount: 64 * 1024)
        } catch {
            print("FAIL \(error)")
            connection.close()
            exit(1)
        }

        let stats = connection.statistics()
        print("STATS packets_sent=\(stats.packetsSent) " +
              "packets_received=\(stats.packetsReceived) " +
              "bytes_sent=\(stats.bytesSent) bytes_received=\(stats.bytesReceived) " +
              "lost=\(stats.packetsLost) pto=\(stats.ptoCount) " +
              String(format: "srtt=%.1fms cwnd=%d inflight=%d alpns=%@ cipher=0x%04x",
                     stats.smoothedRTT * 1000, stats.congestionWindow,
                     stats.bytesInFlight, stats.negotiatedALPN, stats.cipherSuite))
        connection.close()
        print("PASS SwiftQUIC 1-RTT 双向流回显 1KB/64KB")
        exit(0)
    }

    private static func connect(_ connection: SwiftQUICConnection) async throws {
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            connection.start { result in
                continuation.resume(with: result)
            }
        }
    }

    private static func runEchoTest(connection: SwiftQUICConnection, streamIndex: Int,
                                    byteCount: Int) async throws {
        let stream = connection.openStream()
        let payload = pattern(count: byteCount, seed: UInt8(streamIndex & 0xff))
        try await withTimeout(seconds: 25) {
            try await sendAll(stream, payload)
            stream.finishSend()
            var received = Data()
            while received.count < byteCount {
                let (chunk, eof, error) = try await receiveSome(
                    stream, maximumLength: min(64 * 1024, byteCount - received.count))
                if let error { throw error }
                if let chunk { received.append(chunk) }
                if eof { break }
            }
            guard received == payload else {
                throw QUICError.connection(
                    "回显不一致：发送 \(payload.count) 字节，收到 \(received.count) 字节")
            }
            let (_, eof, error) = try await receiveSome(stream, maximumLength: 1)
            if let error { throw error }
            guard eof else {
                throw QUICError.connection("服务端没有关闭写侧")
            }
        }
        print("PASS 流 \(stream.id) 回显 \(byteCount) 字节一致")
    }

    private static func sendAll(_ stream: SwiftQUICStream, _ data: Data) async throws {
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            stream.send(data) { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }

    private static func receiveSome(_ stream: SwiftQUICStream,
                                    maximumLength: Int) async throws
        -> (Data?, Bool, Error?) {
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<(Data?, Bool, Error?), Error>) in
            stream.receive(maximumLength: maximumLength) { data, eof, error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: (data, eof, nil))
                }
            }
        }
    }

    private static func pattern(count: Int, seed: UInt8) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        var state = UInt32(seed) &* 2654435761 &+ 1
        for index in 0..<count {
            state = state &* 1664525 &+ 1013904223
            bytes[index] = UInt8((state >> 24) & 0xff)
        }
        return Data(bytes)
    }

    private static func checkInitialKeys() -> Bool {
        let dcid: [UInt8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]
        let client = QUICInitialKeys.client(dcid: dcid)
        let server = QUICInitialKeys.server(dcid: dcid)
        let key = hex(client.key)
        let iv = hex(client.iv)
        let hp = hex(client.headerKey)
        return key == "1f369613dd76d5467730efcbe3b1a22d" &&
            iv == "fa044b2f42a3fd3b46fb255c" &&
            hp == "9f50449e04a0e810283a1e9933adedd2" &&
            hex(server.key) == "cf3a5331653c364c88f0f379b6067e37"
    }

    private static func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func withTimeout<T>(seconds: Double,
                                       _ operation: @escaping () async throws -> T)
        async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { try await operation() }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                throw QUICError.timeout
            }
            let result = try await group.next()!
            group.cancelAll()
            return result
        }
    }
}
