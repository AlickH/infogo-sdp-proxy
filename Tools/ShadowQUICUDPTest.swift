import Foundation

/// ShadowQuic UDP（CommandAssociateStream）自检：本机 Go JLS 服务端 +
/// 内置 UDP echo。同时回归 TCP connect 路径。
@main
struct ShadowQUICUDPTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        guard let portText = env["SQ_PORT"], let port = UInt16(portText),
              let udpText = env["SQ_UDP_TARGET_PORT"], let udpPort = UInt16(udpText),
              let tcpText = env["SQ_TCP_TARGET_PORT"], let tcpPort = UInt16(tcpText),
              let user = env["SQ_USER"], let password = env["SQ_PASS"] else {
            print("FAIL 缺少 SQ_PORT / SQ_UDP_TARGET_PORT / SQ_TCP_TARGET_PORT / SQ_USER / SQ_PASS")
            exit(1)
        }
        let keepAlive = (env["SQ_KEEP_ALIVE_MS"] ?? "").trimmingCharacters(in: .whitespaces)
        // 这个探针专门验证 CommandAssociateStream（udp-over-stream）路径；
        // 默认模式（未设 udp-over-stream）是 QUIC DATAGRAM 0x03。
        var config: [String: String] = [
            "server": "127.0.0.1", "port": portText,
            "username": user, "password": password,
            "udp-over-stream": "true",
        ]
        if !keepAlive.isEmpty { config["keep-alive-interval"] = keepAlive }
        for (key, variable) in [("up", "SQ_UP"), ("down", "SQ_DOWN"),
                                ("congestion-controller", "SQ_CC")] {
            if let value = env[variable], !value.isEmpty { config[key] = value }
        }
        guard ShadowQUICDialer.supports(config: config, maps: [:]) else {
            print("FAIL shadowquic supports() 拒绝了配置")
            exit(1)
        }
        let dialer = ShadowQUICDialer(name: "shadowquic-udp-selftest", config: config)

        // TCP 回归：同一服务端的 CommandConnect 路径。
        if let error = tcpRegression(port: port, targetPort: tcpPort,
                                     user: user, password: password) {
            print("FAIL shadowquic TCP 回归: \(error)")
            exit(1)
        }
        print("PASS shadowquic TCP 回归 65536B 回显一致")

        // 等 TCP 回显的尾部 ACK 落完，避免混进 keep-alive 的统计窗口。
        Thread.sleep(forTimeInterval: 0.4)

        guard let transport = dialer.udpTransport(host: "127.0.0.1", port: udpPort,
                                                  queue: .global()) else {
            print("FAIL shadowquic UDP transport 创建失败")
            exit(1)
        }
        // 先打一轮，让 QUIC 握手/关联建立完成，再进入空闲窗口。
        let warmup = Data(repeating: 0x5A, count: 64)
        if let error = transport.send(warmup, host: "127.0.0.1", port: udpPort) {
            print("FAIL shadowquic UDP 预热发送失败: \(error)")
            exit(1)
        }
        guard let warmupReply = transport.receive(), warmupReply.payload == warmup else {
            print("FAIL shadowquic UDP 预热回显失败")
            exit(1)
        }

        if let idleMs = UInt64(env["SQ_IDLE_MS"] ?? ""), idleMs > 0 {
            print("IDLE_BEGIN \(Date().timeIntervalSince1970)")
            Thread.sleep(forTimeInterval: Double(idleMs) / 1000.0)
            print("IDLE_END \(Date().timeIntervalSince1970)")
        }

        for size in [32, 1200, 8192] {
            var payload = Data()
            var seed = UInt8(size & 0xFF)
            for _ in 0..<size {
                payload.append(seed)
                seed = seed &* 17 &+ 3
            }
            if let error = transport.send(payload, host: "127.0.0.1", port: udpPort) {
                print("FAIL shadowquic UDP \(size)B 发送失败: \(error)")
                exit(1)
            }
            guard let reply = transport.receive() else {
                print("FAIL shadowquic UDP \(size)B 未收到回显")
                exit(1)
            }
            guard reply.payload == payload else {
                print("FAIL shadowquic UDP \(size)B 回显不一致（\(reply.payload.count)B）")
                exit(1)
            }
            guard reply.address == "127.0.0.1:\(udpPort)" else {
                print("FAIL shadowquic UDP 目标地址错误: \(reply.address)")
                exit(1)
            }
        }

        // 可选：Brutal 吞吐窗口。同一关联上连续发固定大小载荷，脚本用
        // BULK_BEGIN..BULK_END 之间的中继日志核对实际 pacing 速率。
        let bulkCount = Int((env["SQ_BULK_COUNT"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
        if bulkCount > 0 {
            let bulkPayload = Data(repeating: 0x6B, count: 8192)
            let begin = Date().timeIntervalSince1970
            print(String(format: "BULK_BEGIN %.6f count=%d bytes=%d",
                         begin, bulkCount, bulkCount * bulkPayload.count))
            for _ in 0..<bulkCount {
                if let error = transport.send(bulkPayload, host: "127.0.0.1", port: udpPort) {
                    print("FAIL shadowquic 批量 UDP 发送失败: \(error)")
                    exit(1)
                }
            }
            for _ in 0..<bulkCount {
                guard let reply = transport.receive(), reply.payload == bulkPayload else {
                    print("FAIL shadowquic 批量 UDP 回显失败/不一致")
                    exit(1)
                }
            }
            let end = Date().timeIntervalSince1970
            print(String(format: "BULK_END %.6f", end))
            let stats = dialer.statisticsSnapshot()
            print(String(format: "UDPSTATS cc=%@ pacing_rate=%.0f bytes=%d seconds=%.3f",
                         stats?.congestionControl ?? "?",
                         stats?.pacingRate ?? 0,
                         bulkCount * bulkPayload.count, end - begin))
        }
        transport.close()
        print("PASS shadowquic UDP 32/1200/8192B 回显一致（CommandAssociateStream）")
        exit(0)
    }

    private static func tcpRegression(port: UInt16, targetPort: UInt16,
                                      user: String, password: String) -> Error? {
        let conn = ShadowQUICConnection(host: "127.0.0.1", port: port, sni: nil, alpn: nil,
                                        username: user, password: password)
        let openSem = DispatchSemaphore(value: 0)
        let openBox = SQProbeBox<(SwiftQUICStream?, Error?)>((nil, nil))
        conn.openStream(toHost: "127.0.0.1", port: targetPort) { stream, error in
            openBox.set((stream, error))
            openSem.signal()
        }
        if openSem.wait(timeout: .now() + 20) == .timedOut {
            return NSError(domain: "sq", code: 1, userInfo: [NSLocalizedDescriptionKey: "打开 TCP 流超时"])
        }
        let (stream, openError) = openBox.get
        if let openError { return openError }
        guard let stream else { return NSError(domain: "sq", code: 2) }

        var payload = Data()
        for i in 0..<65536 { payload.append(UInt8(i & 0xFF)) }
        let sendSem = DispatchSemaphore(value: 0)
        let sendBox = SQProbeBox<Error?>(nil)
        stream.send(payload) { error in
            sendBox.set(error)
            sendSem.signal()
        }
        if sendSem.wait(timeout: .now() + 20) == .timedOut {
            return NSError(domain: "sq", code: 3, userInfo: [NSLocalizedDescriptionKey: "TCP 发送超时"])
        }
        if let error = sendBox.get { return error }

        var received = Data()
        while received.count < payload.count {
            let sem = DispatchSemaphore(value: 0)
            let box = SQProbeBox<(Data?, Bool, Error?)>((nil, false, nil))
            stream.receive(maximumLength: payload.count - received.count) { data, eof, error in
                box.set((data, eof, error))
                sem.signal()
            }
            if sem.wait(timeout: .now() + 20) == .timedOut {
                return NSError(domain: "sq", code: 4, userInfo: [NSLocalizedDescriptionKey: "TCP 接收超时"])
            }
            let (data, eof, error) = box.get
            if let error { return error }
            if let data { received.append(data) }
            if eof && (data == nil || data!.isEmpty) {
                return NSError(domain: "sq", code: 5, userInfo: [NSLocalizedDescriptionKey: "TCP 对端提前关闭"])
            }
        }
        guard received == payload else {
            return NSError(domain: "sq", code: 6, userInfo: [NSLocalizedDescriptionKey: "TCP 回显不一致"])
        }
        stream.finishSend()
        stream.cancel()
        return nil
    }
}

private final class SQProbeBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) { self.value = value }

    var get: T {
        lock.lock(); defer { lock.unlock() }
        return value
    }

    func set(_ newValue: T) {
        lock.lock(); value = newValue; lock.unlock()
    }
}
