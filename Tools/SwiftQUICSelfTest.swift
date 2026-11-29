import Foundation

/// SwiftQUIC 自检：真实 aioquic 服务端上的 1-RTT 握手 + 双向流回显 +
/// DATAGRAM + 拥塞控制吞吐。
///
/// 环境变量：
///   QUIC_TEST_HOST   默认 127.0.0.1
///   QUIC_TEST_PORT   必需
///   QUIC_TEST_ALPN   默认 echo
///   QUIC_TEST_SNI    默认空（自签证书用 insecure）
///   QUIC_QLOG        可选，qlog 输出路径
///   QUIC_TEST_DATAGRAM=1 跑 DATAGRAM 回显
///   QUIC_TEST_CC     newreno / brutal（默认 newreno）
///   QUIC_TEST_TX_RATE / QUIC_TEST_RX_RATE  Brutal 速率（bit/s）
///   QUIC_TEST_BENCH=1        只跑吞吐基准
///   QUIC_TEST_BENCH_BYTES    基准字节数，默认 2 MiB
///   QUIC_TEST_REQUIRE_LOSS=1 基准要求出现丢包（丢包注入下验证固定速率）
///   QUIC_TEST_EARLY=accept|reject  跑 0-RTT / 会话恢复自检
///   QUIC_TEST_EARLY_CACHE_DIR      会话缓存落盘目录（验证 App Group 式持久化）
///   QUIC_TEST_KEYUPDATE=1          跑 1-RTT Key Update 自检
///   QUIC_TEST_MIGRATION=allow|deny 跑连接迁移 / disable_active_migration 自检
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

        if let mode = env["QUIC_TEST_EARLY"], !mode.isEmpty {
            do {
                let cacheDirectory = env["QUIC_TEST_EARLY_CACHE_DIR"].map {
                    URL(fileURLWithPath: $0)
                }
                try await withTimeout(seconds: 60) {
                    try await runEarlyDataTest(
                        host: host, port: port, alpn: alpn, mode: mode,
                        cacheDirectory: cacheDirectory)
                }
                exit(0)
            } catch {
                print("FAIL \(error)")
                exit(1)
            }
        }

        var configuration = SwiftQUICConnection.Configuration(alpn: [alpn])
        configuration.serverName = env["QUIC_TEST_SNI"]
        configuration.insecure = true
        configuration.idleTimeout = 20
        configuration.handshakeTimeout = 15
        configuration.qlogPath = env["QUIC_QLOG"]
        if let name = env["QUIC_TEST_CC"],
           let kind = QUICCongestionControlKind(rawValue: name) {
            configuration.congestionControl = kind
        }
        if let text = env["QUIC_TEST_TX_RATE"], let rate = UInt64(text) {
            configuration.brutalTXRate = rate
        }
        if let text = env["QUIC_TEST_RX_RATE"], let rate = UInt64(text) {
            configuration.brutalRXRate = rate
        }

        let connection = SwiftQUICConnection(host: host, port: port,
                                        configuration: configuration)
        do {
            try await withTimeout(seconds: 20) {
                try await connect(connection)
            }
            print("PASS QUIC 1-RTT 握手（alpn=\(alpn)）")

            if env["QUIC_TEST_KEYUPDATE"] == "1" {
                try await runKeyUpdateTest(connection: connection)
            } else if let mode = env["QUIC_TEST_MIGRATION"] {
                try await runMigrationTest(connection: connection, mode: mode)
            } else if env["QUIC_TEST_BENCH"] == "1" {
                let bytes = Int(env["QUIC_TEST_BENCH_BYTES"] ?? "") ?? (2 * 1024 * 1024)
                try await runBenchmark(connection: connection,
                                       configuration: configuration,
                                       byteCount: bytes,
                                       requireLoss: env["QUIC_TEST_REQUIRE_LOSS"] == "1")
            } else {
                try await runEchoTest(connection: connection, streamIndex: 0,
                                      byteCount: 1024)
                try await runEchoTest(connection: connection, streamIndex: 1,
                                      byteCount: 64 * 1024)
                if env["QUIC_TEST_DATAGRAM"] == "1" {
                    try await runDatagramTest(connection: connection)
                }
            }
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
              String(format: "srtt=%.1fms cwnd=%d inflight=%d alpns=%@ cipher=0x%04x ",
                     stats.smoothedRTT * 1000, stats.congestionWindow,
                     stats.bytesInFlight, stats.negotiatedALPN, stats.cipherSuite) +
              "datagrams_sent=\(stats.datagramsSent) " +
              "datagrams_received=\(stats.datagramsReceived) " +
              String(format: "cc=%@ pacing=%.2fMiB/s ack_rate=%.2f ",
                     stats.congestionControl, stats.pacingRate / 1024 / 1024,
                     stats.ackRate) +
              "resumed=\(stats.sessionResumed ? 1 : 0) " +
              "tickets=\(stats.sessionTicketsReceived) " +
              "key_updates=\(stats.keyUpdates) key_reads=\(stats.keyUpdateReads) " +
              "migrations=\(stats.pathMigrations) cid_rotations=\(stats.connectionIDRotations)")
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

    /// 连接迁移与 CID 轮换。mode=deny 时服务端设置 disable_active_migration，
    /// 客户端必须拒绝迁移并继续用旧路径。
    private static func runMigrationTest(connection: SwiftQUICConnection,
                                         mode: String) async throws {
        try await runEchoTest(connection: connection, streamIndex: 0,
                              byteCount: 16 * 1024)
        if mode == "deny" {
            let waiter = HandshakeWaiter()
            connection.migrateToNewPath(timeout: 3) { waiter.finish($0) }
            do {
                try await withTimeout(seconds: 8) { try await waiter.wait() }
                throw QUICError.connection("disable_active_migration 下迁移没有被拒绝")
            } catch let error as QUICError {
                guard "\(error)".contains("disable_active_migration") else {
                    throw error
                }
            }
            try await runEchoTest(connection: connection, streamIndex: 1,
                                  byteCount: 16 * 1024)
            print("PASS disable_active_migration：迁移被拒绝，旧路径回显仍一致")
            return
        }

        let waiter = HandshakeWaiter()
        connection.migrateToNewPath(timeout: 5) { waiter.finish($0) }
        try await withTimeout(seconds: 10) { try await waiter.wait() }
        try await Task.sleep(nanoseconds: 300_000_000)
        try await runEchoTest(connection: connection, streamIndex: 1,
                              byteCount: 32 * 1024)
        let rotation = connection.rotateConnectionID()
        switch rotation {
        case .success:
            break
        case .failure(let error):
            throw error
        }
        try await Task.sleep(nanoseconds: 150_000_000)
        try await runEchoTest(connection: connection, streamIndex: 2,
                              byteCount: 32 * 1024)
        let stats = connection.statistics()
        guard stats.pathMigrations >= 1 else {
            throw QUICError.connection("没有完成路径迁移")
        }
        guard stats.connectionIDRotations >= 2 else {
            throw QUICError.connection("CID 轮换次数不足")
        }
        print("PASS 连接迁移：migrations=\(stats.pathMigrations) "
              + "cid_rotations=\(stats.connectionIDRotations)，迁移前后回显一致")
    }

    /// 1-RTT Key Update：客户端主动更新 + 服务端在回显 32 KB 后主动更新。
    private static func runKeyUpdateTest(connection: SwiftQUICConnection) async throws {
        try await runEchoTest(connection: connection, streamIndex: 0,
                              byteCount: 8 * 1024)
        connection.initiateKeyUpdate()
        try await Task.sleep(nanoseconds: 300_000_000)
        // 这条 64 KB 会跨过服务端的 --key-update-after-bytes 阈值，
        // 覆盖「对端发起 Key Update，客户端切读密钥并同步写密钥」。
        try await runEchoTest(connection: connection, streamIndex: 1,
                              byteCount: 64 * 1024)
        try await Task.sleep(nanoseconds: 100_000_000)
        try await runEchoTest(connection: connection, streamIndex: 2,
                              byteCount: 16 * 1024)
        let stats = connection.statistics()
        guard stats.keyUpdates >= 1 else {
            throw QUICError.connection("没有发起过 Key Update")
        }
        guard stats.keyUpdateReads >= 1 else {
            throw QUICError.connection("没有观察到对端的 Key Phase 变化")
        }
        print("PASS Key Update：write=\(stats.keyUpdates) "
              + "read=\(stats.keyUpdateReads)，跨更新回显 8/64/16 KB 一致")
    }

    /// 0-RTT / 会话恢复：第一条连接拿 ticket，第二条连接用缓存的
    /// SSL_SESSION + transport parameters 在握手完成前发数据。
    private static func runEarlyDataTest(host: String, port: UInt16,
                                         alpn: String, mode: String,
                                         cacheDirectory: URL?) async throws {
        let cache = QUICSessionCache(directory: cacheDirectory)

        var firstConfig = SwiftQUICConnection.Configuration(alpn: [alpn])
        firstConfig.serverName = "localhost"
        firstConfig.insecure = true
        firstConfig.idleTimeout = 20
        firstConfig.sessionCache = cache
        let first = SwiftQUICConnection(host: host, port: port,
                                        configuration: firstConfig)
        do {
            try await connect(first)
            print("PASS 首次完整握手（准备 session ticket）")
            try await runEchoTest(connection: first, streamIndex: 0,
                                  byteCount: 1024)
            var waited = 0.0
            while first.statistics().sessionTicketsReceived == 0, waited < 5 {
                try await Task.sleep(nanoseconds: 50_000_000)
                waited += 0.05
            }
            let tickets = first.statistics().sessionTicketsReceived
            guard tickets > 0 else {
                throw QUICError.connection("没有收到 NewSessionTicket")
            }
            print("PASS 收到 NewSessionTicket（\(tickets) 张）")
        } catch {
            first.close()
            throw error
        }
        first.close()

        // 配置了目录时换一个全新 cache 实例，验证 ticket 真的落盘并可读。
        let secondCache: QUICSessionCache
        if let cacheDirectory {
            secondCache = QUICSessionCache(directory: cacheDirectory)
            guard secondCache.entry(host: host, port: port, alpn: alpn,
                                    serverName: "localhost",
                                    policy: firstConfig.sessionCachePolicyTag) != nil else {
                throw QUICError.connection("session ticket 没有落盘或读不回来")
            }
            print("PASS session ticket 落盘后可重新加载")
        } else {
            secondCache = cache
        }

        var secondConfig = SwiftQUICConnection.Configuration(alpn: [alpn])
        secondConfig.serverName = "localhost"
        secondConfig.insecure = true
        secondConfig.idleTimeout = 20
        secondConfig.sessionCache = secondCache
        secondConfig.enableEarlyData = true
        let second = SwiftQUICConnection(host: host, port: port,
                                         configuration: secondConfig)
        do {
            // 先同步调用 start（只投递到连接队列），再 openStream；连接队列
            // 的 FIFO 保证 beginHandshake 已执行，0-RTT 密钥已就绪。
            let waiter = HandshakeWaiter()
            second.start { result in waiter.finish(result) }
            let stream = second.openStream()
            let payload = pattern(count: 8192, seed: 0xEE)
            try await sendAll(stream, payload)
            stream.finishSend()
            try await withTimeout(seconds: 20) { try await waiter.wait() }
            print("PASS 恢复连接的握手完成")

            var received = Data()
            while received.count < payload.count {
                let (chunk, eof, error) = try await receiveSome(
                    stream, maximumLength: min(64 * 1024,
                                               payload.count - received.count))
                if let error { throw error }
                if let chunk { received.append(chunk) }
                if eof { break }
            }
            guard received == payload else {
                throw QUICError.connection(
                    "0-RTT 回显不一致：发送 \(payload.count) 字节，收到 \(received.count) 字节")
            }

            let stats = second.statistics()
            guard stats.sessionResumed else {
                throw QUICError.connection("第二次握手没有恢复 TLS session")
            }
            guard stats.earlyDataOffered else {
                throw QUICError.connection("TLS 没有提供 0-RTT 密钥")
            }
            guard stats.earlyDataBytesSent > 0 else {
                throw QUICError.connection("没有在 0-RTT 阶段发出数据")
            }
            if mode == "accept" {
                guard stats.earlyDataAccepted, !stats.earlyDataRejected else {
                    throw QUICError.connection("期望 0-RTT 被接受，实际被拒绝")
                }
            } else {
                guard stats.earlyDataRejected, !stats.earlyDataAccepted else {
                    throw QUICError.connection("期望 0-RTT 被拒绝，实际被接受")
                }
            }
            print(String(
                format: "PASS 0-RTT %@：resumed=1 offered=1 early_bytes=%d "
                    + "accepted=%@ rejected=%@，数据回显一致",
                mode, stats.earlyDataBytesSent,
                stats.earlyDataAccepted ? "1" : "0",
                stats.earlyDataRejected ? "1" : "0"))
        } catch {
            second.close()
            throw error
        }
        second.close()
    }

    /// 固定字节数的回显吞吐基准。Brutal 下额外断言吞吐接近配置速率
    /// （不会因为丢包降速），以及 pacing 真的限制了上限。
    private static func runBenchmark(connection: SwiftQUICConnection,
                                     configuration: SwiftQUICConnection.Configuration,
                                     byteCount: Int,
                                     requireLoss: Bool) async throws {
        let stream = connection.openStream()
        let payload = pattern(count: byteCount, seed: 0x5b)
        let started = DispatchTime.now().uptimeNanoseconds
        try await withTimeout(seconds: 120) {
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
                    "基准回显不一致：发送 \(payload.count) 字节，收到 \(received.count) 字节")
            }
        }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds - started) / 1e9
        let stats = connection.statistics()
        let throughput = Double(byteCount) / max(elapsed, 0.000_001)
        let target = configuration.congestionControl == .brutal
            ? Double(configuration.brutalTXRate) / 8 : 0
        print(String(
            format: "BENCH cc=%@ bytes=%d seconds=%.3f throughput=%.2fMiB/s "
                + "target=%.2fMiB/s lost=%d pto=%d srtt=%.1fms cwnd=%d ack_rate=%.2f",
            stats.congestionControl, byteCount, elapsed,
            throughput / 1024 / 1024, target / 1024 / 1024,
            stats.packetsLost, stats.ptoCount, stats.smoothedRTT * 1000,
            stats.congestionWindow, stats.ackRate))
        if configuration.congestionControl == .brutal, !requireLoss {
            guard throughput >= 0.5 * target else {
                throw QUICError.connection(String(
                    format: "Brutal 吞吐 %.2fMiB/s 低于固定速率的 50%%",
                    throughput / 1024 / 1024))
            }
            guard throughput <= 2.0 * target else {
                throw QUICError.connection(String(
                    format: "Brutal 吞吐 %.2fMiB/s 超过固定速率 2 倍，pacing 未生效",
                    throughput / 1024 / 1024))
            }
        }
        if requireLoss {
            // 丢包下应用层吞吐受对端（aioquic NewReno）恢复速度影响，
            // 固定发送速率由脚本对 qlog 的 SENDRATE 断言验证。
            guard stats.packetsLost > 0 else {
                throw QUICError.connection("丢包注入下没有观察到丢包，验证无效")
            }
        }
        print(String(format: "PASS 吞吐 cc=%@ %.2fMiB/s（%d 字节 / %.3f 秒）",
                     stats.congestionControl, throughput / 1024 / 1024,
                     byteCount, elapsed))
    }

    /// RFC 9221 DATAGRAM：发送/接收、与流数据分离、max_datagram_frame_size。
    private static func runDatagramTest(connection: SwiftQUICConnection) async throws {
        let endpoint = connection.openDatagramTransport()
        let limit = endpoint.maxDatagramSize
        guard limit > 0 else {
            throw QUICError.connection("对端没有协商 max_datagram_frame_size")
        }

        // 超限的载荷必须被拒绝（服务端 TP 的 max_datagram_frame_size）。
        do {
            try await datagramSend(endpoint,
                                   Data(repeating: 0x41, count: limit + 1))
            throw QUICError.connection("超过 max_datagram_frame_size 的 DATAGRAM 没有被拒绝")
        } catch let error as QUICError {
            if case .connection(let message) = error,
               message.contains("超过上限") {
                // 预期
            } else {
                throw error
            }
        }

        // 与流数据分离：先让一条流的数据在途，同时收发 DATAGRAM。
        let stream = connection.openStream()
        let streamPayload = pattern(count: 4096, seed: 0x7c)
        try await sendAll(stream, streamPayload)
        stream.finishSend()

        let sizes = [1, 17, 512, 1100]
        var messages: [Data] = []
        for (index, size) in sizes.enumerated() {
            messages.append(pattern(count: min(size, limit), seed: UInt8(index & 0xff)))
        }
        for message in messages {
            try await datagramSend(endpoint, message)
        }
        for message in messages {
            let echoed = try await withTimeout(seconds: 10) {
                try await datagramReceive(endpoint)
            }
            guard echoed == message else {
                throw QUICError.connection(
                    "DATAGRAM 回显不一致：发送 \(message.count) 字节，收到 \(echoed.count) 字节")
            }
        }

        // 连续多个数据报保持边界与顺序。
        var burst: [Data] = []
        for index in 0..<32 {
            burst.append(pattern(count: 8 + index * 7, seed: UInt8(index & 0xff)))
        }
        for message in burst {
            try await datagramSend(endpoint, message)
        }
        for message in burst {
            let echoed = try await withTimeout(seconds: 10) {
                try await datagramReceive(endpoint)
            }
            guard echoed == message else {
                throw QUICError.connection("连续 DATAGRAM 回显不一致")
            }
        }

        // 流数据没被 DATAGRAM 影响。
        var received = Data()
        while received.count < streamPayload.count {
            let (chunk, eof, error) = try await receiveSome(
                stream, maximumLength: min(64 * 1024, streamPayload.count - received.count))
            if let error { throw error }
            if let chunk { received.append(chunk) }
            if eof { break }
        }
        guard received == streamPayload else {
            throw QUICError.connection("DATAGRAM 与流并行时流回显不一致")
        }
        endpoint.close()
        print("PASS DATAGRAM 回显（\(messages.count) 条 + \(burst.count) 条连续，"
              + "上限 \(limit) 字节，与流数据并行）")
    }

    private static func datagramSend(_ endpoint: SwiftQUICDatagramTransport,
                                     _ data: Data) async throws {
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            endpoint.send(data) { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }

    private static func datagramReceive(_ endpoint: SwiftQUICDatagramTransport) async throws
        -> Data {
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Data, Error>) in
            endpoint.receive { data, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let data {
                    continuation.resume(returning: data)
                } else {
                    continuation.resume(throwing: QUICError.connection("DATAGRAM 为空"))
                }
            }
        }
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

    /// 等待 start 的 completion，同时允许在等待前先发 0-RTT 数据。
    private final class HandshakeWaiter: @unchecked Sendable {
        private let lock = NSLock()
        private var result: Result<Void, Error>?
        private var continuation: CheckedContinuation<Void, Error>?

        func finish(_ result: Result<Void, Error>) {
            lock.lock()
            if let continuation {
                self.continuation = nil
                lock.unlock()
                continuation.resume(with: result)
            } else {
                self.result = result
                lock.unlock()
            }
        }

        func wait() async throws {
            try await withCheckedThrowingContinuation {
                (continuation: CheckedContinuation<Void, Error>) in
                lock.lock()
                if let result {
                    self.result = nil
                    lock.unlock()
                    continuation.resume(with: result)
                } else {
                    self.continuation = continuation
                    lock.unlock()
                }
            }
        }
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
