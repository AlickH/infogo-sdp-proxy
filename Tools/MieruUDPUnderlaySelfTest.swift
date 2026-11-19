import Foundation
import Network

/// mieru UDP 传输（PacketUnderlay）自检探针。
///
/// 由 scripts/run-mieru-udp-underlay-selftest.sh 驱动，每个 phase 用真实
/// mihomo mieru inbound + 本机 echo 服务端到端验证：
///
/// - matrix：   TCP 回显 64/1200/8192/65536B（每档新连接）+ SOCKS5 UDP ASSOCIATE
///              32/1200B（走同一 transport），打印耗时与重传次数；
/// - stability：同一条长连接 100×64B + 1MB；
/// - loss：     经丢包 UDP 代理，要求数据完整且确实发生重传（retransmissions > 0）；
/// - reorder：  经延迟/乱序 UDP 代理，要求数据完整（验证 recvBuf 排序）；
/// - errors：   非法 transport / 非法 mtu / UDP+lowEntropy / 非法 port-range 明确拒绝；
/// - expect-fail：跨 transport 或端口不通时必须快速失败，不能假成功或挂死；
/// - port-range：客户端 port-range 随机选端口，多次连接均成功。
@main
struct MieruUDPUnderlaySelfTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        let phase = env["MIERU_PHASE"] ?? "matrix"
        let transportText = (env["MIERU_TRANSPORT"] ?? "UDP").uppercased()
        let user = env["MIERU_USER"] ?? "mieru-self"
        let password = env["MIERU_PASS"] ?? "mieru-self-pass"
        let pattern = (env["MIERU_TRAFFIC_PATTERN"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let mtu = (env["MIERU_MTU"] ?? "").trimmingCharacters(in: .whitespaces)
        let timeout = Double(env["MIERU_TIMEOUT"] ?? "15") ?? 15

        guard let transport = parseTransport(transportText) else {
            print("FAIL 未知 MIERU_TRANSPORT=\(transportText)")
            exit(1)
        }

        func makeConfig() throws -> MieruClientConfig {
            var port: UInt16?
            if let text = env["MIERU_PORT"], let value = UInt16(text), value > 0 {
                port = value
            }
            var range: ClosedRange<UInt16>?
            if let text = env["MIERU_PORT_RANGE"] {
                range = parsePortRange(text)
            }
            guard let chosen = port ?? range.map({ UInt16.random(in: $0) }) else {
                throw DialerError.badConfig("缺少 MIERU_PORT 或 MIERU_PORT_RANGE")
            }
            var config = MieruClientConfig(server: env["MIERU_SERVER"] ?? "127.0.0.1",
                                           port: chosen, username: user, password: password,
                                           transport: transport)
            if !pattern.isEmpty {
                guard let parsed = MieruTrafficPattern.parse(pattern) else {
                    throw DialerError.badConfig("traffic-pattern 解析失败")
                }
                config.trafficPattern = parsed
            }
            if !mtu.isEmpty {
                guard let parsed = Int(mtu) else {
                    throw DialerError.badConfig("mtu 非法")
                }
                config.mtu = parsed
            }
            return config
        }

        // watchdog：任何阶段卡死都明确 FAIL 而不是无限等待。
        let maxSeconds = Double(env["MIERU_MAX_SECONDS"] ?? "180") ?? 180
        let watchdogPhase = phase
        let watchdog = Thread {
            let deadline = Date().addingTimeInterval(maxSeconds)
            while Date() < deadline {
                Thread.sleep(forTimeInterval: 1)
            }
            print("FAIL \(watchdogPhase) 超过 \(Int(maxSeconds))s 未完成（watchdog 超时）")
            exit(2)
        }
        watchdog.name = "mieru-probe-watchdog"
        watchdog.start()

        do {
            switch phase {
            case "matrix":
                try runMatrix(makeConfig: makeConfig, env: env, transport: transport,
                              timeout: timeout)
            case "stability":
                try runStability(makeConfig: makeConfig, env: env, transport: transport,
                                 timeout: timeout)
            case "dialer":
                try runDialerPath(env: env, transport: transport)
            case "idle":
                try runIdle(makeConfig: makeConfig, env: env, transport: transport,
                            timeout: timeout)
            case "loss":
                try runEchoSizes(makeConfig: makeConfig, env: env, transport: transport,
                                 timeout: timeout, sizes: [64, 1200, 8192],
                                 requireRetransmission: true)
            case "reorder":
                try runEchoSizes(makeConfig: makeConfig, env: env, transport: transport,
                                 timeout: timeout, sizes: [1200, 8192, 65536],
                                 requireRetransmission: false)
            case "errors":
                try runErrorConfigs(user: user, password: password, transport: transport)
            case "expect-fail":
                try runExpectFail(makeConfig: makeConfig, env: env, timeout: timeout)
            case "port-range":
                try runPortRange(makeConfig: makeConfig, env: env, timeout: timeout)
            default:
                throw DialerError.badConfig("未知 MIERU_PHASE=\(phase)")
            }
        } catch {
            print("FAIL \(phase): \(error)")
            exit(1)
        }
        exit(0)
    }

    // MARK: - 各 phase

    private static func runMatrix(makeConfig: () throws -> MieruClientConfig,
                                  env: [String: String], transport: MieruTransport,
                                  timeout: TimeInterval) throws {
        guard let tcpPort = UInt16(env["MIERU_TCP_TARGET_PORT"] ?? ""),
              let udpPort = UInt16(env["MIERU_UDP_TARGET_PORT"] ?? "") else {
            throw DialerError.badConfig("缺少 MIERU_TCP_TARGET_PORT / MIERU_UDP_TARGET_PORT")
        }
        for size in [64, 1200, 8192, 65536] {
            let started = Date()
            let payload = makePayload(size)
            let session = try MieruClient.connectApp(try makeConfig(), targetHost: "127.0.0.1",
                                                     targetPort: tcpPort, timeout: timeout)
            let statsBefore = retransmissionCount(session)
            try session.writeApp(payload)
            let echoed = try readExactly(session, count: payload.count)
            guard echoed == payload else {
                throw DialerError.transport("TCP 回显不一致：\(size)B")
            }
            let statsAfter = retransmissionCount(session)
            session.cancel()
            let elapsed = Int(Date().timeIntervalSince(started) * 1000)
            print("PASS transport=\(transport.rawValue) tcp-echo \(size)B \(elapsed)ms"
                  + " retrans=\(statsAfter - statsBefore)")
        }

        let dialer = makeDialer(env, transport: transport)
        for size in [32, 1200] {
            let payload = makePayload(size)
            let started = Date()
            guard let flow = dialer.udpTransport(host: "127.0.0.1", port: udpPort,
                                                 queue: .global()) else {
                throw DialerError.transport("UDP ASSOCIATE 会话建立失败")
            }
            defer { flow.close() }
            if let error = flow.send(payload, host: "127.0.0.1", port: udpPort) {
                throw DialerError.transport("UDP \(size)B 发送失败：\(error)")
            }
            guard let reply = flow.receive() else {
                throw DialerError.transport("UDP \(size)B 未收到回显")
            }
            guard reply.payload == payload else {
                throw DialerError.transport("UDP \(size)B 回显不一致")
            }
            guard reply.address == "127.0.0.1:\(udpPort)" else {
                throw DialerError.transport("UDP \(size)B 源地址错误：\(reply.address)")
            }
            let elapsed = Int(Date().timeIntervalSince(started) * 1000)
            print("PASS transport=\(transport.rawValue) udp-associate \(size)B \(elapsed)ms")
        }
    }

    private static func runStability(makeConfig: () throws -> MieruClientConfig,
                                     env: [String: String], transport: MieruTransport,
                                     timeout: TimeInterval) throws {
        guard let tcpPort = UInt16(env["MIERU_TCP_TARGET_PORT"] ?? "") else {
            throw DialerError.badConfig("缺少 MIERU_TCP_TARGET_PORT")
        }
        let config = try makeConfig()
        let started = Date()
        let session = try MieruClient.connectApp(config, targetHost: "127.0.0.1",
                                                 targetPort: tcpPort, timeout: timeout)
        for index in 0..<100 {
            let payload = makePayload(64, seed: UInt8(index & 0xFF))
            try session.writeApp(payload)
            let echoed = try readExactly(session, count: payload.count)
            guard echoed == payload else {
                throw DialerError.transport("稳定性第 \(index) 次 64B 回显不一致")
            }
        }
        let large = makePayload(1024 * 1024)
        let largeStarted = Date()
        try session.writeApp(large)
        let echoedLarge = try readExactly(session, count: large.count)
        guard echoedLarge == large else {
            throw DialerError.transport("1MB 回显不一致")
        }
        let largeElapsed = Int(Date().timeIntervalSince(largeStarted) * 1000)
        session.cancel()
        let elapsed = Int(Date().timeIntervalSince(started) * 1000)
        let detail = retransmissionDetail(session)
        print("PASS transport=\(transport.rawValue) stability 100x64B+1MB \(elapsed)ms"
              + " (1MB \(largeElapsed)ms) retrans=\(detail.own) dup=\(detail.duplicate)")
    }

    /// 生产路径：MieruDialer.connect → MieruProxyStream（含 UDP transport 的会话选择）。
    private static func runDialerPath(env: [String: String],
                                      transport: MieruTransport) throws {
        guard let tcpPort = UInt16(env["MIERU_TCP_TARGET_PORT"] ?? "") else {
            throw DialerError.badConfig("缺少 MIERU_TCP_TARGET_PORT")
        }
        let timeout = Double(env["MIERU_TIMEOUT"] ?? "15") ?? 15
        let dialer = makeDialer(env, transport: transport)
        let dialSem = DispatchSemaphore(value: 0)
        let dialResult = LockedBox<Result<ProxyStream, Error>?>(nil)
        dialer.connect(host: "127.0.0.1", port: tcpPort, queue: .global()) { result in
            dialResult.value = result
            dialSem.signal()
        }
        guard dialSem.wait(timeout: .now() + timeout + 2) == .success,
              let result = dialResult.value else {
            throw DialerError.transport("MieruDialer.connect 未在超时内回调")
        }
        let stream: ProxyStream
        switch result {
        case .success(let value): stream = value
        case .failure(let error): throw DialerError.transport("MieruDialer.connect 失败：\(error)")
        }
        defer { stream.cancel() }

        let payload = makePayload(65536)
        let sendSem = DispatchSemaphore(value: 0)
        let sendError = LockedBox<Error?>(nil)
        stream.send(payload) { error in
            sendError.value = error
            sendSem.signal()
        }
        guard sendSem.wait(timeout: .now() + timeout) == .success else {
            throw DialerError.transport("ProxyStream.send 超时")
        }
        if let error = sendError.value {
            throw DialerError.transport("ProxyStream.send 失败：\(error)")
        }
        var received = Data()
        while received.count < payload.count {
            let recvSem = DispatchSemaphore(value: 0)
            let box = LockedBox<(Data?, Bool, Error?)>((nil, true, nil))
            stream.receive(maximumLength: payload.count - received.count) { data, done, error in
                box.value = (data, done, error)
                recvSem.signal()
            }
            guard recvSem.wait(timeout: .now() + timeout) == .success else {
                throw DialerError.transport("ProxyStream.receive 超时（\(received.count)/\(payload.count)B）")
            }
            let (data, done, error) = box.value
            if let error {
                throw DialerError.transport("ProxyStream.receive 失败：\(error)")
            }
            if let data { received.append(data) }
            if done && data?.isEmpty != false {
                throw DialerError.transport("ProxyStream 提前 EOF（\(received.count)/\(payload.count)B）")
            }
        }
        guard received == payload else {
            throw DialerError.transport("生产路径 65536B 回显不一致")
        }
        print("PASS transport=\(transport.rawValue) dialer-path MieruDialer.connect+ProxyStream 65536B 回显一致")
    }

    /// 空闲保活：超过服务端 60s idle session 清理周期仍能收发（验证客户端心跳 ACK）。
    private static func runIdle(makeConfig: () throws -> MieruClientConfig,
                                env: [String: String], transport: MieruTransport,
                                timeout: TimeInterval) throws {
        guard let tcpPort = UInt16(env["MIERU_TCP_TARGET_PORT"] ?? "") else {
            throw DialerError.badConfig("缺少 MIERU_TCP_TARGET_PORT")
        }
        guard transport == .udp else {
            throw DialerError.badConfig("idle phase 只用于 UDP transport")
        }
        let idleSeconds = Double(env["MIERU_IDLE_SECONDS"] ?? "65") ?? 65
        let session = try MieruClient.connectApp(try makeConfig(), targetHost: "127.0.0.1",
                                                 targetPort: tcpPort, timeout: timeout)
        guard let packet = session as? MieruPacketSession else {
            throw DialerError.transport("idle phase 未拿到 MieruPacketSession")
        }
        let sentBefore = packet.diagnostics().sent
        Thread.sleep(forTimeInterval: idleSeconds)
        let sentDelta = packet.diagnostics().sent - sentBefore
        let expectedHeartbeats = Int(idleSeconds / 5) - 1
        guard sentDelta >= expectedHeartbeats else {
            throw DialerError.transport(
                "空闲 \(Int(idleSeconds))s 只发出 \(sentDelta) 个数据报，心跳未按 5s 发送")
        }
        let payload = makePayload(64)
        try session.writeApp(payload)
        let echoed = try readExactly(session, count: payload.count)
        guard echoed == payload else {
            throw DialerError.transport("空闲 \(Int(idleSeconds))s 后回显不一致")
        }
        session.cancel()
        print("PASS transport=UDP idle \(Int(idleSeconds))s 保活成功（心跳 \(sentDelta) 个数据报）")
    }

    private static func runEchoSizes(makeConfig: () throws -> MieruClientConfig,
                                     env: [String: String], transport: MieruTransport,
                                     timeout: TimeInterval, sizes: [Int],
                                     requireRetransmission: Bool) throws {
        guard let tcpPort = UInt16(env["MIERU_TCP_TARGET_PORT"] ?? "") else {
            throw DialerError.badConfig("缺少 MIERU_TCP_TARGET_PORT")
        }
        var totalRetransmissions = 0
        for size in sizes {
            let config = try makeConfig()
            let started = Date()
            let session = try MieruClient.connectApp(config, targetHost: "127.0.0.1",
                                                     targetPort: tcpPort, timeout: timeout)
            let payload = makePayload(size)
            try session.writeApp(payload)
            let echoed = try readExactly(session, count: payload.count)
            guard echoed == payload else {
                throw DialerError.transport("\(size)B 回显不一致（数据完整性失败）")
            }
            let detail = retransmissionDetail(session)
            totalRetransmissions += detail.total
            session.cancel()
            let elapsed = Int(Date().timeIntervalSince(started) * 1000)
            print("PASS transport=\(transport.rawValue) impaired-echo \(size)B \(elapsed)ms"
                  + " retrans=\(detail.own) dup=\(detail.duplicate)")
        }
        if requireRetransmission {
            guard totalRetransmissions > 0 else {
                throw DialerError.transport("丢包阶段没有发生重传，丢包代理可能未生效")
            }
            print("PASS transport=\(transport.rawValue) 丢包阶段重传次数=\(totalRetransmissions)")
        }
    }

    private static func runPortRange(makeConfig: () throws -> MieruClientConfig,
                                     env: [String: String], timeout: TimeInterval) throws {
        guard let tcpPort = UInt16(env["MIERU_TCP_TARGET_PORT"] ?? "") else {
            throw DialerError.badConfig("缺少 MIERU_TCP_TARGET_PORT")
        }
        for attempt in 0..<3 {
            let config = try makeConfig()
            let session = try MieruClient.connectApp(config, targetHost: "127.0.0.1",
                                                     targetPort: tcpPort, timeout: timeout)
            let payload = makePayload(8192, seed: UInt8(attempt))
            try session.writeApp(payload)
            let echoed = try readExactly(session, count: payload.count)
            guard echoed == payload else {
                throw DialerError.transport("port-range 第 \(attempt + 1) 次回显不一致")
            }
            session.cancel()
            print("PASS port-range 第 \(attempt + 1) 次连接 port=\(config.port) 8192B 回显一致")
        }
    }

    private static func runErrorConfigs(user: String, password: String,
                                        transport: MieruTransport) throws {
        let base: [String: String] = [
            "server": "127.0.0.1",
            "port": "9",
            "username": user,
            "password": password,
        ]

        func expectRejected(_ label: String, _ overrides: [String: String]) throws {
            var config = base
            for (key, value) in overrides { config[key] = value }
            guard !MieruDialer.supports(config: config) else {
                throw DialerError.badConfig("\(label)：supports() 未拒绝非法配置")
            }
            let dialer = MieruDialer(name: "mieru-errors", config: config)
            let sem = DispatchSemaphore(value: 0)
            let failure = LockedBox<Error?>(nil)
            dialer.connect(host: "127.0.0.1", port: 9, queue: .global()) { result in
                if case .success = result {
                    failure.value = DialerError.badConfig("\(label)：非法配置竟连接成功")
                } else if case .failure(let error) = result {
                    failure.value = error
                }
                sem.signal()
            }
            if sem.wait(timeout: .now() + 5) == .timedOut {
                throw DialerError.badConfig("\(label)：非法配置未在 5s 内被拒绝（挂死）")
            }
            if failure.value == nil {
                throw DialerError.badConfig("\(label)：非法配置没有返回错误")
            }
            print("PASS error-config \(label) 明确拒绝")
        }

        try expectRejected("transport=QUIC", ["transport": "QUIC"])
        try expectRejected("transport=SOCKS5", ["transport": "socks5"])
        try expectRejected("mtu=64", ["transport": "UDP", "mtu": "64"])
        try expectRejected("mtu=9000", ["transport": "UDP", "mtu": "9000"])
        try expectRejected("udp+lowEntropy", ["transport": "UDP",
                                              "traffic-pattern": "MgQIAxAD"])
        try expectRejected("missing-port", ["port": ""])
        try expectRejected("bad-port-range", ["port": "", "port-range": "100-"])

        // 合法配置必须被接受。
        var valid = base
        valid["transport"] = transport.rawValue
        guard MieruDialer.supports(config: valid) else {
            throw DialerError.badConfig("合法 transport=\(transport.rawValue) 被 supports() 拒绝")
        }
        print("PASS error-config 合法配置 transport=\(transport.rawValue) 被接受")
    }

    private static func runExpectFail(makeConfig: () throws -> MieruClientConfig,
                                      env: [String: String], timeout: TimeInterval) throws {
        guard let tcpPort = UInt16(env["MIERU_TCP_TARGET_PORT"] ?? "") else {
            throw DialerError.badConfig("缺少 MIERU_TCP_TARGET_PORT")
        }
        let started = Date()
        var unexpectedlySucceeded = false
        var failure: Error?
        do {
            let session = try MieruClient.connectApp(try makeConfig(), targetHost: "127.0.0.1",
                                                     targetPort: tcpPort, timeout: timeout)
            let payload = makePayload(64)
            try session.writeApp(payload)
            let echoed = try readExactly(session, count: payload.count)
            session.cancel()
            if echoed == payload { unexpectedlySucceeded = true }
        } catch {
            failure = error
        }
        let elapsed = Date().timeIntervalSince(started)
        guard !unexpectedlySucceeded else {
            throw DialerError.transport("错误场景下连接/回显意外成功")
        }
        guard let failure else {
            throw DialerError.transport("错误场景下没有返回失败")
        }
        guard elapsed <= timeout + 2 else {
            throw DialerError.transport("错误场景耗时 \(Int(elapsed))s，超过上限（未快速失败）")
        }
        print("PASS expect-fail 在 \(String(format: "%.1f", elapsed))s 内明确失败：\(failure)")
    }

    // MARK: - 工具

    private static func makeDialer(_ env: [String: String],
                                   transport: MieruTransport) -> MieruDialer {
        var raw: [String: String] = [
            "server": env["MIERU_SERVER"] ?? "127.0.0.1",
            "username": env["MIERU_USER"] ?? "mieru-self",
            "password": env["MIERU_PASS"] ?? "mieru-self-pass",
            "transport": transport.rawValue,
        ]
        if let port = env["MIERU_PORT"], !port.isEmpty { raw["port"] = port }
        if let range = env["MIERU_PORT_RANGE"], !range.isEmpty { raw["port-range"] = range }
        if let pattern = env["MIERU_TRAFFIC_PATTERN"], !pattern.isEmpty {
            raw["traffic-pattern"] = pattern
        }
        if let mtu = env["MIERU_MTU"], !mtu.isEmpty { raw["mtu"] = mtu }
        return MieruDialer(name: "mieru-probe", config: raw)
    }

    private static func parseTransport(_ text: String) -> MieruTransport? {
        switch text.lowercased() {
        case "tcp": return .tcp
        case "udp": return .udp
        default: return nil
        }
    }

    private static func parsePortRange(_ text: String) -> ClosedRange<UInt16>? {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        let parts = trimmed.split(separator: "-")
        if parts.count == 1, let value = UInt16(parts[0]), value > 0 { return value...value }
        if parts.count == 2, let lo = UInt16(parts[0]), let hi = UInt16(parts[1]),
           lo > 0, hi >= lo { return lo...hi }
        return nil
    }

    private static func makePayload(_ size: Int, seed: UInt8 = 0) -> Data {
        var bytes = [UInt8](repeating: 0, count: size)
        var value = seed &* 31 &+ 7
        for index in 0..<size {
            value = value &* 13 &+ 5
            bytes[index] = value
        }
        return Data(bytes)
    }

    /// 重传证据：本端重传 + 收到的重复 segment（对端重传）之和。
    private static func retransmissionCount(_ session: any MieruAppSession) -> Int {
        retransmissionDetail(session).total
    }

    private static func retransmissionDetail(_ session: any MieruAppSession)
        -> (own: Int, duplicate: Int, total: Int) {
        guard let packet = session as? MieruPacketSession else { return (0, 0, 0) }
        let stats = packet.diagnostics()
        return (stats.retransmissions, stats.duplicateSegments,
                stats.retransmissions + stats.duplicateSegments)
    }

    /// 按字节数读完；对端提前关闭则失败。
    private static func readExactly(_ session: any MieruAppSession, count: Int) throws -> Data {
        var received = Data()
        while received.count < count {
            guard let part = try session.readApp(max: count - received.count) else {
                throw DialerError.transport("对端提前关闭（\(received.count)/\(count)B）")
            }
            received.append(part)
        }
        return received
    }
}

/// 简单的跨线程盒子（自检探针里的闭包回传）。
final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: T

    init(_ value: T) { stored = value }

    var value: T {
        get { lock.lock(); defer { lock.unlock() }; return stored }
        set { lock.lock(); stored = newValue; lock.unlock() }
    }
}
