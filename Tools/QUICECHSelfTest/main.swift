import Foundation

/// QUIC ECH 自检探针（TUIC / Hysteria2）。
///
/// 全部走生产代码：TUICDialer / Hysteria2Dialer → SwiftQUICConnection →
/// QUICTLSBridge（BoringSSL SSL_set1_ech_config_list）。探针只负责：
///   1. 把 mihomo 风格的 `ech-opts` 块选项塞给拨号器；
///   2. 回显 TCP（32/1200 字节）与 UDP，证明 ECH 之外协议本身可用；
///   3. 从 Diag 日志里断言生产路径真的记录了 `ECH_ACCEPTED=1`；
///   4. 负向用「错误 ECHConfigList / 服务端未配 ech-key」断言明确失败、
///      且失败是有界的（不是挂到握手超时）。
///
/// 由 scripts/run-quic-ech-selftest.sh 驱动，环境变量见该脚本。
struct QUICECHSelfTest {
    static let env = ProcessInfo.processInfo.environment

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let mode = env["QECH_MODE"] ?? ""
        let echVariant = env["QECH_ECH_VARIANT"] ?? "none"
        let echConfig = env["QECH_ECH_CONFIG"]
        var maps: [String: [String: String]] = [:]
        switch echVariant {
        case "config":
            maps["ech-opts"] = ["enable": "true", "config": echConfig ?? ""]
        case "no-config":
            maps["ech-opts"] = ["enable": "true"]
        case "query-server-name":
            maps["ech-opts"] = ["enable": "true",
                                "config": echConfig ?? "",
                                "query-server-name": "override.example"]
        case "bad-base64":
            maps["ech-opts"] = ["enable": "true", "config": "!!!not-base64!!!"]
        case "unknown-field":
            maps["ech-opts"] = ["enable": "true",
                                "config": echConfig ?? "",
                                "extra": "x"]
        default:
            break
        }

        // 生产路径的 ECH 证据都走 Diag：`ECH_ACCEPTED=1 server=... sni=...`。
        let evidence = Locked<[String]>([])
        Diag.sink = { tag, message in
            guard tag == "tuic" || tag == "hysteria" else { return }
            evidence.withLock { $0.append("[\(tag)] \(message)") }
        }

        let expect = env["QECH_EXPECT"] ?? "success"
        switch mode {
        case "tuic":
            runTUIC(expect: expect, maps: maps, evidence: evidence)
        case "hy2":
            runHY2(expect: expect, maps: maps, evidence: evidence)
        default:
            fail("QECH_MODE 必须是 tuic 或 hy2（收到「\(mode)」）")
        }
    }

    // MARK: - TUIC

    private static func runTUIC(expect: String, maps: [String: [String: String]],
                                evidence: Locked<[String]>) {
        guard let port = env["QECH_PORT"], let uuid = env["QECH_UUID"],
              let password = env["QECH_PASSWORD"] else {
            fail("缺少 QECH_PORT / QECH_UUID / QECH_PASSWORD")
        }
        let config: [String: String] = [
            "server": env["QECH_SERVER"] ?? "127.0.0.1",
            "port": port,
            "uuid": uuid,
            "password": password,
            "skip-cert-verify": "true",
            "alpn": "h3",
            "sni": env["QECH_SNI"] ?? "localhost",
            "quic-stack": env["QECH_STACK"] ?? "swift",
        ]
        let dialer = TUICDialer(name: "quic-ech-selftest", config: config, maps: maps)
        let label = env["QECH_LABEL"] ?? "TUIC"
        if expect != "success" {
            expectFailure(label: label, expect: expect) { done in
                dialer.connect(host: "127.0.0.1",
                               port: UInt16(env["QECH_TCP_PORT"] ?? "19999")!,
                               queue: .global()) { result in
                    done(result)
                }
            }
        }
        tcpEcho(label: label, dialer: dialer)
        udpEcho(label: label, transport: dialer.udpTransport(
            host: "127.0.0.1",
            port: UInt16(env["QECH_UDP_PORT"] ?? "19999")!, queue: .global()))
        assertEvidence(label: label, evidence: evidence)
        print("PASS \(label)")
        exit(0)
    }

    // MARK: - Hysteria2

    private static func runHY2(expect: String, maps: [String: [String: String]],
                               evidence: Locked<[String]>) {
        guard let port = env["QECH_PORT"], let auth = env["QECH_AUTH"] else {
            fail("缺少 QECH_PORT / QECH_AUTH")
        }
        let config: [String: String] = [
            "server": env["QECH_SERVER"] ?? "127.0.0.1",
            "port": port,
            "password": auth,
            "skip-cert-verify": "true",
            "sni": env["QECH_SNI"] ?? "localhost",
        ]
        let dialer = Hysteria2Dialer(name: "quic-ech-selftest", config: config,
                                     maps: maps)
        let label = env["QECH_LABEL"] ?? "Hysteria2"
        if expect != "success" {
            expectFailure(label: label, expect: expect) { done in
                dialer.connect(host: "127.0.0.1",
                               port: UInt16(env["QECH_TCP_PORT"] ?? "19999")!,
                               queue: .global()) { result in
                    done(result)
                }
            }
        }
        tcpEcho(label: label, dialer: dialer)
        udpEcho(label: label, transport: dialer.udpTransport(
            host: "127.0.0.1",
            port: UInt16(env["QECH_UDP_PORT"] ?? "19999")!, queue: .global()))
        assertEvidence(label: label, evidence: evidence)
        print("PASS \(label)")
        exit(0)
    }

    // MARK: - 负向断言

    /// 拨号必须失败：`fail-config` 是配置解析阶段（不建连，必须瞬时失败），
    /// `fail-handshake` 是真实握手失败（必须有界，不能挂到超时）。
    private static func expectFailure(label: String, expect: String,
                                      start: (@escaping (Result<ProxyStream, Error>) -> Void) -> Void) {
        let match = env["QECH_FAIL_MATCH"] ?? "ECH"
        let maxSeconds = Double(env["QECH_MAX_SECONDS"] ?? "15") ?? 15
        let box = Locked<Result<ProxyStream, Error>?>(nil)
        let semaphore = DispatchSemaphore(value: 0)
        let started = DispatchTime.now().uptimeNanoseconds
        start { result in
            box.withLock { $0 = result }
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + maxSeconds) == .timedOut {
            fail("\(label)：负向用例在 \(maxSeconds)s 内没有失败（失败必须是有界的）")
        }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds - started) / 1_000_000_000
        guard let result = box.value else { fail("\(label)：没有回调结果") }
        switch result {
        case .success:
            fail("\(label)：期望失败，实际拨号成功（静默降级）")
        case .failure(let error):
            let message = "\(error)"
            print(String(format: "  失败（%.2fs）：%@", elapsed, message))
            guard message.contains(match) else {
                fail("\(label)：失败原因里没有「\(match)」：\(message)")
            }
            if expect == "fail-config" {
                guard elapsed < 2 else {
                    fail(String(format: "%@：配置错误应立即失败，实际 %.2fs（可能建连了）",
                                label, elapsed))
                }
            }
            print("PASS \(label)（有界失败，\(String(format: "%.2fs", elapsed))）")
            exit(0)
        }
    }

    // MARK: - 回显

    private static func tcpEcho(label: String, dialer: TUICDialer) {
        tcpEcho(label: label) { host, port, queue, completion in
            dialer.connect(host: host, port: port, queue: queue) { result in
                switch result {
                case .success(let stream): completion(.success(stream))
                case .failure(let error): completion(.failure(error))
                }
            }
        }
    }

    private static func tcpEcho(label: String, dialer: Hysteria2Dialer) {
        tcpEcho(label: label) { host, port, queue, completion in
            dialer.connect(host: host, port: port, queue: queue) { result in
                switch result {
                case .success(let stream): completion(.success(stream))
                case .failure(let error): completion(.failure(error))
                }
            }
        }
    }

    private static func tcpEcho(
        label: String,
        connect: (String, UInt16, DispatchQueue,
                  @escaping (Result<ProxyStream, Error>) -> Void) -> Void) {
        guard let port = UInt16(env["QECH_TCP_PORT"] ?? "19999") else {
            fail("\(label)：QECH_TCP_PORT 非法")
        }
        let sizes = (env["QECH_SIZES"] ?? "32,1200")
            .split(separator: ",").compactMap { Int($0) }
        guard !sizes.isEmpty else { fail("\(label)：QECH_SIZES 为空") }
        for size in sizes {
            let box = Locked<Result<ProxyStream, Error>?>(nil)
            let semaphore = DispatchSemaphore(value: 0)
            connect("127.0.0.1", port, .global()) { result in
                box.withLock { $0 = result }
                semaphore.signal()
            }
            guard semaphore.wait(timeout: .now() + 20) == .success,
                  let result = box.value else {
                fail("\(label)：TCP \(size)B 拨号超时")
            }
            guard case .success(let stream) = result else {
                if case .failure(let error) = result {
                    fail("\(label)：TCP \(size)B 拨号失败：\(error)")
                }
                fail("\(label)：TCP \(size)B 拨号无结果")
            }
            defer { stream.cancel() }
            var payload = Data(count: size)
            payload.withUnsafeMutableBytes { raw in
                for i in 0..<raw.count { raw[i] = UInt8((i &* 31 &+ 7) & 0xff) }
            }
            if let error = sendAll(stream, payload) {
                fail("\(label)：TCP \(size)B 发送失败：\(error)")
            }
            guard let echoed = readExactly(stream, size), echoed == payload else {
                fail("\(label)：TCP \(size)B 回显不一致")
            }
            print("  PASS \(label) TCP \(size)B 回显")
        }
    }

    private static func udpEcho(label: String, transport: UDPFlowTransport?) {
        guard let transport else {
            fail("\(label)：无法创建 UDP transport")
        }
        guard let port = UInt16(env["QECH_UDP_PORT"] ?? "19999") else {
            fail("\(label)：QECH_UDP_PORT 非法")
        }
        for size in [32, 1200] {
            var payload = Data(count: size)
            payload.withUnsafeMutableBytes { raw in
                for i in 0..<raw.count { raw[i] = UInt8((i &* 17 &+ 3) & 0xff) }
            }
            if let error = transport.send(payload, host: "127.0.0.1", port: port) {
                fail("\(label)：UDP \(size)B 发送失败：\(error)")
            }
            let box = Locked<(payload: Data, address: String)?>(nil)
            let semaphore = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                let received = transport.receive()
                box.withLock { $0 = received }
                semaphore.signal()
            }
            guard semaphore.wait(timeout: .now() + 10) == .success,
                  let received = box.value else {
                transport.close()
                fail("\(label)：UDP \(size)B 回显超时")
            }
            guard received.payload == payload else {
                transport.close()
                fail("\(label)：UDP \(size)B 回显不一致（收到 "
                     + "\(received.payload.count)B）")
            }
            print("  PASS \(label) UDP \(size)B 回显 from \(received.address)")
        }
        transport.close()
    }

    private static func sendAll(_ stream: ProxyStream, _ data: Data) -> Error? {
        let box = Locked<Error?>(nil)
        let semaphore = DispatchSemaphore(value: 0)
        stream.send(data) { error in
            box.withLock { $0 = error }
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 30) == .success else {
            return DialerError.transport("发送超时")
        }
        return box.value
    }

    private static func readExactly(_ stream: ProxyStream, _ size: Int) -> Data? {
        var out = Data()
        while out.count < size {
            let box = Locked<(data: Data?, eof: Bool, error: Error?)?>(nil)
            let semaphore = DispatchSemaphore(value: 0)
            stream.receive(maximumLength: size - out.count) { data, eof, error in
                box.withLock { $0 = (data, eof, error) }
                semaphore.signal()
            }
            guard semaphore.wait(timeout: .now() + 30) == .success,
                  let value = box.value ?? nil else { return nil }
            if let error = value.error {
                print("  receive error: \(error)")
                return nil
            }
            if let data = value.data { out.append(data) }
            if value.eof && out.count < size { return nil }
        }
        return out
    }

    // MARK: - ECH 证据

    private static func assertEvidence(label: String, evidence: Locked<[String]>) {
        let expected = (env["QECH_EXPECT_ECH"] ?? "1") == "1"
        let lines = evidence.value
        let accepted = lines.contains { $0.contains("ECH_ACCEPTED=1") }
        for line in lines { print("  diag: \(line)") }
        if expected {
            guard accepted else {
                fail("\(label)：期望生产路径日志出现 ECH_ACCEPTED=1，实际：\(lines)")
            }
        } else {
            // 不开 ECH 时生产路径不会打 ECH_ACCEPTED（没配就没有证据行）；
            // 只要求没有「ECH_ACCEPTED=1」这种假阳性。
            guard !accepted else {
                fail("\(label)：未开 ECH 时不应出现 ECH_ACCEPTED=1，实际：\(lines)")
            }
        }
    }

    static func fail(_ message: String) -> Never {
        print("FAIL \(message)")
        exit(1)
    }

    private final class Locked<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: T
        init(_ value: T) { stored = value }
        func withLock<R>(_ body: (inout T) -> R) -> R {
            lock.lock(); defer { lock.unlock() }
            return body(&stored)
        }
        var value: T { withLock { $0 } }
    }
}

QUICECHSelfTest.main()
