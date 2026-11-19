import Foundation

/// QUIC mTLS 自检探针（TUIC / Hysteria2 客户端证书）。
///
/// 全部走生产代码：TUICDialer / Hysteria2Dialer → SwiftQUICConnection →
/// QUICTLSBridge（BoringSSL SSL_CTX_use_certificate / use_PrivateKey）。探针只
/// 负责：
///   1. 按 `certificate`/`private-key` 的不同形态（PEM 内联 / 文件路径 /
///      只给一个 / 路径不可读 / 加密私钥）构造节点配置；
///   2. 正向：mTLS 握手 + TCP/UDP 32/1200/8192B 回显；mTLS+ECH 时断言
///      ECH_ACCEPTED=1（生产路径日志）；
///   3. 负向：不满足服务端客户端证书要求时必须有界地明确失败。
///
/// 由 scripts/run-quic-mtls-selftest.sh 驱动，环境变量见该脚本。
struct QUICMTLSSelfTest {
    static let env = ProcessInfo.processInfo.environment

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let mode = env["QMTLS_MODE"] ?? ""
        let expect = env["QMTLS_EXPECT"] ?? "success"
        let evidence = Locked<[String]>([])
        Diag.sink = { tag, message in
            guard tag == "tuic" || tag == "hysteria" else { return }
            evidence.withLock { $0.append("[\(tag)] \(message)") }
        }

        // 客户端证书配置：按变体拼出 certificate/private-key 的原始值。
        let certVariant = env["QMTLS_CERT_VARIANT"] ?? "none"
        var config: [String: String] = [
            "server": env["QMTLS_SERVER"] ?? "127.0.0.1",
            "port": env["QMTLS_PORT"] ?? "",
            "skip-cert-verify": "true",
        ]
        switch certVariant {
        case "none":
            break
        case "path":
            config["certificate"] = env["QMTLS_CERT_PATH"] ?? ""
            config["private-key"] = env["QMTLS_KEY_PATH"] ?? ""
        case "inline":
            config["certificate"] = env["QMTLS_CERT_INLINE"] ?? ""
            config["private-key"] = env["QMTLS_KEY_INLINE"] ?? ""
        case "cert-only":
            config["certificate"] = env["QMTLS_CERT_PATH"] ?? ""
        case "key-only":
            config["private-key"] = env["QMTLS_KEY_PATH"] ?? ""
        case "missing-path":
            config["certificate"] = "/nonexistent/client.pem"
            config["private-key"] = env["QMTLS_KEY_PATH"] ?? ""
        case "encrypted-key":
            config["certificate"] = env["QMTLS_CERT_PATH"] ?? ""
            config["private-key"] = env["QMTLS_ENCRYPTED_KEY_PATH"] ?? ""
        default:
            fail("未知 QMTLS_CERT_VARIANT=\(certVariant)")
        }

        // ECH 与 mTLS 叠加（同一个 QUICTLSBridge SSL 对象）。
        var maps: [String: [String: String]] = [:]
        if let ech = env["QMTLS_ECH_CONFIG"], !ech.isEmpty {
            maps["ech-opts"] = ["enable": "true", "config": ech]
        }
        switch mode {
        case "tuic":
            config["uuid"] = env["QMTLS_UUID"] ?? ""
            config["password"] = env["QMTLS_PASSWORD"] ?? ""
            config["alpn"] = "h3"
            config["sni"] = env["QMTLS_SNI"] ?? "localhost"
            config["quic-stack"] = "swift"
        case "hy2":
            config["password"] = env["QMTLS_AUTH"] ?? ""
        default:
            fail("QMTLS_MODE 必须是 tuic 或 hy2（收到「\(mode)」）")
        }
        let label = env["QMTLS_LABEL"] ?? mode

        if mode == "tuic" {
            let dialer = TUICDialer(name: "quic-mtls-selftest", config: config,
                                    maps: maps)
            run(label: label, expect: expect, evidence: evidence) { done in
                dialer.connect(host: "127.0.0.1",
                               port: UInt16(env["QMTLS_TCP_PORT"] ?? "19999")!,
                               queue: .global()) { done($0) }
            } tcp: { host, port, queue, completion in
                dialer.connect(host: host, port: port, queue: queue,
                               completion: completion)
            } udp: {
                dialer.udpTransport(
                    host: "127.0.0.1",
                    port: UInt16(env["QMTLS_UDP_PORT"] ?? "19999")!,
                    queue: .global())
            }
        } else {
            let dialer = Hysteria2Dialer(name: "quic-mtls-selftest", config: config,
                                         maps: maps)
            run(label: label, expect: expect, evidence: evidence) { done in
                dialer.connect(host: "127.0.0.1",
                               port: UInt16(env["QMTLS_TCP_PORT"] ?? "19999")!,
                               queue: .global()) { done($0) }
            } tcp: { host, port, queue, completion in
                dialer.connect(host: host, port: port, queue: queue,
                               completion: completion)
            } udp: {
                dialer.udpTransport(
                    host: "127.0.0.1",
                    port: UInt16(env["QMTLS_UDP_PORT"] ?? "19999")!,
                    queue: .global())
            }
        }
    }

    // MARK: - 用例执行

    private static func run(
        label: String, expect: String, evidence: Locked<[String]>,
        start: (@escaping (Result<ProxyStream, Error>) -> Void) -> Void,
        tcp: @escaping (String, UInt16, DispatchQueue,
                        @escaping @Sendable (Result<ProxyStream, Error>) -> Void) -> Void,
        udp: @escaping () -> UDPFlowTransport?) {
        if expect != "success" {
            expectFailure(label: label, expect: expect, start: start)
        }
        tcpEcho(label: label, connect: tcp)
        udpEcho(label: label, transport: udp())
        assertEvidence(label: label, evidence: evidence)
        print("PASS \(label)")
        exit(0)
    }

    private static func expectFailure(
        label: String, expect: String,
        start: (@escaping (Result<ProxyStream, Error>) -> Void) -> Void) {
        let match = env["QMTLS_FAIL_MATCH"] ?? "TLS"
        let maxSeconds = Double(env["QMTLS_MAX_SECONDS"] ?? "15") ?? 15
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
        case .success(let stream):
            // QUIC 是 1-RTT：客户端在收到服务端 Finished 后就会认为握手完成，
            // 服务端的客户端证书校验失败以 CONNECTION_CLOSE(CRYPTO_ERROR, TLS
            // alert) 的形式稍后到达。所以「握手成功」本身不能说明 mTLS 没生效
            // ——必须真正走一次数据（回显），并要求它带着 TLS/mTLS 原因在有限
            // 时间内失败；单纯等不到回显（超时）不算通过。
            defer { stream.cancel() }
            var payload = Data(count: 32)
            payload.withUnsafeMutableBytes { raw in
                for i in 0..<raw.count { raw[i] = UInt8((i &* 7 &+ 1) & 0xff) }
            }
            let sendError = sendAll(stream, payload, timeout: maxSeconds)
            let (echoed, receiveError) = readExactly(stream, 32,
                                                     timeout: maxSeconds)
            let totalElapsed = Double(DispatchTime.now().uptimeNanoseconds
                                      - started) / 1_000_000_000
            if sendError == nil, echoed == payload {
                fail("\(label)：期望失败，但 mTLS 连接完成了 TCP 回显"
                     + "（客户端证书校验没有生效）")
            }
            guard let failure = sendError ?? receiveError else {
                fail("\(label)：握手后只看到数据面超时（没有 TLS/mTLS 错误）"
                     + "——服务端的拒绝被伪装成了普通超时")
            }
            let message = "\(failure)"
            print(String(format: "  握手后数据面失败（%.2fs）：%@",
                         totalElapsed, message))
            guard message.contains(match) else {
                fail("\(label)：数据面失败原因里没有「\(match)」：\(message)")
            }
            guard totalElapsed < maxSeconds else {
                fail(String(format: "%@：数据面失败超过 %.0fs 上限（%.2fs）",
                            label, maxSeconds, totalElapsed))
            }
            if expect == "fail-config" {
                guard totalElapsed < 2 else {
                    fail(String(format: "%@：配置错误应立即失败，实际 %.2fs",
                                label, totalElapsed))
                }
            }
            print("PASS \(label)（有界失败，\(String(format: "%.2fs", totalElapsed))）")
            exit(0)
        case .failure(let error):
            let message = "\(error)"
            print(String(format: "  失败（%.2fs）：%@", elapsed, message))
            guard message.contains(match) else {
                fail("\(label)：失败原因里没有「\(match)」：\(message)")
            }
            if expect == "fail-config" {
                guard elapsed < 2 else {
                    fail(String(format: "%@：配置错误应立即失败，实际 %.2fs",
                                label, elapsed))
                }
            }
            print("PASS \(label)（有界失败，\(String(format: "%.2fs", elapsed))）")
            exit(0)
        }
    }

    // MARK: - 回显

    private static func tcpEcho(
        label: String,
        connect: @escaping (String, UInt16, DispatchQueue,
                            @escaping @Sendable (Result<ProxyStream, Error>) -> Void) -> Void) {
        guard let port = UInt16(env["QMTLS_TCP_PORT"] ?? "19999") else {
            fail("\(label)：QMTLS_TCP_PORT 非法")
        }
        let rawSizes = env["QMTLS_TCP_SIZES"] ?? "32,1200,8192"
        if rawSizes.trimmingCharacters(in: .whitespaces).isEmpty { return }
        let sizes = rawSizes.split(separator: ",").compactMap { Int($0) }
        guard !sizes.isEmpty else { fail("\(label)：QMTLS_TCP_SIZES 为空") }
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
                for i in 0..<raw.count { raw[i] = UInt8((i &* 29 &+ 11) & 0xff) }
            }
            if let error = sendAll(stream, payload) {
                fail("\(label)：TCP \(size)B 发送失败：\(error)")
            }
            let (echoed, receiveError) = readExactly(stream, size)
            if let receiveError {
                fail("\(label)：TCP \(size)B 接收失败：\(receiveError)")
            }
            guard let echoed, echoed == payload else {
                fail("\(label)：TCP \(size)B 回显不一致")
            }
            print("  PASS \(label) TCP \(size)B 回显")
        }
    }

    private static func udpEcho(label: String, transport: UDPFlowTransport?) {
        guard let transport else {
            fail("\(label)：无法创建 UDP transport")
        }
        guard let port = UInt16(env["QMTLS_UDP_PORT"] ?? "19999") else {
            fail("\(label)：QMTLS_UDP_PORT 非法")
        }
        let sizes = (env["QMTLS_UDP_SIZES"] ?? "32,1200,8192")
            .split(separator: ",").compactMap { Int($0) }
        let expectError = (env["QMTLS_UDP_EXPECT_ERROR"] ?? "0") == "1"
        for size in sizes {
            var payload = Data(count: size)
            payload.withUnsafeMutableBytes { raw in
                for i in 0..<raw.count { raw[i] = UInt8((i &* 13 &+ 5) & 0xff) }
            }
            if let error = transport.send(payload, host: "127.0.0.1", port: port) {
                guard expectError else {
                    fail("\(label)：UDP \(size)B 发送失败：\(error)")
                }
                print("  PASS \(label) UDP \(size)B 明确拒绝：\(error)")
                continue
            }
            guard !expectError else {
                fail("\(label)：UDP \(size)B 期望被拒绝，实际发送成功")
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

    private static func sendAll(_ stream: ProxyStream, _ data: Data,
                                timeout: Double = 30) -> Error? {
        let box = Locked<Error?>(nil)
        let semaphore = DispatchSemaphore(value: 0)
        stream.send(data) { error in
            box.withLock { $0 = error }
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + timeout) == .success else {
            return DialerError.transport("发送超时")
        }
        return box.value
    }

    /// 读取恰好 size 字节。返回 (数据, 错误)：超时或 EOF 提前结束时数据为
    /// nil、错误为 nil；收到流/连接错误时把错误原样带出，负向用例靠它区分
    /// 「服务端明确拒绝」和「普通超时」。
    private static func readExactly(_ stream: ProxyStream, _ size: Int,
                                   timeout: Double = 30) -> (Data?, Error?) {
        let deadline = DispatchTime.now().uptimeNanoseconds
            + UInt64(max(0.1, timeout) * 1_000_000_000)
        var out = Data()
        while out.count < size {
            let remaining = (Double(deadline)
                             - Double(DispatchTime.now().uptimeNanoseconds))
                / 1_000_000_000
            guard remaining > 0 else { return (nil, nil) }
            let box = Locked<(data: Data?, eof: Bool, error: Error?)?>(nil)
            let semaphore = DispatchSemaphore(value: 0)
            stream.receive(maximumLength: size - out.count) { data, eof, error in
                box.withLock { $0 = (data, eof, error) }
                semaphore.signal()
            }
            guard semaphore.wait(timeout: .now() + remaining) == .success,
                  let value = box.value ?? nil else { return (nil, nil) }
            if let error = value.error { return (nil, error) }
            if let data = value.data { out.append(data) }
            if value.eof && out.count < size { return (nil, nil) }
        }
        return (out, nil)
    }

    // MARK: - ECH 证据（mTLS+ECH 组合）

    private static func assertEvidence(label: String, evidence: Locked<[String]>) {
        let expected = (env["QMTLS_EXPECT_ECH"] ?? "0") == "1"
        let lines = evidence.value
        let accepted = lines.contains { $0.contains("ECH_ACCEPTED=1") }
        for line in lines { print("  diag: \(line)") }
        if expected {
            guard accepted else {
                fail("\(label)：期望生产路径日志出现 ECH_ACCEPTED=1，实际：\(lines)")
            }
        } else {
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

QUICMTLSSelfTest.main()
