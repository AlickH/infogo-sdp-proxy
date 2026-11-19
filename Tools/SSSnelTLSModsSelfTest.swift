import CryptoKit
import Foundation

/// SS / Snell 的 Restls・JLS obfs 端到端自检探针（客户端全部是生产代码）。
///
/// 对应 mihomo 的两套配置形态：
///   - ss：`plugin: restls|jls` + `plugin-opts`（host/password/version-hint 或
///     host/username/password/alpn）；
///   - snell：`obfs-opts.mode: restls|jls` + 同一张 map 里的参数。
///
/// 环境变量：
///   PROTO=ss|snell（默认 ss）
///   MODE=restls|jls|none（none = 默认路径回归，不带 obfs）
///   SS_HOST / SS_PORT / SS_CIPHER / SS_PASSWORD
///   SNELL_SERVER / SNELL_PORT / SNELL_PSK / SNELL_VERSION
///   OBFS_HOST（伪装站点 SNI）/ RESTLS_PASSWORD / RESTLS_VERSION_HINT /
///   RESTLS_SCRIPT / SKIP_CERT_VERIFY=0 / JLS_USERNAME / JLS_PASSWORD / JLS_ALPN
///   SIZES=64,1200,8192,65536
///   EXPECT_FAIL=1：必须失败，成功反而 exit 1；打印 EXPECTED_FAILURE=<原因>
///   CHECK_UDP=1：SS 断言经典 UDP 被明确拒绝（UOT 仍可用）；Snell 跑
///                UDP-over-TCP over restls/jls
///   SUPPORTS=1：纯粹跑 supports() 矩阵（不联网）
///   CHAIN_OK=1：断言 supportsChaining 为 false（restls/jls 不能叠链式）
@main
struct SSSnelTLSModsSelfTest {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        let env = ProcessInfo.processInfo.environment
        if env["SUPPORTS"] == "1" {
            SupportsMatrix.run()
            exit(0)
        }
        let proto = selftestEnv("PROTO", "ss")
        if env["CHECK_UDP"] == "1" {
            do {
                try UDPCheck.run(proto: proto)
            } catch {
                print("FAIL \(error.localizedDescription)")
                exit(1)
            }
            exit(0)
        }
        let echo = EchoServers()
        defer { echo.stop() }
        let sizes = selftestEnv("SIZES", "64,1200,8192,65536")
            .split(separator: ",").compactMap { Int($0) }
            .filter { $0 > 0 }
        if env["EXPECT_FAIL"] == "1" {
            do {
                try EchoJob.run(proto: proto, size: sizes.first ?? 64, echo: echo)
                print("FAIL 负向用例打通了（预期明确失败）")
                exit(1)
            } catch {
                print("PASS 负向用例按预期失败")
                print("EXPECTED_FAILURE=\(error.localizedDescription)")
                exit(0)
            }
        }
        do {
            for size in sizes {
                try EchoJob.run(proto: proto, size: size, echo: echo)
            }
            print("PASS \(proto) class=\(selftestEnv("MODE", "none")) "
                + "sizes=\(sizes.map(String.init).joined(separator: "/"))")
            exit(0)
        } catch {
            print("FAIL \(error.localizedDescription)")
            exit(1)
        }
    }
}

struct ProbeError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { "自检失败：\(message)" }
}

// MARK: - 拨号器构造（与 mihomo 的字段一一对应）

enum Dialers {
    static func ss(mode: String = selftestEnv("MODE", "restls")) -> ShadowsocksDialer {
        var config: [String: String] = [
            "server": selftestEnv("SS_HOST", "127.0.0.1"),
            "port": selftestEnv("SS_PORT"),
            "cipher": selftestEnv("SS_CIPHER", "aes-128-gcm"),
            "password": selftestEnv("SS_PASSWORD"),
        ]
        var maps: [String: [String: String]] = [:]
        if mode != "none" {
            config["plugin"] = mode
            maps["plugin-opts"] = obfsOptions(mode: mode)
        }
        return ShadowsocksDialer(name: "ss-tls-mods-selftest",
                                 config: config, maps: maps)
    }

    static func snell(mode: String = selftestEnv("MODE", "restls")) -> SnellDialer {
        var config: [String: String] = [
            "server": selftestEnv("SNELL_SERVER", "127.0.0.1"),
            "port": selftestEnv("SNELL_PORT"),
            "psk": selftestEnv("SNELL_PSK"),
            "version": selftestEnv("SNELL_VERSION", "4"),
        ]
        var maps: [String: [String: String]] = [:]
        if mode != "none" {
            var opts = obfsOptions(mode: mode)
            opts["mode"] = mode
            maps["obfs-opts"] = opts
        }
        return SnellDialer(name: "snell-tls-mods-selftest",
                           config: config, maps: maps)
    }

    /// ss 的 plugin-opts 与 snell 的 obfs-opts 是同一套字段。
    static func obfsOptions(mode: String) -> [String: String] {
        var opts: [String: String] = ["host": selftestEnv("OBFS_HOST", "mask.example.com")]
        if mode == "restls" {
            opts["password"] = selftestEnv("RESTLS_PASSWORD")
            opts["version-hint"] = selftestEnv("RESTLS_VERSION_HINT", "tls13")
            let script = selftestEnv("RESTLS_SCRIPT")
            if !script.isEmpty { opts["restls-script"] = script }
            // JLS 没有 skip-cert-verify（服务端证书是现场生成的自签伪装证书，
            // JLS 认证本身就取代了证书校验）。
            if selftestEnv("SKIP_CERT_VERIFY", "1") != "0" {
                opts["skip-cert-verify"] = "true"
            }
        } else {
            opts["username"] = selftestEnv("JLS_USERNAME")
            opts["password"] = selftestEnv("JLS_PASSWORD")
            let alpn = selftestEnv("JLS_ALPN")
            if !alpn.isEmpty { opts["alpn"] = alpn }
        }
        return opts
    }
}

// MARK: - TCP 回显

enum EchoJob {
    static func run(proto: String, size: Int, echo: EchoServers) throws {
        let queue = DispatchQueue(label: "sssnell.selftest.conn")
        let stream: ProxyStream
        if proto == "snell" {
            stream = try dialSnell(Dialers.snell(), port: echo.tcpPort, queue: queue)
        } else {
            stream = try dialSS(Dialers.ss(), port: echo.tcpPort, queue: queue)
        }
        defer { stream.cancel() }

        let payload = pattern(size)
        if let error = sendAll(stream, payload) {
            throw ProbeError("发送失败：\(error.localizedDescription)")
        }
        guard let echoed = readExactly(stream, size) else {
            throw ProbeError("回显读取失败（期望 \(size) 字节）")
        }
        guard echoed == payload else {
            throw ProbeError("回显内容不一致（\(echoed.count)/\(payload.count)）")
        }
        let digest = SHA256.hash(data: echoed)
            .compactMap { String(format: "%02x", $0) }.joined().prefix(16)
        print("PASS echo size=\(size) sha256=\(digest)")
    }

    static func dialSS(_ dialer: ShadowsocksDialer, port: UInt16,
                       queue: DispatchQueue) throws -> ProxyStream {
        let semaphore = DispatchSemaphore(value: 0)
        let box = LockedBox<Result<ProxyStream, Error>>()
        dialer.connect(host: "127.0.0.1", port: port, queue: queue) { result in
            box.set(result)
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 25) == .success,
              let result = box.value else { throw ProbeError("拨号超时") }
        return try result.get()
    }

    static func dialSnell(_ dialer: SnellDialer, port: UInt16,
                          queue: DispatchQueue) throws -> ProxyStream {
        let semaphore = DispatchSemaphore(value: 0)
        let box = LockedBox<Result<ProxyStream, Error>>()
        dialer.connect(host: "127.0.0.1", port: port, queue: queue) { result in
            box.set(result)
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 25) == .success,
              let result = box.value else { throw ProbeError("拨号超时") }
        return try result.get()
    }

    /// 确定性伪随机载荷：长度不同内容也不同，便于定位截断/错位。
    static func pattern(_ size: Int) -> Data {
        var state: UInt32 = 0x1234_5678
        var out = Data(capacity: size)
        for _ in 0..<size {
            state = state &* 1_664_525 &+ 1_013_904_223
            out.append(UInt8((state >> 16) & 0xff))
        }
        return out
    }
}

// MARK: - UDP

enum UDPCheck {
    static func run(proto: String) throws {
        let echo = EchoServers()
        defer { echo.stop() }
        let queue = DispatchQueue(label: "sssnell.selftest.udp")
        let sizes = selftestEnv("SIZES", "64,1200,8192")
            .split(separator: ",").compactMap { Int($0) }.filter { $0 > 0 }

        if proto == "snell" {
            let dialer = Dialers.snell()
            guard let transport = dialer.udpTransport(host: "127.0.0.1",
                                                      port: echo.udpPort,
                                                      queue: queue) else {
                throw ProbeError("snell \(selftestEnv("MODE", "restls")) 的 UDP 会话建不起来")
            }
            defer { transport.close() }
            for size in sizes {
                let payload = EchoJob.pattern(size)
                if let error = transport.send(payload, host: "127.0.0.1",
                                              port: echo.udpPort) {
                    throw ProbeError("UDP 发送失败：\(error.localizedDescription)")
                }
                guard let reply = transport.receive() else {
                    throw ProbeError("UDP 没有收到回包（\(size)B）")
                }
                guard reply.payload == payload else {
                    throw ProbeError("UDP 回包不一致（\(reply.payload.count)/\(payload.count)）")
                }
                print("PASS udp size=\(size) address=\(reply.address)")
            }
            print("PASS snell UDP-over-TCP over \(selftestEnv("MODE", "restls"))")
            return
        }

        // SS：restls/jls 是 TCP 流包装层，经典 SS UDP 不能绕过伪装层直连
        // 服务端（与 shadow-tls/simple-obfs 的既有取舍一致）。UDP 走
        // udp-over-tcp，帧装在包装后的 SS TCP 流里。
        let dialer = Dialers.ss()
        if dialer.udpTransport(host: "127.0.0.1", port: echo.udpPort,
                               queue: queue) != nil {
            throw ProbeError("ss \(selftestEnv("MODE", "restls")) 的经典 UDP 应当被明确拒绝")
        }
        print("PASS ss 经典 UDP 明确拒绝（plugin=\(selftestEnv("MODE", "restls"))）")

        var supported = ShadowsocksDialer.supports(
            config: ["server": "127.0.0.1", "port": "443",
                     "cipher": "aes-128-gcm", "password": "pw",
                     "plugin": selftestEnv("MODE", "restls"),
                     "udp-over-tcp": "true"],
            maps: ["plugin-opts": Dialers.obfsOptions(mode: selftestEnv("MODE", "restls"))])
        if !supported { throw ProbeError("ss restls/jls + udp-over-tcp 应当受支持") }
        supported = ShadowsocksDialer.supports(
            config: ["server": "127.0.0.1", "port": "443",
                     "cipher": "aes-128-gcm", "password": "pw",
                     "plugin": selftestEnv("MODE", "restls")],
            maps: ["plugin-opts": Dialers.obfsOptions(mode: selftestEnv("MODE", "restls"))])
        if !supported { throw ProbeError("ss restls/jls TCP 应当受支持") }
        print("PASS ss restls/jls 仍支持 udp-over-tcp（UDP 的唯一路径）")
    }
}

// MARK: - supports() 矩阵

enum SupportsMatrix {
    static let ssBase: [String: String] = [
        "server": "127.0.0.1", "port": "443",
        "cipher": "aes-128-gcm", "password": "pw",
    ]

    static let snellBase: [String: String] = [
        "server": "127.0.0.1", "port": "443", "psk": "snell-psk", "version": "4",
    ]

    nonisolated(unsafe) static var failures = 0

    static func check(_ label: String, _ expected: Bool, _ actual: Bool) {
        if expected == actual {
            print("PASS supports \(label)=\(actual)")
        } else {
            failures += 1
            print("FAIL supports \(label)：期望 \(expected)，实际 \(actual)")
        }
    }

    static func ss(_ label: String, expected: Bool, config: [String: String],
                   pluginOpts: [String: String]?) {
        var cfg = ssBase
        cfg["plugin"] = "restls"
        for (k, v) in config { cfg[k] = v }
        let maps = pluginOpts.map { ["plugin-opts": $0] } ?? [:]
        check("ss/\(label)", expected, ShadowsocksDialer.supports(config: cfg, maps: maps))
    }

    static func snell(_ label: String, expected: Bool, config: [String: String] = [:],
                      mode: String? = "restls", opts: [String: String] = [:],
                      extraMaps: [String: [String: String]] = [:]) {
        var cfg = snellBase
        for (k, v) in config { cfg[k] = v }
        var maps = extraMaps
        if let mode {
            var obfs = opts
            obfs["mode"] = mode
            maps["obfs-opts"] = obfs
        }
        check("snell/\(label)", expected, SnellDialer.supports(config: cfg, maps: maps))
    }

    static func run() {
        let restlsOpts = ["host": "mask.example.com", "password": "rp",
                          "version-hint": "tls13"]
        let jlsOpts = ["host": "mask.example.com", "username": "u", "password": "p"]

        // SS：正向 + 缺字段/非法值/未实现字段。
        ss("restls 有效", expected: true, config: [:], pluginOpts: restlsOpts)
        ss("jls 有效", expected: true,
           config: ["plugin": "jls"], pluginOpts: jlsOpts)
        ss("jls 带 alpn", expected: true,
           config: ["plugin": "jls"],
           pluginOpts: jlsOpts.merging(["alpn": "h2,http/1.1"]) { $1 })
        ss("restls 缺 host", expected: false, config: [:],
           pluginOpts: ["password": "rp", "version-hint": "tls13"])
        ss("restls 缺 password", expected: false, config: [:],
           pluginOpts: ["host": "h", "version-hint": "tls13"])
        ss("restls version-hint=tls12", expected: false, config: [:],
           pluginOpts: ["host": "h", "password": "rp", "version-hint": "tls12"])
        ss("restls 非法脚本", expected: false, config: [:],
           pluginOpts: restlsOpts.merging(["restls-script": "abc"]) { $1 })
        ss("restls 未实现字段 fingerprint", expected: false, config: [:],
           pluginOpts: restlsOpts.merging(["fingerprint": "aa"]) { $1 })
        ss("restls client-fingerprint", expected: false,
           config: ["client-fingerprint": "chrome"], pluginOpts: restlsOpts)
        ss("jls 缺 username", expected: false,
           config: ["plugin": "jls"],
           pluginOpts: ["host": "h", "password": "p"])
        ss("jls 未实现字段 skip-cert-verify", expected: false,
           config: ["plugin": "jls"],
           pluginOpts: jlsOpts.merging(["skip-cert-verify": "true"]) { $1 })
        ss("plugin 未知", expected: false,
           config: ["plugin": "tlsmirror"], pluginOpts: [:])

        // Snell：正向 + 互斥/冲突/未实现字段。
        snell("restls 有效", expected: true, opts: restlsOpts)
        snell("jls 有效", expected: true, mode: "jls", opts: jlsOpts)
        snell("jls 带 alpn", expected: true, mode: "jls",
              opts: jlsOpts.merging(["alpn": "h2,http/1.1"]) { $1 })
        snell("restls 缺 host", expected: false,
              opts: ["password": "rp", "version-hint": "tls13"])
        snell("restls version-hint=tls12", expected: false,
              opts: ["host": "h", "password": "rp", "version-hint": "tls12"])
        snell("restls 未实现字段 fingerprint", expected: false,
              opts: restlsOpts.merging(["fingerprint": "aa"]) { $1 })
        snell("restls client-fingerprint", expected: false,
              config: ["client-fingerprint": "chrome"], opts: restlsOpts)
        snell("restls + shadow-tls-opts 互斥", expected: false, opts: restlsOpts,
              extraMaps: ["shadow-tls-opts": ["host": "h", "password": "p"]])
        snell("restls + obfs=http 冲突", expected: false,
              config: ["obfs": "http"], opts: restlsOpts)
        snell("平铺 obfs=restls 拒绝", expected: false,
              config: ["obfs": "restls"], mode: nil, opts: [:])
        snell("obfs-opts.mode=shadow-tls 拒绝（用 shadow-tls-opts）",
              expected: false, mode: "shadow-tls", opts: ["host": "h"])
        snell("旧写法 restls-opts 拒绝", expected: false, mode: nil, opts: [:],
              extraMaps: ["restls-opts": restlsOpts])
        snell("jls 缺 username", expected: false, mode: "jls",
              opts: ["host": "h", "password": "p"])
        snell("v6 + restls 允许", expected: true,
              config: ["version": "6", "mode": "unshaped", "psk": "0123456789ab"],
              opts: restlsOpts)
        snell("v6 + simple-obfs 拒绝", expected: false,
              config: ["version": "6", "mode": "unshaped", "psk": "0123456789ab"],
              mode: "http", opts: ["host": "bing.com"])
        snell("v6 default mode 拒绝", expected: false,
              config: ["version": "6", "psk": "0123456789ab"], opts: restlsOpts)
        snell("simple-obfs http 回归", expected: true, mode: "http",
              opts: ["host": "bing.com"])
        snell("无 obfs 回归", expected: true, mode: nil, opts: [:])

        // 链式：restls/jls 自己开裸 socket，不能叠在链式流上。
        if Dialers.ss().supportsChaining {
            failures += 1
            print("FAIL ss restls supportsChaining 应为 false")
        } else {
            print("PASS ss restls supportsChaining=false")
        }
        if Dialers.snell().supportsChaining {
            failures += 1
            print("FAIL snell restls supportsChaining 应为 false")
        } else {
            print("PASS snell restls supportsChaining=false")
        }
        if failures == 0 {
            print("PASS supports 矩阵")
            exit(0)
        }
        print("FAIL supports 矩阵（\(failures) 项不符）")
        exit(1)
    }
}
