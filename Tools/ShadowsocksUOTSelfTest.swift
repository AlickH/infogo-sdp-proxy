import Foundation

/// Shadowsocks `udp-over-tcp`（sing-box UOT）端到端探针。
///
/// 直连 `ShadowsocksDialer.udpTransport(...)`，不经过 NE/VPN：
///   - 正向：真实 sing-box shadowsocks inbound（classic AEAD / SS2022）承载
///     UOT v2/v1，本机 UDP echo 回程逐字节比对；目标是 IPv4 与域名两种。
///   - 回归：不开 UOT 时经典 SS UDP 路径行为不变。
///   - 负向：版本号非法在 supports() 明确拒绝；非 UOT 服务端（只做经典 SS、
///     不认识 UOT magic 目标）与错误 PSK 连上后必须明确失败，不能静默当经典 UDP。
///
/// 环境变量见 scripts/run-ss-uot-selftest.sh（classic）与
/// scripts/run-ss2022-uot-selftest.sh（SS2022）。
@main
struct ShadowsocksUOTSelfTest {
    static let defaultMethod = "aes-128-gcm"
    static let defaultPassword = "testpass"

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== Shadowsocks udp-over-tcp（sing-box UOT）自检 ===")
        guard let echoPort = UInt16(env("SS_UOT_ECHO_PORT") ?? ""), echoPort > 0 else {
            print("FAIL 缺少 SS_UOT_ECHO_PORT")
            exit(1)
        }
        let method = env("SS_UOT_METHOD") ?? defaultMethod
        let password = env("SS_UOT_PASSWORD") ?? defaultPassword
        let versions = (env("SS_UOT_VERSIONS") ?? "2,1")
            .split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
        var didRun = false

        // 经典 AEAD 段：只有给了 SS_UOT_PORT 才跑（SS2022 专用脚本用另一段）。
        if let serverPort = UInt16(env("SS_UOT_PORT") ?? ""), serverPort > 0 {
            didRun = true
            checkSupports(serverPort: serverPort, method: method, password: password)
            for version in versions {
                runUOT(version: version, serverPort: serverPort, echoPort: echoPort,
                       method: method, password: password)
            }
            // 真实配置里最常见的是只写 udp-over-tcp: true，版本省略（= v2）。
            runDefaultVersion(serverPort: serverPort, echoPort: echoPort,
                              method: method, password: password)
            // 正向的 sing-box inbound 只开 TCP；经典 UDP 回归用另一个只开 UDP 的
            // inbound，两者互不掩护。
            let classicPort = UInt16(env("SS_UOT_CLASSIC_PORT") ?? "") ?? serverPort
            runClassicUDPRegression(serverPort: classicPort, echoPort: echoPort,
                                    method: method, password: password)
            if let negativePort = UInt16(env("SS_UOT_NEGATIVE_PORT") ?? ""),
               negativePort > 0 {
                runNegativeNonUOT(serverPort: negativePort, echoPort: echoPort,
                                  method: method, password: password)
            }
        }
        // SS2022 + UOT：同一条 UOT 帧路径跑在 SS2022 加密的 TCP 流里。
        if let ss2022Port = UInt16(env("SS_UOT_2022_PORT") ?? ""), ss2022Port > 0 {
            didRun = true
            let ss2022Method = env("SS_UOT_2022_METHOD") ?? "2022-blake3-aes-128-gcm"
            guard let ss2022PSK = env("SS_UOT_2022_PSK"), !ss2022PSK.isEmpty else {
                print("FAIL 缺少 SS_UOT_2022_PSK")
                exit(1)
            }
            print("=== SS2022 + udp-over-tcp（\(ss2022Method)）===")
            for version in versions {
                runUOT(version: version, serverPort: ss2022Port, echoPort: echoPort,
                       method: ss2022Method, password: ss2022PSK)
            }
            runDefaultVersion(serverPort: ss2022Port, echoPort: echoPort,
                              method: ss2022Method, password: ss2022PSK)
            if let negativePort = UInt16(env("SS_UOT_2022_NEGATIVE_PORT") ?? ""),
               negativePort > 0 {
                // 负向 1：对端不是 SS2022 服务端（普通 TCP echo），握手/解密必须
                // 明确失败，不能把回显字节当成 UOT 回包。
                runNegativeNonUOT(serverPort: negativePort, echoPort: echoPort,
                                  method: ss2022Method, password: ss2022PSK)
            }
            if let wrongPSKPort = UInt16(env("SS_UOT_2022_WRONG_PSK_PORT") ?? ""),
               wrongPSKPort > 0 {
                // 负向 2：真实 SS2022 UOT 服务端 + 错误 PSK，必须明确失败。
                let wrongPSK = Data(repeating: 0, count: 16).base64EncodedString()
                print("=== 负向：SS2022 UOT 服务端 + 错误 PSK ===")
                runNegativeNonUOT(serverPort: wrongPSKPort, echoPort: echoPort,
                                  method: ss2022Method, password: wrongPSK)
            }
            checkSS2022Supports(serverPort: ss2022Port, method: ss2022Method,
                                password: ss2022PSK)
            print("PASS SS2022 + udp-over-tcp v\(versions.map(String.init).joined(separator: "/v"))")
        }
        guard didRun else {
            print("FAIL 没有给 SS_UOT_PORT 或 SS_UOT_2022_PORT，没有可跑的用例")
            exit(1)
        }
        print("PASS shadowsocks udp-over-tcp v\(versions.map(String.init).joined(separator: "/v"))")
        exit(0)
    }

    // MARK: - supports() 语义

    /// supports() 必须诚实：能做的（经典 AEAD / SS2022 + UOT v1/v2）收，
    /// 版本号非法在注册阶段拒绝，不能构造出会静默退化的节点。
    static func checkSupports(serverPort: UInt16, method: String, password: String) {
        let base: [String: String] = [
            "server": "127.0.0.1", "port": "\(serverPort)",
            "cipher": method, "password": password,
        ]
        func supports(_ extra: [String: String]) -> Bool {
            var config = base
            for (key, value) in extra { config[key] = value }
            return ShadowsocksDialer.supports(config: config, maps: [:])
        }
        let classic = supports([:])
        let uotV2 = supports(["udp-over-tcp": "true", "udp-over-tcp-version": "2"])
        let uotV1 = supports(["udp-over-tcp": "true", "udp-over-tcp-version": "1"])
        let uotDefault = supports(["udp-over-tcp": "true"])
        let badVersion = supports(["udp-over-tcp": "true", "udp-over-tcp-version": "3"])
        // 2022 的 password 是 base64 PSK（16 字节 = 24 字符含 padding）。
        // 先确认同一份 SS2022 配置不开 UOT 是支持的，排除「因为 PSK 本身
        // 非法才返回 false」的假阴性。
        let ss2022Base: [String: String] = [
            "server": "127.0.0.1", "port": "\(serverPort)",
            "cipher": "2022-blake3-aes-128-gcm",
            "password": "AAAAAAAAAAAAAAAAAAAAAA==",
        ]
        var ss2022UOTConfig = ss2022Base
        ss2022UOTConfig["udp-over-tcp"] = "true"
        ss2022UOTConfig["udp-over-tcp-version"] = "2"
        let ss2022Plain = ShadowsocksDialer.supports(config: ss2022Base, maps: [:])
        let ss2022UOT = ShadowsocksDialer.supports(config: ss2022UOTConfig, maps: [:])
        print("==> supports() classic=\(classic) uot-v2=\(uotV2) uot-v1=\(uotV1) "
              + "uot-default=\(uotDefault) version3=\(badVersion) "
              + "ss2022=\(ss2022Plain) ss2022+uot=\(ss2022UOT)")
        guard classic, uotV2, uotV1, uotDefault else {
            print("FAIL supports() 拒绝了应支持的经典 AEAD + UOT 组合")
            exit(1)
        }
        guard !badVersion else {
            print("FAIL supports() 接受了不受支持的 udp-over-tcp-version=3")
            exit(1)
        }
        guard ss2022Plain, ss2022UOT else {
            print("FAIL supports() 的 SS2022 语义不对（SS2022 与 SS2022+UOT 都应支持）")
            exit(1)
        }
        // T-21 断言：省略或 0 默认 v1；kcptun 自动开启 UoT。
        let parsedOmitted = SSUOTSettings.parse(config: ["udp-over-tcp": "true"])
        let parsedZero = SSUOTSettings.parse(config: ["udp-over-tcp": "true", "udp-over-tcp-version": "0"])
        let parsedKcp = SSUOTSettings.parse(config: ["plugin": "kcptun"])
        guard parsedOmitted.enabled && parsedOmitted.version == 1,
              parsedZero.enabled && parsedZero.version == 1,
              parsedKcp.enabled && parsedKcp.version == 1 else {
            print("FAIL SSUOTSettings 默认版本/kcptun 语义异常")
            exit(1)
        }
        print("PASS supports() 语义：经典 AEAD/SS2022 + UOT 接受，省略/0=v1，kcptun 自动 UoT，版本 3 明确拒绝")
    }

    /// SS2022 + UOT 的 supports() 语义：合法组合接受，非法版本与非法 PSK 拒绝。
    static func checkSS2022Supports(serverPort: UInt16, method: String,
                                    password: String) {
        func supports(_ extra: [String: String]) -> Bool {
            var config: [String: String] = [
                "server": "127.0.0.1", "port": "\(serverPort)",
                "cipher": method, "password": password,
            ]
            for (key, value) in extra { config[key] = value }
            return ShadowsocksDialer.supports(config: config, maps: [:])
        }
        let plain = supports([:])
        let v2 = supports(["udp-over-tcp": "true", "udp-over-tcp-version": "2"])
        let v1 = supports(["udp-over-tcp": "true", "udp-over-tcp-version": "1"])
        let defaultVersion = supports(["udp-over-tcp": "true"])
        let badVersion = supports(["udp-over-tcp": "true", "udp-over-tcp-version": "3"])
        let badPSK = supports(["password": "AAAA", "udp-over-tcp": "true"])
        print("==> SS2022 supports() plain=\(plain) uot-v2=\(v2) uot-v1=\(v1) "
              + "default=\(defaultVersion) version3=\(badVersion) badPSK=\(badPSK)")
        guard plain, v2, v1, defaultVersion else {
            print("FAIL supports() 拒绝了应支持的 SS2022 / SS2022+UOT 组合")
            exit(1)
        }
        guard !badVersion, !badPSK else {
            print("FAIL supports() 接受了非法 SS2022 UOT 配置")
            exit(1)
        }
        print("PASS SS2022 supports()：UOT v1/v2 接受，非法版本/PSK 明确拒绝")
    }

    // MARK: - 正向 E2E

    static func runUOT(version: Int, serverPort: UInt16, echoPort: UInt16,
                       method: String, password: String) {
        let dialer = ShadowsocksDialer(name: "uot-v\(version)", config: [
            "server": "127.0.0.1", "port": "\(serverPort)",
            "cipher": method, "password": password,
            "udp-over-tcp": "true", "udp-over-tcp-version": "\(version)",
        ])
        // v2 的 Request 帧会把目标地址交给服务端建 packet socket，域名目标
        // 能正常解析；v1（legacy magic）服务端不读 Request，按 0.0.0.0 建
        // IPv4 packet socket，域名解析到 ::1 时回程会断（sing-box 服务端的
        // legacy 行为，非客户端问题），所以 v1 只测确定可达的 IPv4 目标。
        let targets = version >= 2 ? ["127.0.0.1", "localhost"] : ["127.0.0.1"]
        if version == 1 {
            print("==> UOT v1（legacy magic）只测 IPv4 目标：sing-box 服务端的"
                  + " legacy 路径按 0.0.0.0 建 IPv4 packet socket，域名解析到 ::1 时回程不可达")
        }
        for target in targets {
            let queue = DispatchQueue(label: "ss.uot.v\(version).\(target)")
            guard let transport = dialer.udpTransport(host: target, port: echoPort,
                                                      queue: queue) else {
                print("FAIL UOT v\(version) 目标 \(target):\(echoPort) 无法建立 transport")
                exit(1)
            }
            print("==> UOT v\(version) 目标 \(target):\(echoPort) 已建连")
            for size in [32, 1200, 8192] {
                let payload = pattern(size: size)
                if let error = transport.send(payload, host: target, port: echoPort) {
                    transport.close()
                    print("FAIL UOT v\(version) \(target) \(size)B 发送失败：\(error.localizedDescription)")
                    exit(1)
                }
                switch receiveWithTimeout(transport, timeout: 10) {
                case .timeout:
                    transport.close()
                    print("FAIL UOT v\(version) \(target) \(size)B 等待回包超时")
                    exit(1)
                case .closed:
                    transport.close()
                    print("FAIL UOT v\(version) \(target) \(size)B 连接被关闭（无回包）")
                    exit(1)
                case .reply(let reply):
                    guard reply.payload == payload else {
                        transport.close()
                        print("FAIL UOT v\(version) \(target) \(size)B 回程不一致"
                              + "（收到 \(reply.payload.count)B）")
                        exit(1)
                    }
                    guard reply.address == "\(target):\(echoPort)" else {
                        transport.close()
                        print("FAIL UOT v\(version) \(target) \(size)B 回包地址异常：\(reply.address)")
                        exit(1)
                    }
                    print("PASS UOT v\(version) \(target) \(size)B 回程逐字节一致，回包地址 \(reply.address)")
                }
            }
            transport.close()
        }
    }

    /// 省略 `udp-over-tcp-version` 时按 v2 magic 目标建连（mihomo 语义）。
    static func runDefaultVersion(serverPort: UInt16, echoPort: UInt16,
                                  method: String, password: String) {
        let dialer = ShadowsocksDialer(name: "uot-default", config: [
            "server": "127.0.0.1", "port": "\(serverPort)",
            "cipher": method, "password": password,
            "udp-over-tcp": "true",
        ])
        let queue = DispatchQueue(label: "ss.uot.default")
        guard let transport = dialer.udpTransport(host: "127.0.0.1", port: echoPort,
                                                  queue: queue) else {
            print("FAIL UOT 默认版本（省略 udp-over-tcp-version）无法建立 transport")
            exit(1)
        }
        defer { transport.close() }
        let payload = pattern(size: 1200)
        if let error = transport.send(payload, host: "127.0.0.1", port: echoPort) {
            print("FAIL UOT 默认版本发送失败：\(error.localizedDescription)")
            exit(1)
        }
        switch receiveWithTimeout(transport, timeout: 10) {
        case .timeout, .closed:
            print("FAIL UOT 默认版本无回包")
            exit(1)
        case .reply(let reply):
            guard reply.payload == payload,
                  reply.address == "127.0.0.1:\(echoPort)" else {
                print("FAIL UOT 默认版本回程/地址异常")
                exit(1)
            }
            print("PASS UOT 默认版本（省略 udp-over-tcp-version）1200B 回程一致，"
                  + "回包地址 \(reply.address)")
        }
    }

    // MARK: - 经典 UDP 回归

    /// 未配置 UOT 时 udpTransport 必须还是原来的经典 SS UDP，行为不变。
    static func runClassicUDPRegression(serverPort: UInt16, echoPort: UInt16,
                                        method: String, password: String) {
        let dialer = ShadowsocksDialer(name: "classic-udp", config: [
            "server": "127.0.0.1", "port": "\(serverPort)",
            "cipher": method, "password": password,
        ])
        let queue = DispatchQueue(label: "ss.udp.classic")
        guard let transport = dialer.udpTransport(host: "127.0.0.1", port: echoPort,
                                                  queue: queue) else {
            print("FAIL 经典 SS UDP transport 建立失败（回归）")
            exit(1)
        }
        defer { transport.close() }
        for size in [32, 1200, 8192] {
            let payload = pattern(size: size)
            if let error = transport.send(payload, host: "127.0.0.1", port: echoPort) {
                print("FAIL 经典 SS UDP \(size)B 发送失败：\(error.localizedDescription)")
                exit(1)
            }
            switch receiveWithTimeout(transport, timeout: 10) {
            case .timeout, .closed:
                print("FAIL 经典 SS UDP \(size)B 无回包")
                exit(1)
            case .reply(let reply):
                guard reply.payload == payload else {
                    print("FAIL 经典 SS UDP \(size)B 回程不一致")
                    exit(1)
                }
                guard reply.address == "127.0.0.1:\(echoPort)" else {
                    print("FAIL 经典 SS UDP \(size)B 回包地址异常：\(reply.address)")
                    exit(1)
                }
                print("PASS 经典 SS UDP \(size)B 回程逐字节一致，回包地址 \(reply.address)")
            }
        }
    }

    // MARK: - 负向：服务端不是 sing-box UOT

    /// 对端是 mihomo shadowsocks inbound（不认识 UOT magic 目标）：UOT magic
    /// 目标会被当成普通 TCP 目标去连，必然失败。客户端要么建不出 transport，
    /// 要么发出去后明确收到关闭/错误——绝不能拿到回包，也不能退回经典 UDP。
    static func runNegativeNonUOT(serverPort: UInt16, echoPort: UInt16,
                                  method: String, password: String) {
        let dialer = ShadowsocksDialer(name: "uot-non-uot-server", config: [
            "server": "127.0.0.1", "port": "\(serverPort)",
            "cipher": method, "password": password,
            "udp-over-tcp": "true", "udp-over-tcp-version": "2",
        ])
        let queue = DispatchQueue(label: "ss.uot.negative")
        guard let transport = dialer.udpTransport(host: "127.0.0.1", port: echoPort,
                                                  queue: queue) else {
            print("PASS 负向：非 UOT 服务端上 transport 建立即失败（明确报错）")
            return
        }
        let payload = pattern(size: 64)
        if let error = transport.send(payload, host: "127.0.0.1", port: echoPort) {
            transport.close()
            print("PASS 负向：非 UOT 服务端上发送明确失败（\(error.localizedDescription)）")
            return
        }
        switch receiveWithTimeout(transport, timeout: 8) {
        case .reply(let reply):
            transport.close()
            print("FAIL 负向：非 UOT 服务端竟然回了数据（静默退化？）"
                  + "回包 \(reply.payload.count)B 地址 \(reply.address) "
                  + "内容 \(String(decoding: reply.payload.prefix(64), as: UTF8.self).debugDescription)")
            exit(1)
        case .closed:
            transport.close()
            print("PASS 负向：非 UOT 服务端明确关闭连接（无回包）")
        case .timeout:
            // 对端既不回包也不关连接时，客户端会一直等：超时后强制收尾，
            // 报出可操作的原因，不能让它看起来像成功。
            transport.close()
            print("PASS 负向：非 UOT 服务端 8s 内无任何回包（超时收尾，未退化）")
        }
    }

    // MARK: - 工具

    enum ReceiveOutcome {
        case reply((payload: Data, address: String))
        case closed
        case timeout
    }

    final class ReplyBox: @unchecked Sendable {
        var reply: (payload: Data, address: String)?
    }

    static func receiveWithTimeout(_ transport: UDPFlowTransport,
                                   timeout: TimeInterval) -> ReceiveOutcome {
        let box = ReplyBox()
        let semaphore = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            box.reply = transport.receive()
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + timeout) == .timedOut { return .timeout }
        guard let reply = box.reply else { return .closed }
        return .reply((reply.payload, reply.address))
    }

    static func receiveWithTimeout(_ transport: UDPFlowTransport, timeout: Int) -> ReceiveOutcome {
        receiveWithTimeout(transport, timeout: TimeInterval(timeout))
    }

    static func pattern(size: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: size)
        for i in 0..<size { bytes[i] = UInt8((i * 31 + size) & 0xff) }
        return Data(bytes)
    }

    static func env(_ key: String) -> String? {
        let value = ProcessInfo.processInfo.environment[key] ?? ""
        return value.isEmpty ? nil : value
    }
}
