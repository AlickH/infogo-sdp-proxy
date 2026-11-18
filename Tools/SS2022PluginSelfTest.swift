import Foundation

/// SS2022（2022-blake3-*）+ simple-obfs / v2ray-plugin 端到端探针。
///
/// 直连 `ShadowsocksDialer.connect(...)`，不经过 NE/VPN：
///   - 正向：真实 mihomo shadowsocks inbound（2022-blake3-aes-128-gcm +
///     simple-obfs http/tls）与 v2ray-plugin 服务端（websocket + mux）回显
///     64/1200/8192B，逐字节比对。
///   - 负向：错误密码、插件参数不匹配必须明确失败（不能静默当普通 SS）。
///   - supports() 语义：2022+obfs/v2ray 放行，未实现插件/参数明确拒绝。
///
/// 环境变量见 scripts/run-ss2022-plugin-selftest.sh。
@main
struct SS2022PluginSelfTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        checkSupports()
        guard let echoPort = UInt16(env("ECHO_PORT") ?? ""), echoPort > 0 else {
            print("FAIL 缺少 ECHO_PORT")
            exit(1)
        }
        let sizes = (env("SIZES") ?? "64,1200,8192")
            .split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
        let negative = env("EXPECT_FAIL") != nil
        let label = env("CASE") ?? "?"
        let dialer = ShadowsocksDialer(name: label, config: config(), maps: maps())
        if negative {
            runNegative(dialer: dialer, echoPort: echoPort, label: label)
        } else {
            runPositive(dialer: dialer, echoPort: echoPort, label: label, sizes: sizes)
        }
        exit(0)
    }

    static func config() -> [String: String] {
        var config: [String: String] = [
            "server": env("SS_HOST") ?? "127.0.0.1",
            "port": env("SS_PORT") ?? "",
            "cipher": env("SS_CIPHER") ?? "2022-blake3-aes-128-gcm",
            "password": env("SS_PASSWORD") ?? "",
        ]
        if let plugin = env("SS_PLUGIN") { config["plugin"] = plugin }
        return config
    }

    static func maps() -> [String: [String: String]] {
        switch env("SS_PLUGIN") {
        case "v2ray-plugin":
            return ["plugin-opts": [
                "mode": env("V2_MODE") ?? "websocket",
                "host": env("V2_HOST") ?? "bing.com",
                "path": env("V2_PATH") ?? "/",
                "mux": env("V2_MUX") ?? "true",
            ]]
        case "obfs":
            return ["plugin-opts": [
                "mode": env("OBFS_MODE") ?? "http",
                "host": env("OBFS_HOST") ?? "bing.com",
            ]]
        default:
            return [:]
        }
    }

    // MARK: - supports() 语义

    /// SS2022 与 simple-obfs/v2ray-plugin 可以叠加；不认识的插件、
    /// v2ray-plugin 的 http-upgrade、非法 PSK 必须在注册阶段明确拒绝。
    static func checkSupports() {
        func supports(_ config: [String: String],
                      _ maps: [String: [String: String]] = [:]) -> Bool {
            ShadowsocksDialer.supports(config: config, maps: maps)
        }
        let base: [String: String] = [
            "server": "127.0.0.1", "port": "1",
            "cipher": "2022-blake3-aes-128-gcm",
            "password": "AAAAAAAAAAAAAAAAAAAAAA==",
        ]
        func with(_ extra: [String: String],
                  _ maps: [String: [String: String]] = [:]) -> Bool {
            var config = base
            for (key, value) in extra { config[key] = value }
            return supports(config, maps)
        }
        let obfsHTTP = with(["plugin": "obfs"], ["plugin-opts": [
            "mode": "http", "host": "bing.com",
        ]])
        let obfsTLS = with(["plugin": "obfs"], ["plugin-opts": [
            "mode": "tls", "host": "bing.com",
        ]])
        let v2rayMux = with(["plugin": "v2ray-plugin"], ["plugin-opts": [
            "mode": "websocket", "host": "bing.com", "path": "/", "mux": "true",
        ]])
        let v2rayNoMux = with(["plugin": "v2ray-plugin"], ["plugin-opts": [
            "mode": "websocket", "host": "bing.com", "path": "/", "mux": "false",
        ]])
        let unknownPlugin = with(["plugin": "kcptun-bogus"])
        let v2rayHTTPUpgrade = with(["plugin": "v2ray-plugin"], ["plugin-opts": [
            "mode": "websocket", "v2ray-http-upgrade": "true",
        ]])
        let badMode = with(["plugin": "obfs"], ["plugin-opts": ["mode": "udp"]])
        let badPSK = with(["password": "AAAA"])
        print("==> supports() obfs-http=\(obfsHTTP) obfs-tls=\(obfsTLS) "
              + "v2ray-mux=\(v2rayMux) v2ray-no-mux=\(v2rayNoMux) "
              + "unknown=\(unknownPlugin) http-upgrade=\(v2rayHTTPUpgrade) "
              + "bad-mode=\(badMode) bad-psk=\(badPSK)")
        guard obfsHTTP, obfsTLS, v2rayMux, v2rayNoMux else {
            print("FAIL supports() 拒绝了应支持的 SS2022 + simple-obfs/v2ray-plugin")
            exit(1)
        }
        guard !unknownPlugin, !v2rayHTTPUpgrade, !badMode, !badPSK else {
            print("FAIL supports() 接受了未实现/非法的 SS2022 插件组合")
            exit(1)
        }
        print("PASS supports()：SS2022+obfs/v2ray 放行，未实现插件/参数/PSK 明确拒绝")
    }

    // MARK: - 正向

    static func runPositive(dialer: ShadowsocksDialer, echoPort: UInt16,
                            label: String, sizes: [Int]) {
        guard !sizes.isEmpty else {
            print("FAIL \(label) SIZES 为空")
            exit(1)
        }
        let stream: ProxyStream
        do {
            stream = try waitConnect(dialer: dialer, host: "127.0.0.1",
                                     port: echoPort)
        } catch {
            print("FAIL \(label) 连接失败：\(error.localizedDescription)")
            exit(1)
        }
        for size in sizes {
            let payload = pattern(size: size)
            if let sendError = waitSend(stream, payload) {
                stream.cancel()
                print("FAIL \(label) \(size)B 发送失败：\(sendError.localizedDescription)")
                exit(1)
            }
            switch waitReceive(stream, expected: size, timeout: 10) {
            case .failure(let error):
                stream.cancel()
                print("FAIL \(label) \(size)B 接收失败：\(error.localizedDescription)")
                exit(1)
            case .timeout:
                stream.cancel()
                print("FAIL \(label) \(size)B 等待回显超时")
                exit(1)
            case .data(let echoed):
                guard echoed == payload else {
                    stream.cancel()
                    print("FAIL \(label) \(size)B 回显不一致（收到 \(echoed.count)B）")
                    exit(1)
                }
                print("PASS \(label) \(size)B 回显逐字节一致")
            }
        }
        stream.cancel()
        print("PASS \(label) 全部尺寸回显一致")
    }

    // MARK: - 负向

    /// 负向用例只要求「明确失败」：连接/握手/首包必须报错，不能建立出可用流。
    static func runNegative(dialer: ShadowsocksDialer, echoPort: UInt16,
                            label: String) {
        do {
            let stream = try waitConnect(dialer: dialer, host: "127.0.0.1",
                                         port: echoPort)
            // 有的失败只在第一包才暴露（obfs 握手是 lazy 的）。
            if let error = waitSend(stream, pattern(size: 64)) {
                stream.cancel()
                print("PASS \(label) 明确失败：\(error.localizedDescription)")
                return
            }
            switch waitReceive(stream, expected: 64, timeout: 8) {
            case .data:
                stream.cancel()
                print("FAIL \(label) 预期失败但实际上拿到了回显（静默降级？）")
                exit(1)
            case .failure(let error):
                stream.cancel()
                print("PASS \(label) 明确失败：\(error.localizedDescription)")
            case .timeout:
                stream.cancel()
                print("FAIL \(label) 既没失败也没回包（8s 超时，错误不明确）")
                exit(1)
            }
        } catch {
            print("PASS \(label) 明确失败：\(error.localizedDescription)")
        }
    }

    // MARK: - 工具

    enum ReceiveOutcome {
        case data(Data)
        case failure(Error)
        case timeout
    }

    final class Box<T>: @unchecked Sendable {
        var value: T?
    }

    static func waitConnect(dialer: ShadowsocksDialer, host: String,
                            port: UInt16) throws -> ProxyStream {
        let box = Box<Result<ProxyStream, Error>>()
        let semaphore = DispatchSemaphore(value: 0)
        dialer.connect(host: host, port: port, queue: .global()) { result in
            box.value = result
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 10) == .success,
              let result = box.value else {
            throw DialerError.transport("连接超时")
        }
        return try result.get()
    }

    static func waitSend(_ stream: ProxyStream, _ data: Data) -> Error? {
        let box = Box<Error?>()
        box.value = nil
        let semaphore = DispatchSemaphore(value: 0)
        let fired = Box<Bool>()
        fired.value = false
        stream.send(data) { error in
            box.value = error
            fired.value = true
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 10) == .timedOut {
            return DialerError.transport("发送超时")
        }
        guard fired.value == true else {
            return DialerError.transport("发送回调未触发")
        }
        return box.value ?? nil
    }

    static func waitReceive(_ stream: ProxyStream, expected: Int,
                            timeout: TimeInterval) -> ReceiveOutcome {
        let box = Box<ReceiveOutcome>()
        let semaphore = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            var data = Data()
            var failure: Error?
            while data.count < expected && failure == nil {
                var chunk: Data?
                var eof = false
                var error: Error?
                let inner = DispatchSemaphore(value: 0)
                stream.receive(maximumLength: expected - data.count) { d, done, e in
                    chunk = d
                    eof = done
                    error = e
                    inner.signal()
                }
                if inner.wait(timeout: .now() + timeout) == .timedOut {
                    box.value = .timeout
                    semaphore.signal()
                    return
                }
                if let error {
                    failure = error
                    break
                }
                if eof {
                    failure = DialerError.transport("回显提前结束")
                    break
                }
                guard let chunk, !chunk.isEmpty else {
                    failure = DialerError.transport("收到空数据")
                    break
                }
                data.append(chunk)
            }
            if let failure {
                box.value = .failure(failure)
            } else {
                box.value = .data(data)
            }
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + timeout) == .timedOut {
            return .timeout
        }
        return box.value ?? .failure(DialerError.transport("接收未返回结果"))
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
