import Foundation
import CryptoKit

/// Hysteria2 realm 客户端自检。
///
/// 服务端由 mihomo 提供：
///   - `hysteria2-realm` listener：realm 控制面（HTTP 或 HTTPS）；
///   - `hysteria2` listener：注册到该 realm 的 hysteria2 服务端。
/// 本探针只做客户端：realm 打洞 → hysteria2 QUIC 握手 → 本机 TCP/UDP 回显。
///
/// 环境变量：
///   HY_MODE=realm|direct        默认 realm；direct 用于「服务端本身可达」对照
///   HY_SERVER / HY_PORT / HY_AUTH / HY_SNI / HY_INSECURE
///   HY_REALM_SERVER_URL / HY_REALM_TOKEN / HY_REALM_ID / HY_REALM_STUN
///   HY_REALM_SNI / HY_REALM_SKIP_VERIFY
///   HY_FLAT=1                   用平铺字段（realm-id / realm-server-url…）
///                               而不是 maps["realm-opts"] 传 realm 配置
///   HY_EXTRA_*                  追加任意配置字段，用来构造负向用例
///   HY_EXPECT_ERROR=<substr>    只断言拨号失败且错误信息包含该子串
///
/// 覆盖：realm 打洞后 TCP 64/1200/8192 字节回显、UDP 回显、同一连接二次拨号。

// MARK: - 主流程

let mode = selftestEnv("HY_MODE", "realm").lowercased()
let server = selftestEnv("HY_SERVER", "127.0.0.1")
let port = UInt16(selftestEnv("HY_PORT")) ?? 0
let auth = selftestEnv("HY_AUTH")
let sni = selftestEnv("HY_SNI")
let insecure = selftestEnv("HY_INSECURE", "1") == "1"
let queue = DispatchQueue(label: "hy2.realm.selftest")
nonisolated(unsafe) var dialer: ProxyDialer!
nonisolated(unsafe) var echo: EchoServers!

func dialEcho(_ label: String) -> ProxyStream {
    let semaphore = DispatchSemaphore(value: 0)
    let box = LockedBox<Result<ProxyStream, Error>>()
    dialer.connect(host: "127.0.0.1", port: echo.tcpPort, queue: queue) { value in
        box.set(value)
        semaphore.signal()
    }
    guard semaphore.wait(timeout: .now() + 60) == .success else {
        selftestFail("\(label): 拨号超时")
    }
    guard let result = box.value else { selftestFail("\(label): 没有结果") }
    switch result {
    case .success(let stream):
        return stream
    case .failure(let error):
        selftestFail("\(label): \(error)")
    }
}

func roundTrip(_ label: String, size: Int) {
    let stream = dialEcho(label)
    defer { stream.cancel() }
    var payload = Data(count: size)
    payload.withUnsafeMutableBytes { raw in
        for i in 0..<raw.count { raw[i] = UInt8((i &* 37 &+ 11) & 0xff) }
    }
    let started = selftestNow()
    if let error = sendAll(stream, payload) { selftestFail("\(label): 发送失败 \(error)") }
    guard let echoed = readExactly(stream, size) else { selftestFail("\(label): 读回失败") }
    guard echoed == payload else { selftestFail("\(label): 回显不一致") }
    let elapsed = Double(selftestNow() - started) / 1_000_000_000
    let digest = SHA256.hash(data: echoed)
    print("PASS \(label) \(size) 字节 双向 \(String(format: "%.3f", elapsed))s "
          + "sha256=\(digest.compactMap { String(format: "%02x", $0) }.joined().prefix(16))")
}

func appendExtraConfig(_ config: inout [String: String],
                       maps: inout [String: [String: String]]) {
    for (key, value) in ProcessInfo.processInfo.environment where key.hasPrefix("HY_EXTRA_") {
        // 环境变量名不能带连字符：HY_EXTRA_REALM_SERVER_URL → realm-opts.server-url。
        let name = String(key.dropFirst("HY_EXTRA_".count)).lowercased()
        if name.hasPrefix("realm_") {
            var realm = maps["realm-opts"] ?? [:]
            let subKey = String(name.dropFirst("realm_".count))
                .replacingOccurrences(of: "_", with: "-")
            realm[subKey] = value
            maps["realm-opts"] = realm
        } else {
            config[name.replacingOccurrences(of: "_", with: "-")] = value
        }
    }
}

@main
struct Hysteria2RealmSelfTest {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        guard port > 0, !auth.isEmpty else { selftestFail("HY_PORT / HY_AUTH 缺失") }

        var config: [String: String] = [
            "server": server, "port": String(port),
            "sni": sni.isEmpty ? server : sni,
            "skip-cert-verify": insecure ? "true" : "false",
            "password": auth,
        ]
        var maps: [String: [String: String]] = [:]
        let realmID = selftestEnv("HY_REALM_ID")
        if mode == "realm" {
            let serverURL = selftestEnv("HY_REALM_SERVER_URL")
            let token = selftestEnv("HY_REALM_TOKEN")
            let stun = selftestEnv("HY_REALM_STUN")
            let realmSNI = selftestEnv("HY_REALM_SNI")
            let realmSkip = selftestEnv("HY_REALM_SKIP_VERIFY", "1") == "1"
            guard !serverURL.isEmpty, !token.isEmpty, !realmID.isEmpty, !stun.isEmpty else {
                selftestFail("HY_REALM_SERVER_URL / HY_REALM_TOKEN / HY_REALM_ID / HY_REALM_STUN 缺失")
            }
            if selftestEnv("HY_FLAT") == "1" {
                config["realm-id"] = realmID
                config["realm-server-url"] = serverURL
                config["realm-token"] = token
                config["realm-stun-servers"] = stun
                if !realmSNI.isEmpty { config["realm-sni"] = realmSNI }
                if realmSkip { config["realm-skip-cert-verify"] = "true" }
            } else {
                var realm: [String: String] = [
                    "enable": "true",
                    "server-url": serverURL,
                    "token": token,
                    "realm-id": realmID,
                    "stun-servers": stun,
                ]
                if !realmSNI.isEmpty { realm["sni"] = realmSNI }
                if realmSkip { realm["skip-cert-verify"] = "true" }
                maps["realm-opts"] = realm
            }
        }
        appendExtraConfig(&config, maps: &maps)

        let expectError = selftestEnv("HY_EXPECT_ERROR")
        dialer = Hysteria2Dialer(name: "selftest", config: config, maps: maps)
        print("=== hy2 realm 自检 mode=\(mode) 控制面=\(selftestEnv("HY_REALM_SERVER_URL", "-")) "
              + "flat=\(selftestEnv("HY_FLAT", "0")) ===")

        if !expectError.isEmpty {
            let box = LockedBox<Result<ProxyStream, Error>>()
            let semaphore = DispatchSemaphore(value: 0)
            dialer.connect(host: "127.0.0.1", port: 9, queue: queue) { result in
                box.set(result)
                semaphore.signal()
            }
            guard semaphore.wait(timeout: .now() + 60) == .success,
                  let result = box.value else {
                selftestFail("期望失败，但拨号没有返回")
            }
            guard case .failure(let error) = result else {
                selftestFail("期望失败，但拨号成功了（存在直连回退）")
            }
            let text = String(describing: error)
            guard text.contains(expectError) else {
                selftestFail("错误信息不含「\(expectError)」: \(text)")
            }
            print("PASS 明确失败且不直连: \(text)")
            exit(0)
        }

        echo = EchoServers()
        defer { echo.stop() }
        print("=== TCP echo=\(echo.tcpPort) UDP echo=\(echo.udpPort) ===")

        roundTrip("TCP 64B", size: 64)
        roundTrip("TCP 1200B", size: 1200)
        roundTrip("TCP 8192B", size: 8192)

        // UDP 回显（DATAGRAM）。
        guard let transport = dialer.udpTransport(host: "127.0.0.1",
                                                  port: echo.udpPort,
                                                  queue: queue) else {
            selftestFail("UDP: 无法创建会话")
        }
        defer { transport.close() }
        if let error = transport.send(Data("realm-udp-echo".utf8), host: "127.0.0.1",
                                      port: echo.udpPort) {
            selftestFail("UDP: 发送失败 \(error)")
        }
        guard let reply = transport.receive() else { selftestFail("UDP: 等待回显超时") }
        guard String(data: reply.payload, encoding: .utf8) == "realm-udp-echo" else {
            selftestFail("UDP: 回显不一致 \(reply.payload.count) 字节")
        }
        print("PASS UDP 回显 \(reply.address) \(reply.payload.count) 字节")

        // 复用同一条 QUIC 连接再拨一次。
        roundTrip("TCP 复用连接", size: 1200)

        print("PASS Hysteria2 realm（\(mode)）")
        exit(0)
    }
}
