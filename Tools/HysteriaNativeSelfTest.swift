import Foundation
import CryptoKit

/// Hysteria2 / Hysteria v1 原生拨号器的本机端到端自检。
///
/// 环境变量：
///   HY_KIND=hy2|hy1
///   HY_SERVER HY_PORT HY_AUTH HY_SNI HY_INSECURE
///   HY_OBFS HY_OBFS_PASSWORD HY_PORTS HY_HOP HY_HOLD
///   HY1_UP HY1_DOWN HY1_ALPN HY1_PROTOCOL HY1_FAST_OPEN HY_EXPECT_ERROR
///
/// hy1 里 HY_OBFS 是 v1 的 obfs 密码（XPlus），HY1_PROTOCOL 是
/// udp/wechat/wechat-video。HY_EXPECT_ERROR 非空时只断言拨号失败且错误
/// 信息包含该子串（用于 faketcp 的明确报错）。
///
/// 覆盖：TCP 小包 + 1MB 回显、UDP 回显、跨端口跳跃后的再次拨号。
/// 不启动 VPN，仅使用本机回显服务。

// MARK: - 主流程

let kind = selftestEnv("HY_KIND", "hy2").lowercased()
let server = selftestEnv("HY_SERVER", "127.0.0.1")
let port = UInt16(selftestEnv("HY_PORT")) ?? 0
let auth = selftestEnv("HY_AUTH")
let sni = selftestEnv("HY_SNI")
let insecure = selftestEnv("HY_INSECURE", "1") == "1"
let obfs = selftestEnv("HY_OBFS")
let obfsPassword = selftestEnv("HY_OBFS_PASSWORD")
let ports = selftestEnv("HY_PORTS")
let hop = Double(selftestEnv("HY_HOP")) ?? 0
let hold = Double(selftestEnv("HY_HOLD")) ?? 0
let targetHost = selftestEnv("HY_TARGET_HOST", "127.0.0.1")
let tcpTargetPort = UInt16(selftestEnv("HY_TCP_TARGET_PORT")) ?? 0
let udpTargetPort = UInt16(selftestEnv("HY_UDP_TARGET_PORT")) ?? 0
let queue = DispatchQueue(label: "hy.selftest")
nonisolated(unsafe) var dialer: ProxyDialer!
nonisolated(unsafe) var echo: EchoServers!

func dialEcho(_ label: String) -> ProxyStream {
    let semaphore = DispatchSemaphore(value: 0)
    let box = LockedBox<Result<ProxyStream, Error>>()
    let port = tcpTargetPort > 0 ? tcpTargetPort : echo.tcpPort
    dialer.connect(host: targetHost, port: port, queue: queue) { value in
        box.set(value)
        semaphore.signal()
    }
    guard semaphore.wait(timeout: .now() + 15) == .success else {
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
        for i in 0..<raw.count { raw[i] = UInt8((i &* 31 &+ 7) & 0xff) }
    }
    let started = selftestNow()
    if let error = sendAll(stream, payload) { selftestFail("\(label): 发送失败 \(error)") }
    guard let echoed = readExactly(stream, size) else { selftestFail("\(label): 读回失败") }
    guard echoed == payload else { selftestFail("\(label): 回显不一致") }
    let elapsed = Double(selftestNow() - started) / 1_000_000_000
    let digest = SHA256.hash(data: echoed)
    print("PASS \(label) \(size) 字节 双向 \(String(format: "%.2f", elapsed))s "
          + "sha256=\(digest.compactMap { String(format: "%02x", $0) }.joined().prefix(16))")
}

@main
struct HysteriaNativeSelfTest {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        guard port > 0, !auth.isEmpty else { selftestFail("HY_PORT / HY_AUTH 缺失") }

        echo = EchoServers()
        defer { echo.stop() }
        print("=== \(kind) TCP echo=\(echo.tcpPort) UDP echo=\(echo.udpPort) ===")

        var config: [String: String] = [
            "server": server, "port": String(port), "sni": sni,
            "skip-cert-verify": insecure ? "true" : "false",
        ]
        if kind == "hy2" {
            config["password"] = auth
            if !obfs.isEmpty {
                config["obfs"] = obfs
                config["obfs-password"] = obfsPassword
            }
            if !ports.isEmpty {
                config["ports"] = ports
                config["hop-interval"] = String(Int(hop))
            }
            let down = selftestEnv("HY_DOWN")
            let up = selftestEnv("HY_UP")
            if !down.isEmpty { config["down"] = down }
            if !up.isEmpty { config["up"] = up }
            dialer = Hysteria2Dialer(name: "selftest", config: config)
        } else {
            config["auth-str"] = auth
            config["up"] = selftestEnv("HY1_UP", "100 Mbps")
            config["down"] = selftestEnv("HY1_DOWN", "100 Mbps")
            let alpn = selftestEnv("HY1_ALPN")
            if !alpn.isEmpty { config["alpn"] = alpn }
            let protocolName = selftestEnv("HY1_PROTOCOL")
            if !protocolName.isEmpty { config["protocol"] = protocolName }
            if selftestEnv("HY1_FAST_OPEN") == "1" { config["fast-open"] = "true" }
            if !obfs.isEmpty { config["obfs"] = obfs }
            if !ports.isEmpty {
                config["ports"] = ports
                config["hop-interval"] = String(Int(hop))
            }
            dialer = Hysteria1Dialer(name: "selftest", config: config)
        }

        let expectError = selftestEnv("HY_EXPECT_ERROR")
        if !expectError.isEmpty {
            let box = LockedBox<Result<ProxyStream, Error>>()
            let semaphore = DispatchSemaphore(value: 0)
            dialer.connect(host: "127.0.0.1", port: 9, queue: queue) { result in
                box.set(result)
                semaphore.signal()
            }
            guard semaphore.wait(timeout: .now() + 10) == .success,
                  let result = box.value else {
                selftestFail("期望配置错误，但拨号没有返回")
            }
            guard case .failure(let error) = result else {
                selftestFail("期望配置错误，但拨号成功了")
            }
            let text = String(describing: error)
            guard text.contains(expectError) else {
                selftestFail("错误信息不含「\(expectError)」: \(text)")
            }
            print("PASS 配置错误明确报出: \(text)")
            exit(0)
        }

        roundTrip("TCP 小包", size: 64)
        roundTrip("TCP 1MB", size: 1024 * 1024)

        // UDP：直接测 transport（UDPFlow 的 IP 包封装由引擎覆盖）。
        let udpPort = udpTargetPort > 0 ? udpTargetPort : echo.udpPort
        guard let transport = dialer.udpTransport(host: targetHost,
                                                  port: udpPort,
                                                  queue: queue) else {
            selftestFail("UDP: 无法创建会话")
        }
        defer { transport.close() }
        if let error = transport.send(Data("hello-udp".utf8), host: targetHost,
                                      port: udpPort) {
            selftestFail("UDP: 发送失败 \(error)")
        }
        guard let reply = transport.receive() else { selftestFail("UDP: 等待回显超时") }
        guard String(data: reply.payload, encoding: .utf8) == "hello-udp" else {
            selftestFail("UDP: 回显不一致 \(reply.payload.count) 字节")
        }
        print("PASS UDP 回显 \(reply.address) \(reply.payload.count) 字节")

        // 跨端口跳跃：用同一条 QUIC 连接再拨一次。
        if hold > 0 {
            print("等待 \(Int(hold))s 跨过端口跳跃点...")
            Thread.sleep(forTimeInterval: hold)
            roundTrip("TCP 跳跃后", size: 1024 * 1024)
        }

        print("PASS \(kind)")
        exit(0)
    }
}
