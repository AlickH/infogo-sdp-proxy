import Darwin
import Foundation

/// KCP 代理验收工具（不启动 SDP 的 VPN/NE）。
///
/// 客户端模式：用 `ETWireEngine` 加入网络，模拟一个本地 TCP 应用向目标虚拟
/// IP:port 发一条 TCP 流，打印完成时间、重传次数、是否走了 KCP 代理。
/// 服务端模式：加入网络，同时提供两条回显路径：
///   - KCP 代理目的侧：拨本机 127.0.0.1:<echo-port> 的真实 TCP echo 服务；
///   - 普通 TCP：用户态 TCP 服务端直接回显（KCP 关闭时用）。
///
/// 用法：
///   easytier-kcp-proxy-test client --network N --secret S --ip 10.144.144.2 \
///     --peer udp://127.0.0.1:21230 [--peer ...] --target 10.144.144.3:9988 \
///     --bytes 120000 [--enable-kcp] [--disable-kcp-input] [--disable-p2p]
///   easytier-kcp-proxy-test server --network N --secret S --ip 10.144.144.3 \
///     --peer tcp://127.0.0.1:21220 --echo-port 9988 [--disable-p2p]
///
/// 输出以 `KCP_RESULT` 开头的 JSON，便于脚本断言。
@main
struct EasyTierKCPProxyTest {
    static var passed = 0
    static var failed = 0

    static func log(_ message: String) {
        print(message)
        fflush(stdout)
    }

    static func check(_ name: String, _ condition: Bool, _ detail: String = "") {
        if condition {
            passed += 1
            log("  PASS  \(name)\(detail.isEmpty ? "" : "  (\(detail))")")
        } else {
            failed += 1
            log("  FAIL  \(name)\(detail.isEmpty ? "" : "  (\(detail))")")
        }
    }

    struct Options {
        var mode = "client"
        var network = "et-kcp"
        var secret = "et-kcp-secret"
        var ip = "10.144.144.2"
        var peers: [String] = []
        var target = ""
        var bytes = 120_000
        var echoPort: UInt16 = 0
        var enableKCP = false
        var disableKCPInput = false
        var disableRelayKCP = false
        var disableP2P = true
        var timeout: Double = 60
        /// 引擎启动后等待多久再开始 TCP 传输（给丢包代理的 warmup 留窗口）。
        var startDelay: Double = 0
    }

    static func parse(_ arguments: [String]) -> Options {
        var options = Options()
        var index = 1
        if arguments.count > 1, !arguments[1].hasPrefix("--") {
            options.mode = arguments[1]
            index = 2
        }
        while index < arguments.count {
            let key = arguments[index]
            let value = index + 1 < arguments.count ? arguments[index + 1] : ""
            switch key {
            case "--network": options.network = value; index += 2
            case "--secret": options.secret = value; index += 2
            case "--ip": options.ip = value; index += 2
            case "--peer": options.peers.append(value); index += 2
            case "--target": options.target = value; index += 2
            case "--bytes": options.bytes = Int(value) ?? options.bytes; index += 2
            case "--echo-port": options.echoPort = UInt16(value) ?? 0; index += 2
            case "--timeout": options.timeout = Double(value) ?? options.timeout; index += 2
            case "--start-delay":
                options.startDelay = Double(value) ?? options.startDelay
                index += 2
            case "--enable-kcp": options.enableKCP = true; index += 1
            case "--disable-kcp-input": options.disableKCPInput = true; index += 1
            case "--disable-relay-kcp": options.disableRelayKCP = true; index += 1
            case "--disable-p2p": options.disableP2P = true; index += 1
            case "--p2p": options.disableP2P = false; index += 1
            default:
                log("未知参数 \(key)")
                index += 1
            }
        }
        return options
    }

    static func configuration(_ options: Options) -> MeshEngineConfiguration {
        MeshEngineConfiguration(
            networkName: options.network,
            networkSecret: options.secret,
            instanceName: "kcp-\(options.mode)-\(options.ip)",
            virtualIPv4: "\(options.ip)/24",
            peers: options.peers,
            listeners: [],
            mappedListeners: [],
            advertisedRoutes: [],
            exitNodes: [],
            enableExitNode: false,
            mtu: 1380,
            disableP2P: options.disableP2P,
            p2pOnly: false,
            disableUDPHolePunching: true,
            magicDNS: false,
            magicDNSZone: "et.net",
            stunServers: [],
            secureMode: false,
            secureModePrivateKey: nil,
            enableKCPProxy: options.enableKCP,
            disableKCPInput: options.disableKCPInput,
            disableRelayKCP: options.disableRelayKCP
        )
    }

    static func startEngine(_ options: Options) async -> ETWireEngine? {
        let engine = ETWireEngine(deviceSeed: Data("et-kcp-test-\(options.ip)".utf8))
        do {
            try await engine.start(configuration: configuration(options))
            return engine
        } catch {
            log("引擎启动失败：\(error.localizedDescription)")
            return nil
        }
    }

    static func address(_ string: String) -> (ip: UInt32, port: UInt16)? {
        let parts = string.split(separator: ":")
        guard parts.count == 2, let value = ETIPv4.value(String(parts[0])),
              let port = UInt16(parts[1]) else { return nil }
        return (value, port)
    }

    // MARK: - 客户端

    static func runClient(_ options: Options) async -> Int32 {
        guard let target = address(options.target) else {
            log("target 无效：\(options.target)")
            return 2
        }
        guard let localIP = ETIPv4.value(options.ip) else { return 2 }
        guard let engine = await startEngine(options) else { return 3 }

        let localPort = UInt16.random(in: 40000...60000)
        var client: SyntheticTCPClient!
        var acknowledged = 0

        engine.outboundHandler = { packet in
            acknowledged += 1
            client?.receive(packet)
        }
        client = SyntheticTCPClient(
            local: .init(ip: localIP, port: localPort),
            remote: .init(ip: target.ip, port: target.port)
        ) { packet in
            engine.receivePacketSync(PacketTunnelPacket(data: packet, protocolFamily: AF_INET))
        }

        // 等路由可用（官方中继与 B 的 OSPF 同步）。
        let routeDeadline = Date().addingTimeInterval(15)
        while Date() < routeDeadline {
            if engine.routePeerID(forIPv4: ETIPv4.string(target.ip)) != nil { break }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }

        let engineStartedAt = Date()
        // 丢包代理 warmup：先让 peer 链路握手完成，再让传输进入丢包区。
        if options.startDelay > 0 {
            let target = engineStartedAt.addingTimeInterval(options.startDelay)
            while Date() < target {
                try? await Task.sleep(nanoseconds: 50_000_000)
            }
        }
        let start = DispatchTime.now()
        client.begin()
        let payload = (0..<options.bytes).map { UInt8(0x61 + ($0 % 26)) }
        let expected = payload.map { byte -> UInt8 in
            (byte >= 0x61 && byte <= 0x7A) ? byte - 0x20 : byte
        }
        var sent = false
        var connectedAt: DispatchTime?
        var completedAt: DispatchTime?
        let deadline = Date().addingTimeInterval(options.timeout)
        while Date() < deadline {
            client.tick()
            if client.isConnected {
                if connectedAt == nil { connectedAt = DispatchTime.now() }
                if !sent {
                    client.enqueue(payload)
                    sent = true
                }
            }
            if sent, client.received.count >= expected.count {
                completedAt = DispatchTime.now()
                break
            }
            try? await Task.sleep(nanoseconds: 2_000_000)
        }
        let stats = engine.kcpProxyStatistics()
        let elapsedMs: UInt64
        if let completedAt {
            elapsedMs = (completedAt.uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000
        } else {
            elapsedMs = 0
        }
        let connectMs: UInt64
        if let connectedAt {
            connectMs = (connectedAt.uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000
        } else {
            connectMs = 0
        }
        let ok = completedAt != nil && client.received == expected
        let result: [String: Any] = [
            "ok": ok,
            "connected": client.isConnected,
            "bytes": client.received.count,
            "expected": expected.count,
            "elapsedMs": elapsedMs,
            "connectMs": connectMs,
            "kcpFlows": stats.flows,
            "kcpRetransmissions": stats.retransmissions,
            "kcpSourceEnabled": stats.enabled,
            "acks": acknowledged,
            "remoteClosed": client.isRemoteClosed,
            "pending": client.pendingByteCount,
            "unacked": client.unackedByteCount,
            "tcpRetransmissions": client.retransmissions,
        ]
        if let data = try? JSONSerialization.data(withJSONObject: result, options: [.sortedKeys]),
           let text = String(data: data, encoding: .utf8) {
            log("KCP_RESULT \(text)")
        }
        client.close()
        try? await Task.sleep(nanoseconds: 300_000_000)
        await engine.stop()
        return ok ? 0 : 1
    }

    // MARK: - 服务端

    static func runServer(_ options: Options) async -> Int32 {
        guard let localIP = ETIPv4.value(options.ip), options.echoPort != 0 else {
            log("--echo-port 无效")
            return 2
        }
        let echo: LocalTCPEchoServer
        do {
            echo = try LocalTCPEchoServer()
        } catch {
            log("TCP echo 服务启动失败：\(error.localizedDescription)")
            return 3
        }
        guard let engine = await startEngine(options) else { return 3 }
        defer { echo.stop() }
        log("SERVER_READY echoPort=\(echo.port)")

        let server = SyntheticTCPEchoServer(virtualIP: localIP)
        server.setSender { packet in
            engine.receivePacketSync(PacketTunnelPacket(data: packet, protocolFamily: AF_INET))
        }
        engine.outboundHandler = { packet in
            server.receive(packet)
        }

        let deadline = Date().addingTimeInterval(options.timeout)
        while Date() < deadline {
            server.tick()
            if server.bytesReceived > 0, server.bytesReceived == server.bytesSent {
                // 继续跑一会儿，让 FIN/ACK 收尾
                try? await Task.sleep(nanoseconds: 500_000_000)
                break
            }
            try? await Task.sleep(nanoseconds: 2_000_000)
        }
        let stats = engine.kcpProxyStatistics()
        let result: [String: Any] = [
            "bytesReceived": server.bytesReceived,
            "bytesSent": server.bytesSent,
            "serverRetransmissions": server.retransmissions,
            "serverDataSegments": server.dataSegments,
            "serverOutOfOrder": server.outOfOrderDrops,
            "serverSyns": server.synCount,
            "serverPending": server.debugPending,
            "serverWindow": server.debugWindow,
            "serverInflight": server.debugInflight,
            "kcpFlows": stats.flows,
            "kcpRetransmissions": stats.retransmissions,
        ]
        if let data = try? JSONSerialization.data(withJSONObject: result, options: [.sortedKeys]),
           let text = String(data: data, encoding: .utf8) {
            log("KCP_SERVER_RESULT \(text)")
        }
        echo.stop()
        await engine.stop()
        return 0
    }

    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        let options = parse(CommandLine.arguments)
        log("=== EasyTier KCP 代理验收（\(options.mode)）===")
        let code: Int32
        switch options.mode {
        case "client": code = await runClient(options)
        case "server": code = await runServer(options)
        default:
            log("mode 必须是 client/server")
            exit(2)
        }
        log("通过 \(passed) 项，失败 \(failed) 项")
        exit(code)
    }
}
