import Darwin
import Foundation

/// KCP 代理自检（不启动 SDP 的 VPN/NE，不需要官方节点）：
///
///   1. `ETKCPEndpoint` 建连/双向数据/半关闭（对应官方 endpoint 的
///      connect/accept 语义）；
///   2. 源侧 TCP 终结栈 ↔ KCP ↔ 目的侧拨真实 TCP 的完整路径：
///      用户态模拟 TCP 客户端 → 源代理 SYN-ACK/数据 → KCP 会话 →
///      目的代理拨本机 TCP echo 服务 → 原路返回；
///   3. 能力协商：`allowsKCPTo == false` 时 SYN 不被接管（回退普通 TCP）。
@main
struct ETKCPProxySelfTest {
    static var passed = 0
    static var failed = 0

    static func check(_ name: String, _ condition: Bool, _ detail: String = "") {
        if condition {
            passed += 1
            print("  PASS  \(name)\(detail.isEmpty ? "" : "  (\(detail))")")
        } else {
            failed += 1
            print("  FAIL  \(name)\(detail.isEmpty ? "" : "  (\(detail))")")
        }
    }

    static func nowMs(_ start: DispatchTime) -> UInt32 {
        UInt32(truncatingIfNeeded:
            (DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000)
    }

    // MARK: - 用例 1：端点建连

    static func endpointHandshake() {
        let source = ETKCPEndpoint()
        let destination = ETKCPEndpoint()
        var sourcePackets = 0
        var destinationPackets = 0
        source.sendPacket = { packet in
            sourcePackets += 1
            destination.input(packet.encode())
        }
        destination.sendPacket = { packet in
            destinationPackets += 1
            source.input(packet.encode())
        }
        source.log = { print("    [src-ep] \($0)") }
        destination.log = { print("    [dst-ep] \($0)") }
        source.start()
        destination.start()

        let connData = Data("conn-data".utf8)
        var accepted: ETKCPConnection?
        let acceptThread = Thread {
            accepted = destination.accept(timeout: 5)
        }
        acceptThread.start()

        let client = source.connect(
            srcSessionID: 1,
            dstSessionID: 2,
            connData: connData,
            timeout: 5
        )
        check("端点建连成功", client != nil)
        guard let client else { return }

        // 等 accept
        let deadline = Date().addingTimeInterval(6)
        while accepted == nil && Date() < deadline { usleep(2000) }
        check("目的端点 accept 到同一会话", accepted != nil,
              "packets src=\(sourcePackets) dst=\(destinationPackets)")
        guard let server = accepted else { return }

        let serverData = destination.connData(for: server.connID)
        check("SYN 携带的 KcpConnData 原样到达",
              serverData == connData, "\(String(decoding: serverData ?? Data(), as: UTF8.self))")

        let payload = Array(repeating: UInt8(0x41), count: 60_000)
        var received: [UInt8] = []
        let reader = Thread {
            while received.count < payload.count {
                guard let chunk = server.read() else { break }
                received.append(contentsOf: chunk)
            }
        }
        reader.start()
        var offset = 0
        while offset < payload.count {
            let end = min(offset + 8192, payload.count)
            _ = client.write(Data(payload[offset..<end]))
            offset = end
        }
        let transferDeadline = Date().addingTimeInterval(10)
        while received.count < payload.count && Date() < transferDeadline {
            usleep(2000)
        }
        check("端点间双向数据完整（60KB）", received == payload,
              "recv=\(received.count)")

        // 半关闭：客户端关写 → 服务端读到 EOF。
        client.closeWrite()
        var eof = false
        let eofDeadline = Date().addingTimeInterval(5)
        let eofThread = Thread {
            while Date() < eofDeadline {
                if server.read() == nil {
                    eof = true
                    return
                }
            }
        }
        eofThread.start()
        while !eof && Date() < eofDeadline { usleep(5000) }
        check("发送方向关闭后对端读到 EOF", eof)
        client.close()
        server.close()
    }

    // MARK: - 用例 2：完整代理路径

    struct ProxyRig {
        let source: ETKCPProxySource
        let destination: ETKCPProxyDestination
        let sourceEndpoint: ETKCPEndpoint
        let destinationEndpoint: ETKCPEndpoint
        var deliverToClient: ((Data) -> Void)?
    }

    static func makeRig(
        sourcePeerID: UInt32,
        destinationPeerID: UInt32,
        destinationVirtualIP: String,
        deliver: @escaping (Data) -> Void
    ) -> ProxyRig {
        let sourceEndpoint = ETKCPEndpoint()
        let destinationEndpoint = ETKCPEndpoint()
        let source = ETKCPProxySource(endpoint: sourceEndpoint, localPeerID: sourcePeerID)
        let destination = ETKCPProxyDestination(
            endpoint: destinationEndpoint,
            localVirtualIPv4: destinationVirtualIP
        )
        source.emit = deliver
        let start = DispatchTime.now()
        let stamp = { String(format: "%.2fs", Double(DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1e9) }
        source.log = { print("    [src \(stamp())] \($0)") }
        destination.log = { print("    [dst \(stamp())] \($0)") }
        source.setEndpointLog { print("    [src-ep \(stamp())] \($0)") }
        destination.setEndpointLog { print("    [dst-ep \(stamp())] \($0)") }
        source.setSender { _, _, packet in
            destinationEndpoint.input(packet.encode())
        }
        destination.setSender { _, _, packet in
            sourceEndpoint.input(packet.encode())
        }
        source.start()
        destination.start()
        return ProxyRig(
            source: source,
            destination: destination,
            sourceEndpoint: sourceEndpoint,
            destinationEndpoint: destinationEndpoint,
            deliverToClient: deliver
        )
    }

    static func proxyRoundTrip() {
        guard let echo = try? LocalTCPEchoServer() else {
            check("本机 TCP echo 服务启动", false)
            return
        }
        defer { echo.stop() }

        var client: SyntheticTCPClient!
        var rig: ProxyRig!
        let clientIP = ETIPv4.value("10.144.144.2")!
        let serverIP = ETIPv4.value("10.144.144.3")!
        rig = makeRig(
            sourcePeerID: 1,
            destinationPeerID: 2,
            destinationVirtualIP: "10.144.144.3"
        ) { packet in
            client?.receive(packet)
        }
        rig.source.routePeer = { ip in ip == serverIP ? 2 : nil }
        rig.source.allowsKCPTo = { peer in peer == 2 }

        client = SyntheticTCPClient(
            local: .init(ip: clientIP, port: 40_000),
            remote: .init(ip: serverIP, port: echo.port)
        ) { packet in
            _ = rig.source.handleOutbound(packet)
        }
        client.begin()

        let deadline = Date().addingTimeInterval(5)
        while !client.isConnected && Date() < deadline {
            client.tick()
            usleep(3000)
        }
        check("源代理返回 SYN-ACK", client.isConnected)

        let payload = (0..<30_000).map { UInt8(0x61 + ($0 % 26)) }
        client.enqueue(payload)
        let expected = payload.map { byte -> UInt8 in
            (byte >= 0x61 && byte <= 0x7A) ? byte - 0x20 : byte
        }
        let transferDeadline = Date().addingTimeInterval(15)
        var lastPrint = Date()
        while client.received.count < expected.count && Date() < transferDeadline {
            client.tick()
            usleep(3000)
            if Date().timeIntervalSince(lastPrint) > 1 {
                lastPrint = Date()
                print("    [test] recv=\(client.received.count) pending=\(client.pendingByteCount)")
            }
        }
        check("TCP 流经 KCP 代理往返（30KB echo）",
              client.received == expected,
              "recv=\(client.received.count)/\(expected.count)")

        client.close()
        let closeStart = Date()
        let closeDeadline = Date().addingTimeInterval(60)
        while !client.isRemoteClosed && Date() < closeDeadline {
            client.tick()
            usleep(3000)
        }
        check("目的侧关闭后客户端收到 FIN", client.isRemoteClosed,
              String(format: "%.2fs", Date().timeIntervalSince(closeStart)))

        rig.source.stop()
        rig.destination.stop()
    }

    static func fallbackWhenPeerLacksKCP() {
        let clientIP = ETIPv4.value("10.144.144.2")!
        let serverIP = ETIPv4.value("10.144.144.3")!
        var client: SyntheticTCPClient!
        var deliveredToClient = 0
        let rig = makeRig(
            sourcePeerID: 1,
            destinationPeerID: 2,
            destinationVirtualIP: "10.144.144.3"
        ) { packet in
            deliveredToClient += 1
            client?.receive(packet)
        }
        rig.source.routePeer = { ip in ip == serverIP ? 2 : nil }
        rig.source.allowsKCPTo = { _ in false }
        client = SyntheticTCPClient(
            local: .init(ip: clientIP, port: 40_001),
            remote: .init(ip: serverIP, port: 9999)
        ) { packet in
            _ = rig.source.handleOutbound(packet)
        }
        client.begin()
        usleep(200_000)
        check("目的 peer 不支持 KCP 时不接管 SYN（回退普通 TCP）",
              !client.isConnected && deliveredToClient == 0)
        rig.source.stop()
        rig.destination.stop()
    }

    // MARK: - 用例 4：ET6 RFC 7323 Window Scale

    static func windowScaleNegotiation() {
        let clientIP = ETIPv4.value("10.144.144.2")!
        let serverIP = ETIPv4.value("10.144.144.3")!

        // 1. 解析带 MSS + NOP + WScale(7) 的 SYN
        let synWithWS = ETKCPIPv4TCP.build(
            src: clientIP, dst: serverIP, srcPort: 50001, dstPort: 8080,
            seq: 1000, ack: 0, flags: ETKCPTCPFlags.syn, window: 65535,
            payload: Data(), mss: 1460, windowScale: 7
        )
        let parsedSyn = ETKCPIPv4TCP.parse(synWithWS)
        check("ET6 解析 MSS+NOP+WScale(7) SYN",
              parsedSyn?.segment.windowScale == 7 && synWithWS.count == 48)

        // 2. 构造 SYN-ACK 带 mss: 1200, windowScale: 6 -> TCP 头 28 字节、校验和合法、往返一致
        let synAck = ETKCPIPv4TCP.build(
            src: serverIP, dst: clientIP, srcPort: 8080, dstPort: 50001,
            seq: 2000, ack: 1001, flags: ETKCPTCPFlags.syn | ETKCPTCPFlags.ack,
            window: 65535, payload: Data(), mss: 1200, windowScale: 6
        )
        let tcpDataOffset = Int(synAck[20 + 12] >> 4) * 4
        let parsedSynAck = ETKCPIPv4TCP.parse(synAck)
        check("ET6 SYN-ACK 带 MSS+WScale(6) 头长 28B 且往返一致",
              tcpDataOffset == 28 && parsedSynAck?.segment.windowScale == 6)

        // 3. 客户端不带 WScale 时，ETKCPProxyFlow 发出的 SYN-ACK 不携带 WScale
        let keyNoWS = ETKCPProxyFlow.Key(srcIP: clientIP, srcPort: 50002, dstIP: serverIP, dstPort: 8080)
        var capturedNoWS: Data?
        let flowNoWS = ETKCPProxyFlow(
            key: keyNoWS, clientSequence: 100, clientWindow: 4096,
            clientWindowScale: nil, connData: Data(), log: { _ in }
        )
        flowNoWS.emit = { capturedNoWS = $0 }
        flowNoWS.handle(ETKCPIPv4TCP.Segment(
            srcPort: 50002, dstPort: 8080, seq: 100, ack: 0,
            flags: ETKCPTCPFlags.syn, window: 4096, payload: Data(), windowScale: nil
        ))
        let parsedNoWS = capturedNoWS.flatMap { ETKCPIPv4TCP.parse($0) }
        check("ET6 客户端无 WScale 时 SYN-ACK 不带 WScale",
              parsedNoWS != nil && parsedNoWS?.segment.windowScale == nil)
        flowNoWS.close()

        // 4. 客户端带 WScale(7) 时，SYN 本身不缩放，后续 ACK 按 shift=7 缩放突破 65535
        let keyWS = ETKCPProxyFlow.Key(srcIP: clientIP, srcPort: 50003, dstIP: serverIP, dstPort: 8080)
        var capturedWS: Data?
        let flowWS = ETKCPProxyFlow(
            key: keyWS, clientSequence: 500, clientWindow: 4096,
            clientWindowScale: 7, connData: Data(), log: { _ in }
        )
        flowWS.emit = { capturedWS = $0 }
        check("ET6 SYN 初始 appWindow 不缩放", flowWS.effectiveAppWindow == 4096)
        flowWS.handle(ETKCPIPv4TCP.Segment(
            srcPort: 50003, dstPort: 8080, seq: 500, ack: 0,
            flags: ETKCPTCPFlags.syn, window: 4096, payload: Data(), windowScale: 7
        ))
        let parsedWSSynAck = capturedWS.flatMap { ETKCPIPv4TCP.parse($0) }
        check("ET6 客户端带 WScale 时 SYN-ACK 回传 WScale(6)",
              parsedWSSynAck?.segment.windowScale == 6)
        // 非 SYN ACK：window=4096, shift=7 -> 524288 (> 65535)
        flowWS.handle(ETKCPIPv4TCP.Segment(
            srcPort: 50003, dstPort: 8080, seq: 501, ack: (parsedWSSynAck?.segment.seq ?? 0) &+ 1,
            flags: ETKCPTCPFlags.ack, window: 4096, payload: Data(), windowScale: nil
        ))
        check("ET6 非 SYN ACK 窗口缩放突破 65535（4096<<7 == 524288）",
              flowWS.effectiveAppWindow == 524_288)
        flowWS.close()
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== KCP 代理自检 ===")
        endpointHandshake()
        proxyRoundTrip()
        fallbackWhenPeerLacksKCP()
        windowScaleNegotiation()
        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
