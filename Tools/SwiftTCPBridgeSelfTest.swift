import Foundation

// LwIPDirectBridge 生命周期与来源门控自检。
// 通过脚本从 StreamProxyEngine+HevBridge.swift 抽取真实桥接实现与本文件一起编译。

final class StreamProxyEngine {}

enum Diag {
    enum Level { case warning }
    static func log(_ module: String, _ message: String) {}
    static func log(_ level: Level, _ module: String, _ message: String) {}
}

private final class BridgeHarness: @unchecked Sendable {
    let bridge = LwIPDirectBridge.shared
    private let lock = NSLock()
    private var outputs: [Data] = []
    private var accepted: [LwIPTCPStream] = []
    private var failures: [UInt64] = []

    static let clientIP: [UInt8] = [10, 1, 2, 3]
    static let serverIP: [UInt8] = [198, 18, 0, 1]

    func start(owner: AnyObject) -> LwIPDirectBridge.OwnerToken {
        bridge.start(
            owner: owner,
            mtu: 1500,
            onOutput: { [weak self] pkt in
                self?.lock.lock()
                self?.outputs.append(pkt)
                self?.lock.unlock()
            },
            onAccept: { [weak self] stream, _, _, _, _, _ in
                let id = stream.connID
                stream.onFailure = { [weak self] _ in
                    self?.lock.lock()
                    self?.failures.append(id)
                    self?.lock.unlock()
                }
                self?.lock.lock()
                self?.accepted.append(stream)
                self?.lock.unlock()
            }
        )
    }

    func waitForQueue() {
        bridge.queue.sync {}
    }

    func stop(_ token: LwIPDirectBridge.OwnerToken) {
        bridge.stop(token)
        waitForQueue()
    }

    func takeOutputs() -> [Data] {
        lock.lock(); defer { lock.unlock() }
        let out = outputs
        outputs.removeAll()
        return out
    }

    func acceptedCount() -> Int {
        lock.lock(); defer { lock.unlock() }
        return accepted.count
    }

    func acceptedSince(_ index: Int) -> [LwIPTCPStream] {
        lock.lock(); defer { lock.unlock() }
        guard index < accepted.count else { return [] }
        return Array(accepted[index...])
    }

    func hasFailure(for connID: UInt64) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return failures.contains(connID)
    }

    func sendSYN(clientPort: UInt16, clientISN: UInt32 = 9_000) {
        let syn = TestTCPPacketBuilder.build(
            v6: false, src: Self.clientIP, dst: Self.serverIP,
            srcPort: clientPort, dstPort: 443,
            seq: clientISN, ack: 0, flags: 0x02, window: 65535
        )
        bridge.input(syn)
    }

    /// 发起完整三次握手并返回桥创建的流。过程中会清空输出，便于后续断言。
    func openConnection(
        clientPort: UInt16, clientISN: UInt32 = 9_000, finalWindow: UInt16 = 65535
    ) -> (stream: LwIPTCPStream, serverISN: UInt32)? {
        _ = takeOutputs()
        sendSYN(clientPort: clientPort, clientISN: clientISN)
        waitForQueue()
        guard let synAck = takeOutputs().compactMap(TestTCPPacketBuilder.parse).last,
              (synAck.flags & 0x12) == 0x12 else { return nil }
        let serverISN = synAck.seq
        let before = acceptedCount()
        let ack = TestTCPPacketBuilder.build(
            v6: false, src: Self.clientIP, dst: Self.serverIP,
            srcPort: clientPort, dstPort: 443,
            seq: clientISN &+ 1, ack: serverISN &+ 1, flags: 0x10, window: finalWindow
        )
        bridge.input(ack)
        waitForQueue()
        guard let stream = acceptedSince(before).last else { return nil }
        return (stream, serverISN)
    }

    func sendClientFIN(clientPort: UInt16, clientSeq: UInt32, ack: UInt32) {
        let fin = TestTCPPacketBuilder.build(
            v6: false, src: Self.clientIP, dst: Self.serverIP,
            srcPort: clientPort, dstPort: 443,
            seq: clientSeq, ack: ack, flags: 0x11, window: 65535
        )
        bridge.input(fin)
    }
}

private nonisolated(unsafe) var passed = 0
private nonisolated(unsafe) var failed = 0

private func check(_ condition: Bool, _ message: String) {
    if condition {
        passed += 1
        print("  PASS  \(message)")
    } else {
        failed += 1
        print("  FAIL  \(message)")
    }
}

// MARK: - B1-T2：stop() → start() 竞态后入站保持可用

private func testStopStart() {
    print("== B1-T2/B1-T3 stop() → start() 后入站不再被永久阻断")
    let h = BridgeHarness()
    let owner = NSObject()
    let t1 = h.start(owner: owner)
    h.waitForQueue()
    h.stop(t1)
    let t2 = h.start(owner: owner)
    h.waitForQueue()

    let conn = h.openConnection(clientPort: 42000)
    check(conn != nil, "连续 stop→start 后新 SYN 仍能完成握手")
    check(h.bridge.activeConnections() == 1, "握手后桥内流表有 1 条连接")

    h.stop(t2)
    check(h.bridge.activeConnections() == 0, "当前 owner stop 后流表清空")
    _ = h.takeOutputs()
    h.sendSYN(clientPort: 42001)
    h.waitForQueue()
    check(h.takeOutputs().isEmpty, "stop 后入站包被阻断")
}

// MARK: - B1-T2/T3：stop→start 背靠背（队列块尚未执行时连续启停）

private func testStopStartBackToBack() {
    print("== B1-T2 stop→start 背靠背：不排空队列连续启停入站仍可用（原竞态复现路径）")
    let h = BridgeHarness()
    let ownerA = NSObject()
    let ownerB = NSObject()
    let t1 = h.start(owner: ownerA)
    h.waitForQueue()

    // 不等待队列排空：stop 的队列块、start 的调用线程置位与 start 队列块背靠背交错
    h.bridge.stop(t1)
    let t2 = h.start(owner: ownerA)
    h.waitForQueue()

    let conn = h.openConnection(clientPort: 42020)
    check(conn != nil, "背靠背 stop→start 后新 SYN 仍能完成握手")
    check(h.bridge.activeConnections() == 1, "背靠背启停后桥内流表保留新连接")

    // 排空结束模型：B 的 start 已递交（token 已在调用线程切换）后，A 的迟到 stop 背靠背到达
    let t3 = h.start(owner: ownerB)
    h.bridge.stop(t2)
    h.waitForQueue()
    check(h.bridge.activeConnections() == 0, "B 接管重入时已清理 A 的旧流")
    if let conn {
        check(h.hasFailure(for: conn.stream.connID), "被接管的旧流收到失败通知")
    }
    let connB = h.openConnection(clientPort: 42021)
    check(connB != nil, "接管后 A 的迟到 stop 不误杀 B 的栈，新连接仍可建立")
    check(h.bridge.activeConnections() == 1, "接管后新连接仍存活")

    h.stop(t3)
    check(h.bridge.activeConnections() == 0, "当前 owner stop 后流表清空")
}

// MARK: - B1-T3：热更新 owner token 与重入清理旧 streams

private func testOwnershipAndReentrantCleanup() {
    print("== B1-T3 热更新：仅当前 owner 可 stop，重入启动清理旧 streams")
    let h = BridgeHarness()
    let ownerA = NSObject()
    let ownerB = NSObject()
    let tA = h.start(owner: ownerA)
    h.waitForQueue()
    guard let connA = h.openConnection(clientPort: 42010) else {
        check(false, "owner A 建立连接")
        return
    }
    check(h.bridge.activeConnections() == 1, "owner A 连接已注册")

    // B 接管：清空 A 的 streams 并让 A 的流失败
    let tB = h.start(owner: ownerB)
    h.waitForQueue()
    check(h.bridge.activeConnections() == 0, "重入 start 清理旧 streams")
    check(h.hasFailure(for: connA.stream.connID), "旧流通过 onFailure 收到关闭通知")

    // A 的迟到 stop 必须被忽略，B 仍可正常建连
    h.stop(tA)
    let connB = h.openConnection(clientPort: 42011)
    check(connB != nil, "旧 owner 的 stop 不会停掉新 owner 的栈")
    check(h.bridge.activeConnections() == 1, "新 owner 的连接仍存活")

    // 当前 owner 可以 stop
    h.stop(tB)
    check(h.bridge.activeConnections() == 0, "当前 owner stop 后清空新 streams")
    _ = h.takeOutputs()
    h.sendSYN(clientPort: 42012)
    h.waitForQueue()
    check(h.takeOutputs().isEmpty, "当前 owner stop 后入站被阻断")
}

// MARK: - B1-T9：cancel 的 graceful 判定

private func testCancelGracefulDecision() {
    print("== B1-T9 cancel graceful 判定：未完成发送/未收尾时必须 abort")
    let h = BridgeHarness()
    let owner = NSObject()
    let token = h.start(owner: owner)
    h.waitForQueue()
    defer { h.stop(token) }

    // 连接 1：对端窗口为 0，发送缓冲未排空，应用已 finishSend 且收到对端 FIN；
    // 此时 shutdownWriteIssued=false、txs 非空，cancel 必须发 RST（abort）。
    guard let conn1 = h.openConnection(clientPort: 42030, clientISN: 11_000, finalWindow: 0) else {
        check(false, "建立连接 1")
        return
    }
    conn1.stream.send(Data(repeating: 0x55, count: 300_000)) { _ in }
    h.waitForQueue()
    h.sendClientFIN(clientPort: 42030, clientSeq: 11_001, ack: conn1.serverISN &+ 1)
    h.waitForQueue()
    _ = h.takeOutputs()
    conn1.stream.finishSend()
    conn1.stream.cancel()
    h.waitForQueue()
    let afterCancel1 = h.takeOutputs().compactMap(TestTCPPacketBuilder.parse)
    check(afterCancel1.contains { ($0.flags & 0x04) != 0 },
          "有未完成发送与未收尾写侧时 cancel 走 abort（发 RST）")

    // 连接 2：对端 FIN 已收、finishSend 已发 FIN、无待发数据，cancel 应走 graceful（不发 RST）
    guard let conn2 = h.openConnection(clientPort: 42031, clientISN: 12_000) else {
        check(false, "建立连接 2")
        return
    }
    h.sendClientFIN(clientPort: 42031, clientSeq: 12_001, ack: conn2.serverISN &+ 1)
    h.waitForQueue()
    conn2.stream.finishSend()
    h.waitForQueue()
    _ = h.takeOutputs()
    conn2.stream.cancel()
    h.waitForQueue()
    let afterCancel2 = h.takeOutputs().compactMap(TestTCPPacketBuilder.parse)
    check(!afterCancel2.contains { ($0.flags & 0x04) != 0 },
          "完整半关闭后 cancel 走 graceful（不发 RST）")
}

// MARK: - B1-T9：来源门控与工具函数

private func testSourceGateAndHelpers() {
    print("== B1-T9 来源门控（数值前缀）与 IPv6 工具函数")
    check(!StreamProxyEngine.isExternalLANSource(ip: "127.0.0.1"), "127.0.0.1 视为内部")
    check(!StreamProxyEngine.isExternalLANSource(ip: "127.255.255.255"), "127.0.0.0/8 视为内部")
    check(!StreamProxyEngine.isExternalLANSource(ip: "::1"), "裸 ::1 视为内部（不按冒号截断）")
    check(!StreamProxyEngine.isExternalLANSource(ip: "198.18.0.2"), "198.18/15 起点视为内部")
    check(!StreamProxyEngine.isExternalLANSource(ip: "198.19.255.255"), "198.19/16 视为内部")
    check(!StreamProxyEngine.isExternalLANSource(ip: "fc00::1"), "fc00::/7 视为内部")
    check(!StreamProxyEngine.isExternalLANSource(ip: "fd12:3456::1"), "fd00::/8 视为内部")
    check(StreamProxyEngine.isExternalLANSource(ip: "10.0.0.5"), "10.0.0.* 不再作为内部特例")
    check(StreamProxyEngine.isExternalLANSource(ip: "198.20.0.1"), "198.20/16 视为外部")
    check(StreamProxyEngine.isExternalLANSource(ip: "2001:db8::1"), "公网 IPv6 视为外部")
    check(StreamProxyEngine.isExternalLANSource(ip: "192.168.1.1"), "局域网来源视为外部")

    check(StreamProxyEngine.isIPLiteral("127.0.0.1"), "isIPLiteral 识别 IPv4")
    check(StreamProxyEngine.isIPLiteral("::1"), "isIPLiteral 识别 IPv6")
    check(StreamProxyEngine.isIPLiteral("2001:db8::1"), "isIPLiteral 识别 IPv6 字面量")
    check(!StreamProxyEngine.isIPLiteral("example.com"), "isIPLiteral 拒绝域名")
    check(!StreamProxyEngine.isIPLiteral("1.2.3"), "isIPLiteral 拒绝非法 IPv4")

    // clientHelloLength 必须尊重 Data 切片的 startIndex
    let full = Data([0xAA, 0xBB, 0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05])
    let slice = full[2...]
    check(StreamProxyEngine.clientHelloLength(slice) == 10,
          "clientHelloLength 使用 d.startIndex（切片 startIndex=2）")
    check(StreamProxyEngine.clientHelloLength(Data([0x17, 0x03, 0x01, 0x00, 0x05])) == nil,
          "非 TLS 握手返回 nil")
}

// MARK: - P2：IPv6 扩展头与上层 hint/UDP 解析一致性

private func ipv6PacketWithDestOptions(_ pkt: Data, nextHeader: UInt8) -> Data {
    var bytes = [UInt8](pkt)
    guard bytes.count > 40, (bytes[0] >> 4) == 6 else { return pkt }
    let upper = Array(bytes[40...])
    let ext: [UInt8] = [nextHeader, 0, 0, 0, 0, 0, 0, 0]
    let payloadLen = ext.count + upper.count
    var ip = Array(bytes[0..<40])
    ip[4] = UInt8((payloadLen >> 8) & 0xFF)
    ip[5] = UInt8(payloadLen & 0xFF)
    ip[6] = 60
    return Data(ip + ext + upper)
}

private func testIPv6ExtensionHintParsing() {
    print("== P2 IPv6 扩展头与上层 needsHintUpdate / isUDPPacket 解析一致")
    let src: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
    let dst: [UInt8] = [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    let syn = TestTCPPacketBuilder.build(
        v6: true, src: src, dst: dst, srcPort: 40000, dstPort: 443,
        seq: 100, ack: 0, flags: 0x02, window: 65535
    )
    let ack = TestTCPPacketBuilder.build(
        v6: true, src: src, dst: dst, srcPort: 40000, dstPort: 443,
        seq: 101, ack: 1, flags: 0x10, window: 65535
    )
    let synWithExt = ipv6PacketWithDestOptions(syn, nextHeader: 6)
    let ackWithExt = ipv6PacketWithDestOptions(ack, nextHeader: 6)

    check(StreamProxyEngine.needsHintUpdate(syn), "无扩展头 IPv6 SYN 需要刷新 hint")
    check(!StreamProxyEngine.needsHintUpdate(ack), "无扩展头 IPv6 ACK 不刷新 hint")
    check(StreamProxyEngine.needsHintUpdate(synWithExt), "带目的选项扩展头的 IPv6 SYN 需要刷新 hint")
    check(!StreamProxyEngine.needsHintUpdate(ackWithExt), "带扩展头的 IPv6 ACK 不刷新 hint")
    check(!StreamProxyEngine.isUDPPacket(synWithExt), "带扩展头的 IPv6 TCP 不识别为 UDP")

    var udp = [UInt8](repeating: 0, count: 48)
    udp[0] = 0x60
    udp[5] = 8
    udp[6] = 17
    udp[7] = 64
    udp[8...23] = src[0...15]
    udp[24...39] = dst[0...15]
    udp[40] = 0x12; udp[41] = 0x34
    udp[42] = 0x00; udp[43] = 0x35
    let extUdp = ipv6PacketWithDestOptions(Data(udp), nextHeader: 17)
    check(StreamProxyEngine.isUDPPacket(Data(udp)), "无扩展头 IPv6 UDP 识别为 UDP")
    check(StreamProxyEngine.isUDPPacket(extUdp), "带扩展头的 IPv6 UDP 识别为 UDP")
    check(StreamProxyEngine.needsHintUpdate(extUdp), "非 TCP 的带扩展头 IPv6 包仍刷新 hint")

    let truncated = Data(synWithExt.prefix(44))
    check(StreamProxyEngine.needsHintUpdate(truncated), "截断的 IPv6 扩展头按需刷新处理")
    check(!StreamProxyEngine.isUDPPacket(truncated), "截断的 IPv6 扩展头不误判为 UDP")
}

@main
struct SwiftTCPBridgeSelfTest {
    static func main() {
        setbuf(stdout, nil)
        testStopStart()
        testStopStartBackToBack()
        testOwnershipAndReentrantCleanup()
        testCancelGracefulDecision()
        testSourceGateAndHelpers()
        testIPv6ExtensionHintParsing()
        print("\n==== SwiftTCPBridge 自测：\(passed) 通过，\(failed) 失败 ====")
        if failed > 0 { exit(1) }
    }
}
