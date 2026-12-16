import Foundation

// 直连驱动纯 Swift TCP 栈：不 mock 网络，用构造的原始 IP/TCP 包与假时钟覆盖
// FIN_WAIT_2 空闲/活动、零窗口探测、小窗口重传、RST/校验和、乱序队列与 peerClosed。

private final class FakeClock {
    var now: UInt64 = 1_000_000
    func advance(_ ms: UInt64) { now &+= ms }
}

private struct ConnInfo {
    let v6: Bool
    let clientIP: [UInt8]
    let serverIP: [UInt8]
    let clientPort: UInt16
    let serverPort: UInt16
    let clientISN: UInt32
    var clientNext: UInt32
    let serverISN: UInt32
    var serverNext: UInt32
    let connID: UInt64
}

private final class Harness {
    let clock = FakeClock()
    let stack = SwiftTCPStack()
    var outputs: [Data] = []
    var accepts: [(id: UInt64, isV6: Bool)] = []
    var recvs: [(id: UInt64, data: Data?, eof: Bool)] = []
    var errs: [(id: UInt64, code: Int32)] = []

    init() {
        stack.timeSource = { [clock] in clock.now }
        stack.start(
            mtu: 1500,
            onOutput: { [weak self] pkt in self?.outputs.append(pkt) },
            onAccept: { [weak self] id, _, _, _, _, isV6 in self?.accepts.append((id, isV6)) },
            onRecv: { [weak self] id, data, eof in self?.recvs.append((id, data, eof)) },
            onSent: { _, _ in },
            onErr: { [weak self] id, code in self?.errs.append((id, code)) }
        )
    }

    static let ipv4Client: [UInt8] = [10, 1, 2, 3]
    static let ipv4Server: [UInt8] = [198, 18, 0, 1]
    static let ipv6Client: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
    static let ipv6Server: [UInt8] = [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

    func send(
        _ ci: ConnInfo,
        seq: UInt32? = nil, ack: UInt32? = nil,
        flags: UInt8, window: UInt16 = 65535,
        options: [UInt8] = [], payload: [UInt8] = [],
        advance: UInt64 = 0
    ) {
        if advance > 0 { clock.advance(advance) }
        let pkt = TestTCPPacketBuilder.build(
            v6: ci.v6, src: ci.clientIP, dst: ci.serverIP,
            srcPort: ci.clientPort, dstPort: ci.serverPort,
            seq: seq ?? ci.clientNext, ack: ack ?? ci.serverNext,
            flags: flags, window: window, options: options, payload: payload
        )
        stack.input(pkt)
    }

    func handshake(
        v6: Bool = false, clientPort: UInt16 = 40000,
        clientISN: UInt32 = 1_000, mss: UInt16? = nil,
        wscale: UInt8? = nil, finalWindow: UInt16 = 65535
    ) -> ConnInfo {
        let clientIP = v6 ? Self.ipv6Client : Self.ipv4Client
        let serverIP = v6 ? Self.ipv6Server : Self.ipv4Server
        var opts: [UInt8] = []
        if let mss { opts += [2, 4, UInt8(mss >> 8), UInt8(mss & 0xFF)] }
        if let wscale { opts += [3, 3, wscale] }
        let syn = TestTCPPacketBuilder.build(
            v6: v6, src: clientIP, dst: serverIP,
            srcPort: clientPort, dstPort: 443,
            seq: clientISN, ack: 0, flags: 0x02, window: 65535, options: opts
        )
        outputs.removeAll()
        stack.input(syn)
        guard let synAck = outputs.compactMap(TestTCPPacketBuilder.parse).last,
              (synAck.flags & 0x12) == 0x12 else {
            fatalError("握手失败：未收到 SYN-ACK")
        }
        let serverISN = synAck.seq
        let clientNext = clientISN &+ 1
        let serverNext = serverISN &+ 1
        let ack = TestTCPPacketBuilder.build(
            v6: v6, src: clientIP, dst: serverIP,
            srcPort: clientPort, dstPort: 443,
            seq: clientNext, ack: serverNext, flags: 0x10, window: finalWindow
        )
        let acceptsBefore = accepts.count
        stack.input(ack)
        guard accepts.count == acceptsBefore + 1 else {
            fatalError("握手失败：未触发 onAccept")
        }
        outputs.removeAll()
        return ConnInfo(
            v6: v6, clientIP: clientIP, serverIP: serverIP,
            clientPort: clientPort, serverPort: 443,
            clientISN: clientISN, clientNext: clientNext,
            serverISN: serverISN, serverNext: serverNext,
            connID: accepts.last!.id
        )
    }

    func dataOutputs() -> [TestTCPPacket] {
        outputs.compactMap(TestTCPPacketBuilder.parse).filter { !$0.payload.isEmpty }
    }

    func hasRST(_ list: [TestTCPPacket]) -> Bool {
        list.contains { ($0.flags & 0x04) != 0 }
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

// MARK: - B1-T1：FIN_WAIT_2 按数据活动顺延，空闲 30s 才回收

private func enterFinWait2(_ h: Harness, _ ci: inout ConnInfo) {
    h.stack.shutdownWrite(connID: ci.connID)
    ci.serverNext &+= 1
    h.send(ci, ack: ci.serverNext, flags: 0x10)
    h.outputs.removeAll()
}

private func testFINWait2Activity() {
    print("== B1-T1 FIN_WAIT_2 有数据活动不被 RST，空闲 30s 回收")
    let h = Harness()
    var ci = h.handshake(clientPort: 41000)
    enterFinWait2(h, &ci)
    let t0 = h.clock.now

    h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x18,
           payload: [1, 2, 3, 4, 5], advance: 20_000)
    ci.clientNext &+= 5
    check(h.recvs.contains { $0.data?.count == 5 }, "FIN_WAIT_2 内正常向应用交付数据")

    // 到达原 30s 期限，但因为 20s 有数据活动，应已顺延
    h.clock.now = t0 + 30_000
    let outBefore = h.outputs.count
    h.stack.timerTick()
    let atOldDeadline = h.outputs[outBefore...].compactMap(TestTCPPacketBuilder.parse)
    check(!h.hasRST(atOldDeadline), "有数据活动时到达原 30s 期限不发送 RST")
    check(h.errs.isEmpty, "有数据活动时不上报 ETIMEDOUT")
    check(h.stack.activeConnections() == 1, "有数据活动时连接保持")

    // 最后一次数据在 t0+20_000；空闲未满 30s 仍不回收
    h.clock.now = t0 + 20_000 + 30_000 - 1
    h.stack.timerTick()
    check(h.stack.activeConnections() == 1, "最后一次数据后空闲不足 30s 不回收")

    h.clock.now = t0 + 20_000 + 30_000
    let outBefore2 = h.outputs.count
    h.stack.timerTick()
    let idleExpired = h.outputs[outBefore2...].compactMap(TestTCPPacketBuilder.parse)
    check(h.hasRST(idleExpired), "空闲满 30s 发送 RST 回收")
    check(h.errs.contains { $0.code == ETIMEDOUT }, "空闲满 30s 上报 ETIMEDOUT")
    check(h.stack.activeConnections() == 0, "空闲满 30s 后连接移除")
}

private func testFINWait2Idle() {
    print("== B1-T1 FIN_WAIT_2 无数据活动 30s 回收")
    let h = Harness()
    var ci = h.handshake(clientPort: 41001)
    enterFinWait2(h, &ci)
    let t0 = h.clock.now
    h.clock.now = t0 + 29_999
    h.stack.timerTick()
    check(h.stack.activeConnections() == 1, "空闲 29.999s 仍保留")
    h.clock.now = t0 + 30_000
    let before = h.outputs.count
    h.stack.timerTick()
    check(h.hasRST(h.outputs[before...].compactMap(TestTCPPacketBuilder.parse)), "空闲 30s 发 RST")
    check(h.errs.contains { $0.code == ETIMEDOUT }, "空闲 30s 上报 ETIMEDOUT")
    check(h.stack.activeConnections() == 0, "空闲 30s 回收连接")
}

private func testFINWait2SlowHalfClose() {
    print("== B1-T1 FIN_WAIT_2 慢速半关闭：多次数据活动跨越固定 30s，纯 ACK 不顺延")
    let h = Harness()
    var ci = h.handshake(clientPort: 41002)
    enterFinWait2(h, &ci)
    let t0 = h.clock.now

    // 第一次数据在进入后 20s
    h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x18,
           payload: [1, 2, 3], advance: 20_000)
    ci.clientNext &+= 3
    let tFirstData = h.clock.now

    // 第二次数据在累计 45s 时到达：固定 30s 期限早已越过，只能靠数据活动顺延存活
    h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x18,
           payload: [4, 5, 6], advance: 25_000)
    ci.clientNext &+= 3
    let tLastData = h.clock.now
    check(h.clock.now == t0 + 45_000, "慢速半关闭累计时长已超过固定 30s")
    check(h.recvs.compactMap { $0.data }.reduce(0) { $0 + $1.count } == 6,
          "两次数据均已向应用交付")
    check(h.errs.isEmpty, "跨越固定 30s 时未上报 ETIMEDOUT")

    // 其后到达的纯 ACK 不顺延期限
    h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x10, advance: 20_000)
    check(h.clock.now == tLastData + 20_000, "纯 ACK 在最后一次数据后 20s 到达")

    h.clock.now = tLastData + 30_000 - 1
    h.stack.timerTick()
    check(h.stack.activeConnections() == 1, "最后一次数据后空闲不足 30s 仍保留")
    check(h.errs.isEmpty, "期限前纯 ACK 未触发误报")

    // 若纯 ACK 顺延，期限会到 tLastData+50s；此处按最后一次数据 +30s 回收则证明纯 ACK 不顺延
    h.clock.now = tLastData + 30_000
    let before = h.outputs.count
    h.stack.timerTick()
    check(h.hasRST(h.outputs[before...].compactMap(TestTCPPacketBuilder.parse)),
          "按最后一次数据活动 +30s 发 RST（纯 ACK 不顺延）")
    check(h.errs.contains { $0.code == ETIMEDOUT }, "慢速半关闭空闲到期上报 ETIMEDOUT")
    check(h.stack.activeConnections() == 0, "慢速半关闭空闲到期回收连接")
    _ = tFirstData
}

// MARK: - B1-T4/B1-T5：零窗口探测、persist 上限、延后纯 FIN

private func testZeroWindowProbeAndWindowReopen() {
    print("== B1-T4 0 字节 ZWP（seq=sndNxt-1）与窗口重开唤醒 flushSend")
    let h = Harness()
    let ci = h.handshake(clientPort: 41010, finalWindow: 0)
    check(h.stack.write(connID: ci.connID, data: Data([0xAA, 0xBB, 0xCC])) == 3,
          "零窗口下写入 3 字节进入发送缓冲")
    check(h.outputs.isEmpty, "零窗口且无窗口变化时不发送数据")

    h.clock.advance(500)
    h.stack.timerTick()
    var parsed = h.outputs.compactMap(TestTCPPacketBuilder.parse)
    check(parsed.count == 1, "到 persist 期限发送一次探测")
    check(parsed.first?.payload.isEmpty == true, "ZWP 载荷为 0 字节")
    check(parsed.first?.seq == ci.serverISN, "ZWP seq == sndNxt - 1")
    check(parsed.first?.flags == 0x10, "ZWP 为纯 ACK")

    h.outputs.removeAll()
    h.clock.advance(1_000)
    h.stack.timerTick()
    parsed = h.outputs.compactMap(TestTCPPacketBuilder.parse)
    check(parsed.count == 1 && parsed[0].seq == ci.serverISN && parsed[0].payload.isEmpty,
          "第二次探测仍为 0 字节且不推进 sndNxt")

    h.outputs.removeAll()
    h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x10, window: 65535)
    parsed = h.outputs.compactMap(TestTCPPacketBuilder.parse)
    let dataSeg = parsed.first { !$0.payload.isEmpty }
    check(parsed.count == 1 && dataSeg != nil, "窗口重开 ACK 立即唤醒 flushSend")
    check(dataSeg?.seq == ci.serverNext, "窗口重开后从 sndUna 开始发送")
    check(dataSeg?.payload == [0xAA, 0xBB, 0xCC], "重开后数据完整")
    check(dataSeg?.flags == 0x18, "尾部段带 PSH")
}

private func testPersistRetryLimit() {
    print("== B1-T5 persist 探测次数上限与 ETIMEDOUT")
    let h = Harness()
    let ci = h.handshake(clientPort: 41011, finalWindow: 0)
    check(h.stack.write(connID: ci.connID, data: Data([1, 2, 3, 4])) == 4, "写入 4 字节")
    h.outputs.removeAll()
    var probes = 0
    var resets = 0
    for _ in 0..<300 {
        h.clock.advance(500)
        h.stack.timerTick()
        for p in h.outputs.compactMap(TestTCPPacketBuilder.parse) {
            if (p.flags & 0x04) != 0 {
                resets += 1
            } else if p.flags == 0x10 && p.payload.isEmpty && p.seq == ci.serverISN {
                probes += 1
            }
        }
        h.outputs.removeAll()
        if resets > 0 { break }
    }
    check(probes == 16, "persist 探测在 16 次后停止（实际 \(probes)）")
    check(resets == 1, "persist 超限发送 RST|ACK（实际 \(resets)）")
    check(h.errs.contains { $0.code == ETIMEDOUT }, "persist 超限上报 ETIMEDOUT")
    check(h.stack.activeConnections() == 0, "persist 超限后移除连接")
}

private func testDeferredFINOnZeroWindow() {
    print("== B1-T4 零窗口下延后纯 FIN 并纳入持久探测")
    let h = Harness()
    let ci = h.handshake(clientPort: 41012, finalWindow: 0)
    h.stack.shutdownWrite(connID: ci.connID)
    check(h.outputs.isEmpty, "零窗口下纯 FIN 延后发送")

    h.clock.advance(500)
    h.stack.timerTick()
    var parsed = h.outputs.compactMap(TestTCPPacketBuilder.parse)
    check(parsed.count == 1 && parsed[0].flags == 0x10 && parsed[0].payload.isEmpty
              && parsed[0].seq == ci.serverISN,
          "延后的纯 FIN 走 0 字节持久探测")

    h.outputs.removeAll()
    h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x10, window: 65535)
    parsed = h.outputs.compactMap(TestTCPPacketBuilder.parse)
    check(parsed.count == 1 && parsed[0].flags == 0x11 && parsed[0].payload.isEmpty
              && parsed[0].seq == ci.serverNext,
          "窗口重开后发送延后的 FIN")
}

// MARK: - B1-T6：重传长度按 dataInFlight

private func testRetransmitUsesDataInFlight() {
    print("== B1-T6 小窗口下重传长度按 dataInFlight")
    let h = Harness()
    let ci = h.handshake(clientPort: 41020, finalWindow: 100)
    check(h.stack.write(connID: ci.connID, data: Data(repeating: 0x22, count: 300)) == 300,
          "写入 300 字节")
    let first = h.dataOutputs()
    check(first.count == 1 && first[0].payload.count == 100, "窗口 100 时首段只发 100 字节")

    h.outputs.removeAll()
    h.clock.advance(250)
    h.stack.timerTick()
    let retx = h.dataOutputs()
    check(retx.count == 1, "RTO 触发一次重传")
    check(retx.first?.payload.count == 100, "重传长度等于 dataInFlight=100（实际 \(retx.first?.payload.count ?? -1)）")
    check(retx.first?.seq == ci.serverNext, "重传从 sndUna 开始")
}

// MARK: - B1-T8：ACK 窗口校验、RST 校验、校验和、SYN_RECEIVED、乱序与 peerClosed

private func testAckWindowValidationAndWake() {
    print("== B1-T8 ACK 窗口先校验再更新，窗口扩大唤醒 flushSend")
    let h = Harness()
    let ci = h.handshake(clientPort: 41030, finalWindow: 100)
    check(h.stack.write(connID: ci.connID, data: Data(repeating: 0x33, count: 300)) == 300,
          "写入 300 字节")
    h.outputs.removeAll()

    // 旧序号段（seq < sndWl1）谎报大窗口，不得更新 sndWnd（允许回纯 ACK，但不得发数据）
    h.send(ci, seq: ci.clientNext &- 1, ack: ci.serverNext, flags: 0x10, window: 65535)
    check(h.dataOutputs().isEmpty, "旧序号段不得更新发送窗口")

    // 同序号且 ACK 不旧于上次窗口更新的段，扩大窗口后立即发送剩余数据
    h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x10, window: 65535)
    let segs = h.dataOutputs()
    check(segs.count == 1 && segs[0].payload.count == 200,
          "窗口扩大后立即发送剩余 200 字节（实际 \(segs.first?.payload.count ?? -1)）")
}

private func testRSTValidationAndChecksum() {
    print("== B1-T8 入站校验和与 RFC 5961 RST 校验")
    let h = Harness()
    let ci = h.handshake(clientPort: 41040)

    // 校验和错误的精确序号 RST：静默丢弃
    var badRST = TestTCPPacketBuilder.build(
        v6: false, src: ci.clientIP, dst: ci.serverIP,
        srcPort: ci.clientPort, dstPort: ci.serverPort,
        seq: ci.clientNext, ack: ci.serverNext, flags: 0x04, window: 0
    )
    badRST = TestTCPPacketBuilder.corruptTCPChecksum(badRST, v6: false)
    h.stack.input(badRST)
    check(h.errs.isEmpty, "校验和错误的 RST 被丢弃")
    check(h.stack.activeConnections() == 1, "校验和错误不重置连接")

    // 窗口内但序号 != RCV.NXT：回挑战 ACK
    h.outputs.removeAll()
    h.send(ci, seq: ci.clientNext &+ 1, ack: ci.serverNext, flags: 0x04, window: 0)
    let parsed = h.outputs.compactMap(TestTCPPacketBuilder.parse)
    check(parsed.count == 1 && parsed[0].flags == 0x10 && parsed[0].ack == ci.clientNext,
          "窗口内非 rcvNxt 的 RST 回挑战 ACK")
    check(h.errs.isEmpty && h.stack.activeConnections() == 1, "挑战 ACK 后连接保留")

    // 精确序号 RST：重置
    h.outputs.removeAll()
    h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x04, window: 0)
    check(h.errs.contains { $0.code == ECONNRESET }, "seq == rcvNxt 的 RST 重置连接")
    check(h.stack.activeConnections() == 0, "RST 后移除连接")
}

private func testSynReceivedAndAckRequirement() {
    print("== B1-T8 SYN_RECEIVED 序号校验与同步态 ACK 要求")
    let h = Harness()
    let clientPort: UInt16 = 41050
    let clientISN: UInt32 = 7_000
    let syn = TestTCPPacketBuilder.build(
        v6: false, src: Harness.ipv4Client, dst: Harness.ipv4Server,
        srcPort: clientPort, dstPort: 443,
        seq: clientISN, ack: 0, flags: 0x02, window: 65535
    )
    h.stack.input(syn)
    guard let synAck = h.outputs.compactMap(TestTCPPacketBuilder.parse).last,
          (synAck.flags & 0x12) == 0x12 else {
        check(false, "收到 SYN-ACK")
        return
    }
    let serverISN = synAck.seq
    let ci = ConnInfo(
        v6: false, clientIP: Harness.ipv4Client, serverIP: Harness.ipv4Server,
        clientPort: clientPort, serverPort: 443,
        clientISN: clientISN, clientNext: clientISN &+ 1,
        serverISN: serverISN, serverNext: serverISN &+ 1,
        connID: 0
    )

    // 最终 ACK 的 seq 必须等于 rcvNxt
    h.send(ci, seq: clientISN &+ 5, ack: serverISN &+ 1, flags: 0x10)
    check(h.accepts.isEmpty, "seq != rcvNxt 的最终 ACK 不建立连接")

    h.send(ci, seq: clientISN &+ 1, ack: serverISN &+ 1, flags: 0x10)
    check(h.accepts.count == 1, "合法最终 ACK 建立连接")
    guard let connID = h.accepts.first?.id else { return }

    // 同步态无 ACK 的数据段必须丢弃
    let recvBefore = h.recvs.count
    h.send(ci, seq: clientISN &+ 1, ack: serverISN &+ 1, flags: 0x08, payload: [1, 2, 3])
    check(h.recvs.count == recvBefore, "同步态 !isACK 的数据段被丢弃")

    // 同步态收到 SYN：回挑战 ACK，不当作数据
    h.outputs.removeAll()
    h.send(ci, seq: clientISN &+ 1, ack: serverISN &+ 1, flags: 0x12, window: 65535)
    let challenge = h.outputs.compactMap(TestTCPPacketBuilder.parse)
    check(challenge.count == 1 && challenge[0].flags == 0x10, "同步态 SYN 回挑战 ACK")
    check(h.recvs.count == recvBefore, "同步态 SYN 不交付数据")
    check(h.stack.activeConnections() == 1 && connID > 0, "挑战 ACK 后连接保留")
}

private func testOOOCap() {
    print("== B1-T8 乱序队列总字节上限")
    #if os(macOS)
    let segLen = 60_000
    #else
    let segLen = 15_000
    #endif
    let h = Harness()
    let ci = h.handshake(clientPort: 41060)
    let start = ci.clientNext
    let payload = [UInt8](repeating: 0x5A, count: segLen)

    // 留 1 字节空洞；4 段相互重叠的乱序段总量在 maxRcvWnd 内
    for offset in [1, 1000, 2000, 3000] {
        h.send(ci, seq: start &+ UInt32(offset), ack: ci.serverNext, flags: 0x18, payload: payload)
    }
    check(h.recvs.isEmpty, "乱序段不立即交付")
    // 第 5 段使 oooBytes 越过 maxRcvWnd，应被丢弃
    h.send(ci, seq: start &+ 4000, ack: ci.serverNext, flags: 0x18, payload: payload)
    check(h.recvs.isEmpty, "超过乱序字节上限的段不缓存")

    h.recvs.removeAll()
    h.send(ci, seq: start, ack: ci.serverNext, flags: 0x18, payload: [0x11])
    let delivered = h.recvs.reduce(0) { $0 + ($1.data?.count ?? 0) }
    check(delivered == 3000 + segLen,
          "仅前 4 段参与重组（期望 \(3000 + segLen)，实际 \(delivered)）")
}

private func testOOOMergeAndPeerClosed() {
    print("== B1-T8 同 seq 合并 FIN、peerClosed 后不再投递")
    let h = Harness()
    let ci = h.handshake(clientPort: 41061)
    let start = ci.clientNext

    // 空洞 10 字节；同 seq 先到较长数据，再到较短数据 + FIN
    h.send(ci, seq: start &+ 10, ack: ci.serverNext, flags: 0x18, payload: [1, 2, 3, 4, 5])
    h.send(ci, seq: start &+ 10, ack: ci.serverNext, flags: 0x19, payload: [9, 9, 9])
    h.recvs.removeAll()
    h.send(ci, seq: start, ack: ci.serverNext, flags: 0x18,
           payload: [10, 11, 12, 13, 14, 15, 16, 17, 18, 19])

    let delivered = h.recvs.compactMap { $0.data }.reduce(0) { $0 + $1.count }
    let eofCount = h.recvs.filter { $0.eof && $0.data == nil }.count
    check(delivered == 15, "同 seq 保留较长 5 字节数据并合并 FIN（实际 \(delivered) 字节）")
    check(eofCount == 1, "合并后的 FIN 只触发一次 EOF")

    // peerClosed 之后到达的新数据：丢弃且不再回调 onRecv
    let recvCountAtEOF = h.recvs.count
    let peerNext = start &+ 10 &+ 5 &+ 1
    h.send(ci, seq: peerNext, ack: ci.serverNext, flags: 0x18, payload: [7, 7, 7])
    let afterEOF = h.recvs.dropFirst(recvCountAtEOF)
    check(afterEOF.compactMap { $0.data }.reduce(0) { $0 + $1.count } == 0,
          "peerClosed 后不向应用交付新数据")
    check(!afterEOF.contains { $0.eof }, "peerClosed 后不重复 EOF")
    check(h.stack.activeConnections() == 1, "CLOSE_WAIT 连接仍保留")
}

// MARK: - P2：无 MSS 选项默认值、TIME_WAIT 复用与重复 FIN 顺延

private func testDefaultPeerMSS() {
    print("== P2 无 MSS 选项按 RFC 默认值（IPv4 536 / IPv6 1220）")
    let h4 = Harness()
    let c4 = h4.handshake(clientPort: 41070)
    check(h4.stack.write(connID: c4.connID, data: Data(repeating: 0xAB, count: 2000)) == 2000,
          "IPv4 写入 2000 字节")
    let segs4 = h4.dataOutputs()
    check(segs4.reduce(0) { $0 + $1.payload.count } == 2000, "IPv4 数据全部发出")
    check(segs4.map(\.payload.count).max() == 536,
          "IPv4 无 MSS 选项按 536 分段（实际最大 \(segs4.map(\.payload.count).max() ?? 0)）")

    let h6 = Harness()
    let c6 = h6.handshake(v6: true, clientPort: 41071)
    check(h6.stack.write(connID: c6.connID, data: Data(repeating: 0xCD, count: 3000)) == 3000,
          "IPv6 写入 3000 字节")
    let segs6 = h6.dataOutputs()
    check(segs6.reduce(0) { $0 + $1.payload.count } == 3000, "IPv6 数据全部发出")
    check(segs6.map(\.payload.count).max() == 1220,
          "IPv6 无 MSS 选项按 1220 分段（实际最大 \(segs6.map(\.payload.count).max() ?? 0)）")
}

private func testTimeWaitReuseAndFinExtension() {
    print("== P2 TIME_WAIT 复用校验新 SYN 序号并限制重复 FIN 顺延")
    let h = Harness()
    var ci = h.handshake(clientPort: 41080)
    h.stack.shutdownWrite(connID: ci.connID)
    ci.serverNext &+= 1
    h.send(ci, ack: ci.serverNext, flags: 0x10)
    h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x11)
    ci.clientNext &+= 1
    let t0 = h.clock.now

    // 连续 5 次重复 FIN：只允许前 4 次顺延 5s，第 5 次不顺延
    for i in 0..<5 {
        h.clock.now = t0 + UInt64(4000 * (i + 1))
        h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x11)
    }
    h.clock.now = t0 + 21_000
    h.stack.timerTick()
    check(h.stack.activeConnections() == 0, "重复 FIN 顺延 4 次后按期限回收 TIME_WAIT")

    // 新 SYN 序号校验
    let h2 = Harness()
    var c2 = h2.handshake(clientPort: 41081, clientISN: 5_000)
    h2.stack.shutdownWrite(connID: c2.connID)
    c2.serverNext &+= 1
    h2.send(c2, ack: c2.serverNext, flags: 0x10)
    h2.send(c2, seq: c2.clientNext, ack: c2.serverNext, flags: 0x11)
    c2.clientNext &+= 1
    h2.outputs.removeAll()

    h2.send(c2, seq: c2.clientISN, ack: 0, flags: 0x02, window: 65535)
    var parsed = h2.outputs.compactMap(TestTCPPacketBuilder.parse)
    check(parsed.count == 1 && parsed[0].flags == 0x10,
          "旧序号 SYN 在 TIME_WAIT 只回挑战 ACK，不复用")

    h2.outputs.removeAll()
    let newISN = c2.clientNext &+ 100
    h2.send(c2, seq: newISN, ack: 0, flags: 0x02, window: 65535)
    parsed = h2.outputs.compactMap(TestTCPPacketBuilder.parse)
    check(parsed.count == 1 && (parsed[0].flags & 0x12) == 0x12,
          "序号更新的新 SYN 在 TIME_WAIT 复用并回 SYN-ACK")
    check(parsed.first?.ack == newISN &+ 1, "SYN-ACK 确认新 SYN 序号")
}

// MARK: - B1-T5：ESTABLISHED / CLOSE_WAIT 空闲兜底回收

private func testIdleReap() {
    print("== B1-T5 ESTABLISHED / CLOSE_WAIT 空闲兜底回收")
    let h1 = Harness()
    _ = h1.handshake(clientPort: 41090)
    let t0 = h1.clock.now
    h1.clock.now = t0 + 1_800_000 - 1
    h1.stack.timerTick()
    check(h1.stack.activeConnections() == 1, "ESTABLISHED 空闲不足 30min 保留")
    h1.clock.now = t0 + 1_800_000
    let before1 = h1.outputs.count
    h1.stack.timerTick()
    check(h1.hasRST(h1.outputs[before1...].compactMap(TestTCPPacketBuilder.parse)),
          "ESTABLISHED 空闲满 30min 发 RST")
    check(h1.errs.contains { $0.code == ETIMEDOUT }, "ESTABLISHED 空闲回收上报 ETIMEDOUT")
    check(h1.stack.activeConnections() == 0, "ESTABLISHED 空闲回收移除连接")

    let h2 = Harness()
    let c2 = h2.handshake(clientPort: 41091)
    h2.send(c2, seq: c2.clientNext, ack: c2.serverNext, flags: 0x11)
    let tFin = h2.clock.now
    check(h2.recvs.contains { $0.eof }, "CLOSE_WAIT 已交付 EOF")
    h2.clock.now = tFin + 300_000 - 1
    h2.stack.timerTick()
    check(h2.stack.activeConnections() == 1, "CLOSE_WAIT 空闲不足 5min 保留")
    h2.clock.now = tFin + 300_000
    let before2 = h2.outputs.count
    h2.stack.timerTick()
    check(h2.hasRST(h2.outputs[before2...].compactMap(TestTCPPacketBuilder.parse)),
          "CLOSE_WAIT 空闲满 5min 发 RST")
    check(h2.errs.contains { $0.code == ETIMEDOUT }, "CLOSE_WAIT 空闲回收上报 ETIMEDOUT")
    check(h2.stack.activeConnections() == 0, "CLOSE_WAIT 空闲回收移除连接")
}

// MARK: - B1-T8：半连接配额

private func testSynHalfOpenQuota() {
    print("== B1-T8 半连接配额：满配额时回收最旧 SYN_RECEIVED")
    let h = Harness()
    for i in 0..<1100 {
        let syn = TestTCPPacketBuilder.build(
            v6: false, src: Harness.ipv4Client, dst: Harness.ipv4Server,
            srcPort: UInt16(30_000 + i), dstPort: 443,
            seq: 1_000, ack: 0, flags: 0x02, window: 65535
        )
        h.stack.input(syn)
    }
    check(h.stack.activeConnections() == 1_024,
          "半连接数量封顶 1024（实际 \(h.stack.activeConnections())）")
}

// MARK: - P2：动态定时器期限

private func testDynamicTimerDeadlines() {
    print("== P2 nextTimerDeadlineMs 按活跃连接动态给出定时期限")
    let h = Harness()
    let ci = h.handshake(clientPort: 41100)
    check(h.stack.nextTimerDeadlineMs() == h.clock.now + 1_800_000,
          "仅 ESTABLISHED 空闲连接时给出 30min 空闲期限")

    let tData = h.clock.now
    h.send(ci, seq: ci.clientNext, ack: ci.serverNext, flags: 0x18, payload: [1, 2, 3])
    check(h.stack.nextTimerDeadlineMs() == tData + 40,
          "单包数据后给出延迟 ACK 期限（40ms）")
    h.clock.advance(40)
    h.stack.timerTick()
    check(h.stack.nextTimerDeadlineMs() == tData + 1_800_000,
          "延迟 ACK 刷新后回到空闲期限")

    h.stack.abort(connID: ci.connID)
    check(h.stack.nextTimerDeadlineMs() == nil, "无连接时不再安排定时唤醒")
}

@main
struct SwiftTCPStackSelfTest {
    static func main() {
        setbuf(stdout, nil)
        testFINWait2Activity()
        testFINWait2Idle()
        testFINWait2SlowHalfClose()
        testZeroWindowProbeAndWindowReopen()
        testPersistRetryLimit()
        testDeferredFINOnZeroWindow()
        testRetransmitUsesDataInFlight()
        testAckWindowValidationAndWake()
        testRSTValidationAndChecksum()
        testSynReceivedAndAckRequirement()
        testOOOCap()
        testOOOMergeAndPeerClosed()
        testDefaultPeerMSS()
        testTimeWaitReuseAndFinExtension()
        testIdleReap()
        testSynHalfOpenQuota()
        testDynamicTimerDeadlines()
        print("\n==== SwiftTCPStack 自测：\(passed) 通过，\(failed) 失败 ====")
        if failed > 0 { exit(1) }
    }
}
