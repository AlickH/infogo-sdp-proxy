import Foundation

setbuf(stdout, nil)

// MARK: - 极简断言框架

nonisolated(unsafe) var passed = 0
nonisolated(unsafe) var failed = 0

func check(_ cond: Bool, _ msg: String) {
    if cond {
        passed += 1
        print("  PASS  \(msg)")
    } else {
        failed += 1
        print("  FAIL  \(msg)")
    }
}

// MARK: - IPv4 / IPv6 + TCP 报文构造与解析（纯内存驱动 lwip_bridge）

private func inetChecksum(_ bytes: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    var i = 0
    while i + 1 < bytes.count {
        sum += (UInt32(bytes[i]) << 8) | UInt32(bytes[i + 1])
        i += 2
    }
    if i < bytes.count {
        sum += UInt32(bytes[i]) << 8
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16)
    }
    return ~UInt16(sum & 0xFFFF)
}

private func buildIPv4TCP(
    srcIP: [UInt8], dstIP: [UInt8],
    srcPort: UInt16, dstPort: UInt16,
    seq: UInt32, ack: UInt32,
    flags: UInt8, window: UInt16 = 65535,
    payload: [UInt8] = []
) -> [UInt8] {
    let tcpLen = 20 + payload.count
    let totalLen = 20 + tcpLen
    var ip = [UInt8](repeating: 0, count: 20)
    ip[0] = 0x45
    ip[2] = UInt8((totalLen >> 8) & 0xFF)
    ip[3] = UInt8(totalLen & 0xFF)
    ip[8] = 64
    ip[9] = 6 // TCP
    ip[12...15] = srcIP[0...3]
    ip[16...19] = dstIP[0...3]
    let ipCsum = inetChecksum(ip)
    ip[10] = UInt8(ipCsum >> 8)
    ip[11] = UInt8(ipCsum & 0xFF)

    var tcp = [UInt8](repeating: 0, count: tcpLen)
    tcp[0] = UInt8(srcPort >> 8); tcp[1] = UInt8(srcPort & 0xFF)
    tcp[2] = UInt8(dstPort >> 8); tcp[3] = UInt8(dstPort & 0xFF)
    tcp[4] = UInt8((seq >> 24) & 0xFF); tcp[5] = UInt8((seq >> 16) & 0xFF)
    tcp[6] = UInt8((seq >> 8) & 0xFF);  tcp[7] = UInt8(seq & 0xFF)
    tcp[8] = UInt8((ack >> 24) & 0xFF); tcp[9] = UInt8((ack >> 16) & 0xFF)
    tcp[10] = UInt8((ack >> 8) & 0xFF); tcp[11] = UInt8(ack & 0xFF)
    tcp[12] = 0x50 // 20 bytes
    tcp[13] = flags
    tcp[14] = UInt8(window >> 8); tcp[15] = UInt8(window & 0xFF)
    if !payload.isEmpty {
        tcp.replaceSubrange(20..<tcpLen, with: payload)
    }

    var pseudo = [UInt8]()
    pseudo.reserveCapacity(12 + tcpLen)
    pseudo.append(contentsOf: srcIP)
    pseudo.append(contentsOf: dstIP)
    pseudo.append(0)
    pseudo.append(6)
    pseudo.append(UInt8((tcpLen >> 8) & 0xFF))
    pseudo.append(UInt8(tcpLen & 0xFF))
    pseudo.append(contentsOf: tcp)
    let tcpCsum = inetChecksum(pseudo)
    tcp[16] = UInt8(tcpCsum >> 8)
    tcp[17] = UInt8(tcpCsum & 0xFF)

    return ip + tcp
}

private func buildIPv6TCP(
    srcIP: [UInt8], dstIP: [UInt8],
    srcPort: UInt16, dstPort: UInt16,
    seq: UInt32, ack: UInt32,
    flags: UInt8, window: UInt16 = 65535,
    payload: [UInt8] = []
) -> [UInt8] {
    let tcpLen = 20 + payload.count
    var ip = [UInt8](repeating: 0, count: 40)
    ip[0] = 0x60
    ip[4] = UInt8((tcpLen >> 8) & 0xFF)
    ip[5] = UInt8(tcpLen & 0xFF)
    ip[6] = 6 // TCP
    ip[7] = 64
    ip[8...23] = srcIP[0...15]
    ip[24...39] = dstIP[0...15]

    var tcp = [UInt8](repeating: 0, count: tcpLen)
    tcp[0] = UInt8(srcPort >> 8); tcp[1] = UInt8(srcPort & 0xFF)
    tcp[2] = UInt8(dstPort >> 8); tcp[3] = UInt8(dstPort & 0xFF)
    tcp[4] = UInt8((seq >> 24) & 0xFF); tcp[5] = UInt8((seq >> 16) & 0xFF)
    tcp[6] = UInt8((seq >> 8) & 0xFF);  tcp[7] = UInt8(seq & 0xFF)
    tcp[8] = UInt8((ack >> 24) & 0xFF); tcp[9] = UInt8((ack >> 16) & 0xFF)
    tcp[10] = UInt8((ack >> 8) & 0xFF); tcp[11] = UInt8(ack & 0xFF)
    tcp[12] = 0x50
    tcp[13] = flags
    tcp[14] = UInt8(window >> 8); tcp[15] = UInt8(window & 0xFF)
    if !payload.isEmpty {
        tcp.replaceSubrange(20..<tcpLen, with: payload)
    }

    var pseudo = [UInt8]()
    pseudo.reserveCapacity(40 + tcpLen)
    pseudo.append(contentsOf: srcIP)
    pseudo.append(contentsOf: dstIP)
    pseudo.append(contentsOf: [0, 0, UInt8((tcpLen >> 8) & 0xFF), UInt8(tcpLen & 0xFF)])
    pseudo.append(contentsOf: [0, 0, 0, 6])
    pseudo.append(contentsOf: tcp)
    let tcpCsum = inetChecksum(pseudo)
    tcp[16] = UInt8(tcpCsum >> 8)
    tcp[17] = UInt8(tcpCsum & 0xFF)

    return ip + tcp
}

struct ParsedTCP {
    let isV6: Bool
    let srcPort: UInt16
    let dstPort: UInt16
    let seq: UInt32
    let ack: UInt32
    let flags: UInt8
    let payload: [UInt8]
}

private func parseTCP(_ pkt: [UInt8]) -> ParsedTCP? {
    guard pkt.count >= 40 else { return nil }
    let ver = pkt[0] >> 4
    let ipLen: Int
    let isV6: Bool
    if ver == 4 {
        guard pkt[9] == 6 else { return nil }
        ipLen = Int(pkt[0] & 0x0F) * 4
        isV6 = false
    } else if ver == 6 {
        guard pkt[6] == 6 else { return nil }
        ipLen = 40
        isV6 = true
    } else {
        return nil
    }
    guard pkt.count >= ipLen + 20 else { return nil }
    let srcPort = (UInt16(pkt[ipLen]) << 8) | UInt16(pkt[ipLen + 1])
    let dstPort = (UInt16(pkt[ipLen + 2]) << 8) | UInt16(pkt[ipLen + 3])
    let seq = (UInt32(pkt[ipLen + 4]) << 24) | (UInt32(pkt[ipLen + 5]) << 16)
        | (UInt32(pkt[ipLen + 6]) << 8) | UInt32(pkt[ipLen + 7])
    let ack = (UInt32(pkt[ipLen + 8]) << 24) | (UInt32(pkt[ipLen + 9]) << 16)
        | (UInt32(pkt[ipLen + 10]) << 8) | UInt32(pkt[ipLen + 11])
    let tcpHdrLen = Int(pkt[ipLen + 12] >> 4) * 4
    let flags = pkt[ipLen + 13]
    let dataStart = ipLen + tcpHdrLen
    let payload = dataStart < pkt.count ? Array(pkt[dataStart...]) : []
    return ParsedTCP(isV6: isV6, srcPort: srcPort, dstPort: dstPort,
                     seq: seq, ack: ack, flags: flags, payload: payload)
}

private func fnv1a(_ bytes: [UInt8], seed: UInt64 = 14695981039346656037) -> UInt64 {
    var h = seed
    for b in bytes {
        h ^= UInt64(b)
        h &*= 1099511628211
    }
    return h
}

// MARK: - 测试驱动上下文

final class Harness {
    struct Accepted {
        let connID: UInt64
        let srcIP: String
        let srcPort: UInt16
        let dstIP: String
        let dstPort: UInt16
        let isV6: Bool
    }

    var outPackets: [[UInt8]] = []
    var accepted: [Accepted] = []
    var recvBytes: [UInt64: Int] = [:]
    var recvHash: [UInt64: UInt64] = [:]
    var recvEOF: Set<UInt64> = []
    var sentEvents: [UInt64: Int] = [:]
    var errEvents: [UInt64: Int32] = [:]
    var autoRecved = true

    func resetCapture() {
        outPackets.removeAll()
        accepted.removeAll()
    }

    func feed(_ pkt: [UInt8]) -> Int32 {
        pkt.withUnsafeBufferPointer { buf in
            lwip_bridge_input(buf.baseAddress, buf.count)
        }
    }

    func popParsedOutputs() -> [ParsedTCP] {
        let raw = outPackets
        outPackets.removeAll()
        return raw.compactMap(parseTCP)
    }
}

let harness = Harness()
let rawCtx = Unmanaged.passUnretained(harness).toOpaque()

let initRC = lwip_bridge_init(
    4064,
    { pkt, len, ctx in
        guard let pkt, len > 0, let ctx else { return }
        let h = Unmanaged<Harness>.fromOpaque(ctx).takeUnretainedValue()
        h.outPackets.append(Array(UnsafeBufferPointer(start: pkt, count: len)))
    },
    { connID, srcIP, srcPort, dstIP, dstPort, isV6, ctx in
        guard let ctx else { return }
        let h = Unmanaged<Harness>.fromOpaque(ctx).takeUnretainedValue()
        h.accepted.append(.init(
            connID: connID,
            srcIP: srcIP.map { String(cString: $0) } ?? "",
            srcPort: srcPort,
            dstIP: dstIP.map { String(cString: $0) } ?? "",
            dstPort: dstPort,
            isV6: isV6 != 0
        ))
    },
    { connID, data, len, isEOF, ctx in
        guard let ctx else { return }
        let h = Unmanaged<Harness>.fromOpaque(ctx).takeUnretainedValue()
        if let data, len > 0 {
            let chunk = Array(UnsafeBufferPointer(start: data, count: len))
            h.recvBytes[connID, default: 0] += len
            let prev = h.recvHash[connID] ?? 14695981039346656037
            h.recvHash[connID] = fnv1a(chunk, seed: prev)
            if h.autoRecved {
                var rem = len
                while rem > 0 {
                    let step = min(rem, Int(UInt16.max))
                    lwip_bridge_recved(connID, UInt16(step))
                    rem -= step
                }
            }
        }
        if isEOF != 0 {
            h.recvEOF.insert(connID)
        }
    },
    { connID, len, ctx in
        guard let ctx else { return }
        let h = Unmanaged<Harness>.fromOpaque(ctx).takeUnretainedValue()
        h.sentEvents[connID, default: 0] += Int(len)
    },
    { connID, code, ctx in
        guard let ctx else { return }
        let h = Unmanaged<Harness>.fromOpaque(ctx).takeUnretainedValue()
        h.errEvents[connID] = code
    },
    rawCtx
)

print("=== P3 lwip-direct 原生 raw TCP 桥接自检 ===")
check(initRC == 0, "lwip_bridge_init 返回 0（无 TUN / 无回环 SOCKS5）")

let clientV4: [UInt8] = [198, 19, 0, 10]
let dstV4: [UInt8] = [93, 184, 216, 34]

// MARK: - 1. IPv4 3-way 握手与 5-tuple 透明拦截

do {
    harness.resetCapture()
    let clientISN: UInt32 = 1000
    let syn = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50001, dstPort: 443,
                           seq: clientISN, ack: 0, flags: 0x02)
    check(harness.feed(syn) == 0, "IPv4 SYN 注入成功")
    let outs1 = harness.popParsedOutputs()
    let synAck = outs1.first { ($0.flags & 0x12) == 0x12 }
    check(synAck != nil, "lwIP 返回 SYN-ACK")
    check(synAck?.srcPort == 443 && synAck?.dstPort == 50001, "SYN-ACK 端口反转正确")
    check(synAck?.ack == clientISN &+ 1, "SYN-ACK 确认号 = ISN + 1")

    let serverISN = synAck?.seq ?? 0
    let ack = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50001, dstPort: 443,
                           seq: clientISN &+ 1, ack: serverISN &+ 1, flags: 0x10)
    check(harness.feed(ack) == 0, "IPv4 ACK 注入成功")
    check(harness.accepted.count == 1, "3-way 握手后触发 on_accept")
    let acc = harness.accepted.first
    check(acc?.srcIP == "198.19.0.10" && acc?.srcPort == 50001, "on_accept 源地址与源端口正确")
    check(acc?.dstIP == "93.184.216.34" && acc?.dstPort == 443 && acc?.isV6 == false,
          "on_accept 透明目的地址 93.184.216.34:443 (IPv4) 正确")

    // MARK: - 2. 10 MB 双向数据搬运 + 背压验证
    if let connID = acc?.connID {
        let totalSize = 10 * 1024 * 1024 // 10 MiB
        var clientSeq = clientISN &+ 1
        var serverNextSeq = serverISN &+ 1

        // 2a. 上行 10 MiB（客户端 -> lwIP）
        var expectedUpHash: UInt64 = 14695981039346656037
        let chunkSize = 1400
        var sentUp = 0
        var pattern = [UInt8](repeating: 0, count: chunkSize)
        for i in 0..<chunkSize { pattern[i] = UInt8((i * 31 + 17) & 0xFF) }

        while sentUp < totalSize {
            let n = min(chunkSize, totalSize - sentUp)
            let slice = (n == chunkSize) ? pattern : Array(pattern[0..<n])
            expectedUpHash = fnv1a(slice, seed: expectedUpHash)
            let pkt = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50001, dstPort: 443,
                                   seq: clientSeq, ack: serverNextSeq, flags: 0x18, payload: slice)
            _ = harness.feed(pkt)
            clientSeq &+= UInt32(n)
            sentUp += n
            // 排空 lwIP 回发 ACK
            _ = harness.popParsedOutputs()
        }
        check(harness.recvBytes[connID] == totalSize,
              "上行 10 MiB 完整接收（\(harness.recvBytes[connID] ?? 0) bytes）")
        check(harness.recvHash[connID] == expectedUpHash, "上行 10 MiB 逐字节 FNV-1a 校验一致")

        // 2b. 下行 10 MiB（lwIP -> 客户端，含 tcp_sndbuf 背压与 on_sent 恢复）
        var expectedDownHash: UInt64 = 14695981039346656037
        var gotDownHash: UInt64 = 14695981039346656037
        var gotDownBytes = 0
        var queuedDown = 0
        var backpressureHits = 0
        let writeBlock = [UInt8](repeating: 0x5A, count: 65536)
        var writeBlockCustom = writeBlock
        for i in 0..<writeBlockCustom.count { writeBlockCustom[i] = UInt8((i * 13 + 7) & 0xFF) }

        func drainDownstreamAndAck() {
            let outs = harness.popParsedOutputs()
            var advanced = false
            for seg in outs {
                if !seg.payload.isEmpty {
                    // 按序消费
                    if seg.seq == serverNextSeq {
                        gotDownHash = fnv1a(seg.payload, seed: gotDownHash)
                        gotDownBytes += seg.payload.count
                        serverNextSeq &+= UInt32(seg.payload.count)
                        advanced = true
                    }
                }
            }
            if advanced {
                let ackPkt = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50001, dstPort: 443,
                                          seq: clientSeq, ack: serverNextSeq, flags: 0x10)
                _ = harness.feed(ackPkt)
            }
        }

        while queuedDown < totalSize {
            let want = min(writeBlockCustom.count, totalSize - queuedDown)
            var written: Int = 0
            let rc: Int32 = writeBlockCustom.withUnsafeBufferPointer { buf in
                lwip_bridge_write(connID, buf.baseAddress, want, &written)
            }
            if rc != 0 {
                check(false, "lwip_bridge_write 返回错误 rc=\(rc)")
                break
            }
            if written == 0 {
                backpressureHits += 1
                drainDownstreamAndAck()
                continue
            }
            let slice = Array(writeBlockCustom[0..<written])
            expectedDownHash = fnv1a(slice, seed: expectedDownHash)
            queuedDown += written
        }
        // 排空尾包并确认
        for _ in 0..<64 where gotDownBytes < totalSize {
            drainDownstreamAndAck()
            lwip_bridge_timer_tick()
        }

        check(backpressureHits > 0, "下行 10 MiB 触发 tcp_sndbuf 背压并恢复（hits=\(backpressureHits)）")
        check((harness.sentEvents[connID] ?? 0) >= totalSize,
              "on_sent 回调累计确认 >= 10 MiB（\(harness.sentEvents[connID] ?? 0) bytes）")
        check(gotDownBytes == totalSize, "下行 10 MiB 客户端完整重组（\(gotDownBytes) bytes）")
        check(gotDownHash == expectedDownHash, "下行 10 MiB 逐字节 FNV-1a 校验一致")

        // MARK: - 3. 双向 FIN 半关闭
        lwip_bridge_shutdown_write(connID)
        let finOuts = harness.popParsedOutputs()
        let serverFIN = finOuts.first { ($0.flags & 0x01) != 0 }
        check(serverFIN != nil, "lwip_bridge_shutdown_write 发出服务端 FIN")
        if let f = serverFIN {
            serverNextSeq = f.seq &+ UInt32(f.payload.count) &+ 1
            let ackFin = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50001, dstPort: 443,
                                      seq: clientSeq, ack: serverNextSeq, flags: 0x10)
            _ = harness.feed(ackFin)
        }
        let clientFIN = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50001, dstPort: 443,
                                     seq: clientSeq, ack: serverNextSeq, flags: 0x11)
        _ = harness.feed(clientFIN)
        check(harness.recvEOF.contains(connID), "客户端 FIN 触发 on_recv(isEOF=1)")
        lwip_bridge_close(connID)
        _ = harness.popParsedOutputs()
        check(lwip_bridge_active_conns() == 0, "双向 FIN + close 后活跃连接数归零")
    }
}

// MARK: - 4. IPv6 3-way 握手与 5-tuple 透明拦截

do {
    harness.resetCapture()
    let src6: [UInt8] = [0xfc, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
    let dst6: [UInt8] = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]
    let syn6 = buildIPv6TCP(srcIP: src6, dstIP: dst6, srcPort: 50002, dstPort: 443,
                            seq: 2000, ack: 0, flags: 0x02)
    check(harness.feed(syn6) == 0, "IPv6 SYN 注入成功")
    let synAck6 = harness.popParsedOutputs().first { $0.isV6 && ($0.flags & 0x12) == 0x12 }
    check(synAck6 != nil, "lwIP 返回 IPv6 SYN-ACK")
    if let sa = synAck6 {
        let ack6 = buildIPv6TCP(srcIP: src6, dstIP: dst6, srcPort: 50002, dstPort: 443,
                                seq: 2001, ack: sa.seq &+ 1, flags: 0x10)
        _ = harness.feed(ack6)
    }
    check(harness.accepted.count == 1 && harness.accepted[0].isV6 && harness.accepted[0].dstPort == 443,
          "IPv6 on_accept 透明目的地址与 isV6=true 正确")
    if let cid = harness.accepted.first?.connID {
        lwip_bridge_abort(cid)
        _ = harness.popParsedOutputs()
    }
    check(lwip_bridge_active_conns() == 0, "IPv6 abort 后活跃连接数归零")
}

// MARK: - 5. RST 异常终止（双向）

do {
    harness.resetCapture()
    // 5a. 客户端发 RST -> 触发 on_err
    let synA = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50010, dstPort: 80,
                            seq: 3000, ack: 0, flags: 0x02)
    _ = harness.feed(synA)
    let saA = harness.popParsedOutputs().first { ($0.flags & 0x12) == 0x12 }!
    let ackA = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50010, dstPort: 80,
                            seq: 3001, ack: saA.seq &+ 1, flags: 0x10)
    _ = harness.feed(ackA)
    let cidA = harness.accepted.last!.connID
    let rstA = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50010, dstPort: 80,
                            seq: 3001, ack: saA.seq &+ 1, flags: 0x14)
    _ = harness.feed(rstA)
    check(harness.errEvents[cidA] != nil, "客户端 RST 触发 on_err 回调")
    check(lwip_bridge_active_conns() == 0, "客户端 RST 后连接表自动回收")

    // 5b. 服务端调用 lwip_bridge_abort -> 发出 RST 包
    harness.resetCapture()
    let synB = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50011, dstPort: 80,
                            seq: 4000, ack: 0, flags: 0x02)
    _ = harness.feed(synB)
    let saB = harness.popParsedOutputs().first { ($0.flags & 0x12) == 0x12 }!
    let ackB = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: 50011, dstPort: 80,
                            seq: 4001, ack: saB.seq &+ 1, flags: 0x10)
    _ = harness.feed(ackB)
    let cidB = harness.accepted.last!.connID
    _ = harness.popParsedOutputs()
    lwip_bridge_abort(cidB)
    let rstOut = harness.popParsedOutputs().first { ($0.flags & 0x04) != 0 }
    check(rstOut != nil, "lwip_bridge_abort 发出服务端 RST 包")
    check(lwip_bridge_active_conns() == 0, "服务端 abort 后活跃连接数归零")
}

// MARK: - 6. 500 并发连接压力 + 零泄漏

do {
    harness.resetCapture()
    var connIDs: [UInt64] = []
    connIDs.reserveCapacity(500)
    for i in 0..<500 {
        let sp = UInt16(40000 + i)
        let syn = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: sp, dstPort: 8443,
                               seq: UInt32(10000 + i * 100), ack: 0, flags: 0x02)
        _ = harness.feed(syn)
        if let sa = harness.popParsedOutputs().first(where: { ($0.flags & 0x12) == 0x12 }) {
            let ack = buildIPv4TCP(srcIP: clientV4, dstIP: dstV4, srcPort: sp, dstPort: 8443,
                                   seq: UInt32(10001 + i * 100), ack: sa.seq &+ 1, flags: 0x10)
            _ = harness.feed(ack)
        }
    }
    connIDs = harness.accepted.map(\.connID)
    check(connIDs.count == 500, "500 并发连接全部握手成功（\(connIDs.count)/500）")
    check(lwip_bridge_active_conns() == 500, "并发峰值 active_conns == 500")

    for (idx, cid) in connIDs.enumerated() {
        var written: Int = 0
        let msg: [UInt8] = [0x48, 0x49]
        _ = msg.withUnsafeBufferPointer { lwip_bridge_write(cid, $0.baseAddress, $0.count, &written) }
        if idx % 2 == 0 {
            lwip_bridge_close(cid)
        } else {
            lwip_bridge_abort(cid)
        }
    }
    _ = harness.popParsedOutputs()
    for _ in 0..<4 { lwip_bridge_timer_tick() }
    check(lwip_bridge_active_conns() == 0, "500 并发连接关闭/中止后零泄漏（active_conns == 0）")
}

lwip_bridge_shutdown()
print("通过 \(passed) 项，失败 \(failed) 项")
if failed > 0 {
    exit(1)
}
print("ALL LWIP DIRECT TESTS PASSED")
