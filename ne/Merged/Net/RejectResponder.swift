import Foundation

/// 为 REJECT 构造回包。
///
/// 只丢包的问题很实际：客户端会一直重试到自己的超时（十几秒），
/// 期间界面卡着不动、用户以为卡死。回一个 RST 或 ICMP unreachable
/// 能立刻断开连接，行为与「目标不可达」一致。
enum RejectResponder {

    /// 为被拒绝的包构造响应。返回 nil 表示无需/无法响应
    /// （比如包太短、不是 TCP/UDP、IPv6 带扩展头）。
    static func response(for packet: Data) -> Data? {
        guard packet.count >= 20 else { return nil }
        switch packet[0] >> 4 {
        case 4:  return response4(for: packet)
        case 6:  return response6(for: packet)
        default: return nil
        }
    }

    // MARK: - IPv4

    private static func response4(for packet: Data) -> Data? {
        guard (packet[0] >> 4) == 4 else { return nil }
        let ihl = Int(packet[0] & 0x0F) * 4
        guard packet.count >= ihl else { return nil }

        switch packet[9] {
        case 6:  return tcpReset(packet, ihl: ihl)
        case 17: return icmpPortUnreachable(packet, ihl: ihl)
        default: return nil
        }
    }

    // MARK: - TCP RST

    /// 构造 TCP RST。
    ///
    /// 序列号取「对端下一个期望的序号」：
    /// - 若原包带 ACK，取其 ack 字段（对端已确认到哪里）
    /// - 否则取 seq + payload 长度（对端期望从这里开始收）
    /// 这是 RFC 793 推荐的做法，客户端收到后才会立刻认定连接已断，
    /// 而不是当成乱序包丢掉。
    private static func tcpReset(_ packet: Data, ihl: Int) -> Data? {
        guard packet.count >= ihl + 20 else { return nil }
        let tcp = ihl

        let srcPort = (UInt16(packet[tcp]) << 8) | UInt16(packet[tcp + 1])
        let dstPort = (UInt16(packet[tcp + 2]) << 8) | UInt16(packet[tcp + 3])
        let seq = be32(packet, tcp + 4)
        let ack = be32(packet, tcp + 8)
        let dataOffset = Int(packet[tcp + 12] >> 4) * 4
        let flags = packet[tcp + 13]
        let payloadLen = packet.count - ihl - max(dataOffset, 20)

        let hasAck = (flags & 0x10) != 0
        // RFC 793：有 ACK 的包，RST 从 ACK 字段取序号，不置 ACK 标志；
        // 没有 ACK（典型是 SYN），RST 序号为 0，ACK = SEG.SEQ + SEG.LEN。
        // SYN/FIN 各占一个序号，不能只算 payload 长度。
        let syn = (flags & 0x02) != 0
        let fin = (flags & 0x01) != 0
        let segmentLength = UInt32(max(payloadLen, 0))
            &+ (syn ? 1 : 0) &+ (fin ? 1 : 0)
        let rstSeq = hasAck ? ack : 0
        let rstAck = hasAck ? 0 : seq &+ segmentLength

        // IP 头：交换源/目的
        let srcIP = Array(packet[12..<16])
        let dstIP = Array(packet[16..<20])

        var out: [UInt8] = []
        let totalLen = 20 + 20
        out.reserveCapacity(totalLen)
        out.append(0x45)
        out.append(0x00)
        out.append(contentsOf: [UInt8(totalLen >> 8), UInt8(totalLen & 0xFF)])
        out.append(contentsOf: [0x00, 0x00])
        out.append(contentsOf: [0x40, 0x00])   // DF
        out.append(64)
        out.append(6)                          // TCP
        out.append(contentsOf: [0x00, 0x00])   // checksum 占位
        out.append(contentsOf: dstIP)          // 源 = 原目的
        out.append(contentsOf: srcIP)          // 目的 = 原源

        // TCP 头：源/目的端口对调
        out.append(contentsOf: [UInt8(dstPort >> 8), UInt8(dstPort & 0xFF)])
        out.append(contentsOf: [UInt8(srcPort >> 8), UInt8(srcPort & 0xFF)])
        appendBE32(&out, rstSeq)
        appendBE32(&out, rstAck)
        out.append(0x50)                       // data offset = 5 (20 字节)
        // 已建立连接回纯 RST；SYN 回 RST|ACK（ack=seq+1）。
        out.append(hasAck ? 0x04 : 0x14)
        out.append(contentsOf: [0x00, 0x00])   // window
        out.append(contentsOf: [0x00, 0x00])   // checksum 占位
        out.append(contentsOf: [0x00, 0x00])   // urgent

        // IP 校验和
        var ipSum: UInt32 = 0
        for i in stride(from: 0, to: 20, by: 2) {
            ipSum += UInt32(out[i]) << 8 | UInt32(out[i + 1])
        }
        while ipSum >> 16 != 0 { ipSum = (ipSum & 0xFFFF) + (ipSum >> 16) }
        let ipCk = UInt16(~ipSum & 0xFFFF)
        out[10] = UInt8(ipCk >> 8)
        out[11] = UInt8(ipCk & 0xFF)

        // TCP 校验和（含伪首部）
        var tcpSum: UInt32 = 0
        // 伪首部：源 IP、目的 IP、0、协议、TCP 长度
        let pseudo = dstIP + srcIP + [0, 6, 0, 20]
        for i in stride(from: 0, to: pseudo.count, by: 2) {
            tcpSum += UInt32(pseudo[i]) << 8 | UInt32(pseudo[i + 1])
        }
        for i in stride(from: 20, to: totalLen, by: 2) {
            tcpSum += UInt32(out[i]) << 8 | UInt32(out[i + 1])
        }
        while tcpSum >> 16 != 0 { tcpSum = (tcpSum & 0xFFFF) + (tcpSum >> 16) }
        let tcpCk = UInt16(~tcpSum & 0xFFFF)
        out[36] = UInt8(tcpCk >> 8)
        out[37] = UInt8(tcpCk & 0xFF)

        return Data(out)
    }

    // MARK: - ICMP

    /// UDP 目标不可达：回 ICMP port unreachable，让发送方立刻知道失败。
    ///
    /// ICMP 需要携带原始 IP 头 + 至少 8 字节负载（RFC 792）。
    private static func icmpPortUnreachable(_ packet: Data, ihl: Int) -> Data? {
        // 取原始 IP 头 + 前 8 字节负载
        let quoteLen = min(packet.count, ihl + 8)
        guard quoteLen >= ihl, quoteLen >= 20 + 4 else { return nil }

        let srcIP = Array(packet[12..<16])
        let dstIP = Array(packet[16..<20])

        var body: [UInt8] = []
        body.append(3)            // type = destination unreachable
        body.append(3)            // code = port unreachable
        body.append(contentsOf: [0x00, 0x00])   // checksum 占位
        body.append(contentsOf: [0x00, 0x00, 0x00, 0x00])  // 未使用（必须为 0）
        body.append(contentsOf: packet[0..<quoteLen])

        var sum: UInt32 = 0
        for i in stride(from: 0, to: body.count, by: 2) {
            let hi = UInt32(body[i])
            let lo = i + 1 < body.count ? UInt32(body[i + 1]) : 0
            sum += hi << 8 | lo
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let ck = UInt16(~sum & 0xFFFF)
        body[2] = UInt8(ck >> 8)
        body[3] = UInt8(ck & 0xFF)

        let totalLen = 20 + body.count
        var out: [UInt8] = []
        out.append(0x45)
        out.append(0x00)
        out.append(contentsOf: [UInt8(totalLen >> 8), UInt8(totalLen & 0xFF)])
        out.append(contentsOf: [0x00, 0x00])
        out.append(contentsOf: [0x00, 0x00])
        out.append(64)
        out.append(1)                          // ICMP
        out.append(contentsOf: [0x00, 0x00])
        out.append(contentsOf: dstIP)
        out.append(contentsOf: srcIP)
        out.append(contentsOf: body)

        var ipSum: UInt32 = 0
        for i in stride(from: 0, to: 20, by: 2) {
            ipSum += UInt32(out[i]) << 8 | UInt32(out[i + 1])
        }
        while ipSum >> 16 != 0 { ipSum = (ipSum & 0xFFFF) + (ipSum >> 16) }
        let ipCk = UInt16(~ipSum & 0xFFFF)
        out[10] = UInt8(ipCk >> 8)
        out[11] = UInt8(ipCk & 0xFF)

        return Data(out)
    }

    // MARK: - IPv6

    /// IPv6 版本。
    ///
    /// 只处理「下一个头就是 TCP/UDP」的包：扩展头会移动传输层偏移，
    /// 当前按固定偏移取会读到错误端口，因此明确返回 nil（与
    /// `IPv6Prefix.destinationPort` 的口径一致），而不是猜。
    private static func response6(for packet: Data) -> Data? {
        guard packet.count >= 48, (packet[0] >> 4) == 6 else { return nil }
        let payloadLength = Int(packet[4]) << 8 | Int(packet[5])
        guard payloadLength >= 8 else { return nil }
        // 以 IPv6 头声明的长度为准：抓包/回注的 Data 可能带 padding。
        let total = min(packet.count, 40 + payloadLength)
        guard total >= 48 else { return nil }
        switch packet[6] {
        case 6:  return tcpReset6(packet, total: total)
        case 17: return icmp6PortUnreachable(packet, total: total)
        default: return nil
        }
    }

    private static func tcpReset6(_ packet: Data, total: Int) -> Data? {
        let src = Array(packet[8..<24])
        let dst = Array(packet[24..<40])
        let t = 40
        let srcPort = (UInt16(packet[t]) << 8) | UInt16(packet[t + 1])
        let dstPort = (UInt16(packet[t + 2]) << 8) | UInt16(packet[t + 3])
        let seq = be32(packet, t + 4)
        let ack = be32(packet, t + 8)
        let dataOffset = Int(packet[t + 12] >> 4) * 4
        let flags = packet[t + 13]
        let payloadLen = total - t - max(dataOffset, 20)

        let hasAck = (flags & 0x10) != 0
        let syn = (flags & 0x02) != 0
        let fin = (flags & 0x01) != 0
        let segmentLength = UInt32(max(payloadLen, 0))
            &+ (syn ? 1 : 0) &+ (fin ? 1 : 0)
        let rstSeq = hasAck ? ack : 0
        let rstAck = hasAck ? 0 : seq &+ segmentLength

        var seg: [UInt8] = []
        seg.append(contentsOf: [UInt8(dstPort >> 8), UInt8(dstPort & 0xFF)])
        seg.append(contentsOf: [UInt8(srcPort >> 8), UInt8(srcPort & 0xFF)])
        appendBE32(&seg, rstSeq)
        appendBE32(&seg, rstAck)
        seg.append(0x50)                       // data offset = 5 (20 字节)
        seg.append(hasAck ? 0x04 : 0x14)       // 已建立连接纯 RST；SYN 回 RST|ACK
        seg.append(contentsOf: [0x00, 0x00])   // window
        seg.append(contentsOf: [0x00, 0x00])   // checksum 占位
        seg.append(contentsOf: [0x00, 0x00])   // urgent
        let ck = transportChecksum6(src: dst, dst: src, next: 6, payload: seg)
        seg[16] = UInt8(ck >> 8)
        seg[17] = UInt8(ck & 0xFF)

        return ipv6Packet(src: dst, dst: src, next: 6, payload: seg)
    }

    /// UDP 目标不可达：ICMPv6 type=1 (destination unreachable) code=4
    /// (port unreachable)，并尽量多地带回原包（RFC 4443）。
    private static func icmp6PortUnreachable(_ packet: Data, total: Int) -> Data? {
        let src = Array(packet[8..<24])
        let dst = Array(packet[24..<40])

        // 报文总长不得超过 IPv6 最小 MTU 1280，否则中间设备会丢。
        let maxQuote = 1280 - 40 - 8
        let quoteLen = min(total, maxQuote)
        guard quoteLen >= 40 else { return nil }

        var msg: [UInt8] = []
        msg.append(1)                          // type = destination unreachable
        msg.append(4)                          // code = port unreachable
        msg.append(contentsOf: [0x00, 0x00])   // checksum 占位
        msg.append(contentsOf: [0x00, 0x00, 0x00, 0x00])  // unused
        msg.append(contentsOf: packet[0..<quoteLen])

        let ck = transportChecksum6(src: dst, dst: src, next: 58, payload: msg)
        msg[2] = UInt8(ck >> 8)
        msg[3] = UInt8(ck & 0xFF)

        return ipv6Packet(src: dst, dst: src, next: 58, payload: msg)
    }

    private static func ipv6Packet(src: [UInt8], dst: [UInt8],
                                   next: UInt8, payload: [UInt8]) -> Data {
        var out: [UInt8] = []
        out.reserveCapacity(40 + payload.count)
        out.append(0x60)                       // version 6, TC 0, flow 0
        out.append(contentsOf: [0x00, 0x00, 0x00])
        let len = payload.count
        out.append(contentsOf: [UInt8((len >> 8) & 0xFF), UInt8(len & 0xFF)])
        out.append(next)
        out.append(64)                         // hop limit
        out.append(contentsOf: src)
        out.append(contentsOf: dst)
        out.append(contentsOf: payload)
        return Data(out)
    }

    /// IPv6 伪首部 + 传输层载荷的校验和（RFC 8200 §8.1）。
    private static func transportChecksum6(src: [UInt8], dst: [UInt8],
                                           next: UInt8,
                                           payload: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        func add(_ bytes: [UInt8]) {
            var i = 0
            while i + 1 < bytes.count {
                sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
                i += 2
            }
            if i < bytes.count { sum += UInt32(bytes[i]) << 8 }
        }
        add(src)
        add(dst)
        let len = UInt32(payload.count)
        sum += len >> 16
        sum += len & 0xFFFF
        sum += UInt32(next)                    // 3 个零字节 + next header
        add(payload)
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return UInt16(~sum & 0xFFFF)
    }

    // MARK: - 工具

    private static func be32(_ d: Data, _ i: Int) -> UInt32 {
        guard i + 3 < d.count else { return 0 }
        return (UInt32(d[i]) << 24) | (UInt32(d[i+1]) << 16)
             | (UInt32(d[i+2]) << 8) | UInt32(d[i+3])
    }

    private static func appendBE32(_ out: inout [UInt8], _ v: UInt32) {
        out.append(UInt8(v >> 24))
        out.append(UInt8((v >> 16) & 0xFF))
        out.append(UInt8((v >> 8) & 0xFF))
        out.append(UInt8(v & 0xFF))
    }
}
