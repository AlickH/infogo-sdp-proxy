import Foundation
import FlameShared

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
        return packet.withUnsafeBytes { raw -> Data? in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            switch b[0] >> 4 {
            case 4:  return response4(b, count: raw.count)
            case 6:  return response6(b, count: raw.count)
            default: return nil
            }
        }
    }

    // MARK: - IPv4

    private static func response4(_ b: UnsafePointer<UInt8>, count: Int) -> Data? {
        guard (b[0] >> 4) == 4 else { return nil }
        let ihl = Int(b[0] & 0x0F) * 4
        guard ihl >= 20, count >= ihl else { return nil }
        let fragOffset = (UInt16(b[6] & 0x1F) << 8) | UInt16(b[7])
        guard fragOffset == 0 else { return nil }
        let ipTotalLen = min(count, (Int(b[2]) << 8) | Int(b[3]))
        guard ipTotalLen >= ihl else { return nil }

        switch b[9] {
        case 6:  return tcpReset(b, ipTotalLen: ipTotalLen, ihl: ihl)
        case 17: return icmpPortUnreachable(b, count: ipTotalLen, ihl: ihl)
        default: return nil
        }
    }

    // MARK: - TCP RST

    /// 构造 TCP RST（单次 Data(count: 40) 就地写入，零中间数组分配）。
    private static func tcpReset(_ b: UnsafePointer<UInt8>, ipTotalLen: Int, ihl: Int) -> Data? {
        guard ipTotalLen >= ihl + 20 else { return nil }
        let tcp = ihl

        let srcPort0 = b[tcp], srcPort1 = b[tcp + 1]
        let dstPort0 = b[tcp + 2], dstPort1 = b[tcp + 3]
        let seq = be32(b, tcp + 4)
        let ack = be32(b, tcp + 8)
        let dataOffset = Int(b[tcp + 12] >> 4) * 4
        let flags = b[tcp + 13]
        guard (flags & 0x04) == 0 else { return nil }
        guard dataOffset >= 20, ihl + dataOffset <= ipTotalLen else { return nil }
        let payloadLen = ipTotalLen - ihl - dataOffset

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

        let totalLen = 40
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            // IPv4 头：源/目的对调
            p[0] = 0x45
            p[1] = 0x00
            p[2] = 0x00; p[3] = 40
            p[4] = 0x00; p[5] = 0x00
            p[6] = 0x40; p[7] = 0x00   // DF
            p[8] = 64
            p[9] = 6                   // TCP
            p[10] = 0x00; p[11] = 0x00
            // 源 IP = 原目的 IP (16..19)，目的 IP = 原源 IP (12..15)
            p[12] = b[16]; p[13] = b[17]; p[14] = b[18]; p[15] = b[19]
            p[16] = b[12]; p[17] = b[13]; p[18] = b[14]; p[19] = b[15]

            // TCP 头：源/目的端口对调
            p[20] = dstPort0; p[21] = dstPort1
            p[22] = srcPort0; p[23] = srcPort1
            writeBE32(p, 24, rstSeq)
            writeBE32(p, 28, rstAck)
            p[32] = 0x50               // data offset = 5 (20 字节)
            p[33] = hasAck ? 0x04 : 0x14
            p[34] = 0x00; p[35] = 0x00 // window
            p[36] = 0x00; p[37] = 0x00 // checksum
            p[38] = 0x00; p[39] = 0x00 // urgent

            // IP 校验和
            let ipCk = checksum(p, offset: 0, length: 20)
            p[10] = UInt8(ipCk >> 8)
            p[11] = UInt8(ipCk & 0xFF)

            // TCP 校验和（伪首部 + 20 字节 TCP 头，零分配）
            var tcpSum: UInt32 = 0
            tcpSum &+= (UInt32(p[12]) << 8) | UInt32(p[13])
            tcpSum &+= (UInt32(p[14]) << 8) | UInt32(p[15])
            tcpSum &+= (UInt32(p[16]) << 8) | UInt32(p[17])
            tcpSum &+= (UInt32(p[18]) << 8) | UInt32(p[19])
            tcpSum &+= 6               // proto TCP
            tcpSum &+= 20              // TCP length
            var i = 20
            while i < 40 {
                tcpSum &+= (UInt32(p[i]) << 8) | UInt32(p[i + 1])
                i += 2
            }
            while tcpSum >> 16 != 0 { tcpSum = (tcpSum & 0xFFFF) &+ (tcpSum >> 16) }
            let tcpCk = UInt16(~tcpSum & 0xFFFF)
            p[36] = UInt8(tcpCk >> 8)
            p[37] = UInt8(tcpCk & 0xFF)
        }
        return out
    }

    // MARK: - ICMP

    /// UDP 目标不可达：回 ICMP port unreachable（单次 Data(count:) 就地构造）。
    private static func icmpPortUnreachable(_ b: UnsafePointer<UInt8>, count: Int, ihl: Int) -> Data? {
        // 取原始 IP 头 + 前 8 字节负载
        let quoteLen = min(count, ihl + 8)
        guard quoteLen >= ihl, quoteLen >= 20 + 4 else { return nil }

        let icmpLen = 8 + quoteLen
        let totalLen = 20 + icmpLen
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            p[0] = 0x45
            p[1] = 0x00
            p[2] = UInt8(totalLen >> 8); p[3] = UInt8(totalLen & 0xFF)
            p[4] = 0x00; p[5] = 0x00
            p[6] = 0x00; p[7] = 0x00
            p[8] = 64
            p[9] = 1                   // ICMP
            p[10] = 0x00; p[11] = 0x00
            p[12] = b[16]; p[13] = b[17]; p[14] = b[18]; p[15] = b[19]
            p[16] = b[12]; p[17] = b[13]; p[18] = b[14]; p[19] = b[15]

            // ICMP 头 + 原包引用
            p[20] = 3                  // type = destination unreachable
            p[21] = 3                  // code = port unreachable
            p[22] = 0x00; p[23] = 0x00 // checksum
            p[24] = 0x00; p[25] = 0x00; p[26] = 0x00; p[27] = 0x00
            memcpy(p.advanced(by: 28), b, quoteLen)

            let icmpCk = checksum(p, offset: 20, length: icmpLen)
            p[22] = UInt8(icmpCk >> 8)
            p[23] = UInt8(icmpCk & 0xFF)

            let ipCk = checksum(p, offset: 0, length: 20)
            p[10] = UInt8(ipCk >> 8)
            p[11] = UInt8(ipCk & 0xFF)
        }
        return out
    }

    // MARK: - IPv6

    /// IPv6 版本：只处理「下一个头就是 TCP/UDP」的包。
    private static func response6(_ b: UnsafePointer<UInt8>, count: Int) -> Data? {
        guard count >= 48, (b[0] >> 4) == 6 else { return nil }
        let payloadLength = Int(b[4]) << 8 | Int(b[5])
        guard payloadLength >= 8 else { return nil }
        let total = min(count, 40 + payloadLength)
        guard total >= 48 else { return nil }
        switch b[6] {
        case 6:  return tcpReset6(b, total: total)
        case 17: return icmp6PortUnreachable(b, total: total)
        default: return nil
        }
    }

    private static func tcpReset6(_ b: UnsafePointer<UInt8>, total: Int) -> Data? {
        let t = 40
        guard total >= t + 20 else { return nil }
        let srcPort0 = b[t], srcPort1 = b[t + 1]
        let dstPort0 = b[t + 2], dstPort1 = b[t + 3]
        let seq = be32(b, t + 4)
        let ack = be32(b, t + 8)
        let dataOffset = Int(b[t + 12] >> 4) * 4
        let flags = b[t + 13]
        guard (flags & 0x04) == 0 else { return nil }
        guard dataOffset >= 20, t + dataOffset <= total else { return nil }
        let payloadLen = total - t - dataOffset

        let hasAck = (flags & 0x10) != 0
        let syn = (flags & 0x02) != 0
        let fin = (flags & 0x01) != 0
        let segmentLength = UInt32(max(payloadLen, 0))
            &+ (syn ? 1 : 0) &+ (fin ? 1 : 0)
        let rstSeq = hasAck ? ack : 0
        let rstAck = hasAck ? 0 : seq &+ segmentLength

        var out = Data(count: 60)
        out.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            p[0] = 0x60; p[1] = 0x00; p[2] = 0x00; p[3] = 0x00
            p[4] = 0x00; p[5] = 20     // payload length = 20
            p[6] = 6                   // TCP
            p[7] = 64                  // hop limit
            // 源 = 原目的 (24..39)，目的 = 原源 (8..23)
            memcpy(p.advanced(by: 8), b.advanced(by: 24), 16)
            memcpy(p.advanced(by: 24), b.advanced(by: 8), 16)

            p[40] = dstPort0; p[41] = dstPort1
            p[42] = srcPort0; p[43] = srcPort1
            writeBE32(p, 44, rstSeq)
            writeBE32(p, 48, rstAck)
            p[52] = 0x50
            p[53] = hasAck ? 0x04 : 0x14
            p[54] = 0x00; p[55] = 0x00
            p[56] = 0x00; p[57] = 0x00
            p[58] = 0x00; p[59] = 0x00

            let ck = transportChecksum6(p, next: 6, payloadLen: 20)
            p[56] = UInt8(ck >> 8)
            p[57] = UInt8(ck & 0xFF)
        }
        return out
    }

    /// UDP 目标不可达：ICMPv6 type=1 code=4（单次 Data(count:) 就地构造）。
    private static func icmp6PortUnreachable(_ b: UnsafePointer<UInt8>, total: Int) -> Data? {
        let maxQuote = 1280 - 40 - 8
        let quoteLen = min(total, maxQuote)
        guard quoteLen >= 40 else { return nil }

        let msgLen = 8 + quoteLen
        var out = Data(count: 40 + msgLen)
        out.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            p[0] = 0x60; p[1] = 0x00; p[2] = 0x00; p[3] = 0x00
            p[4] = UInt8((msgLen >> 8) & 0xFF); p[5] = UInt8(msgLen & 0xFF)
            p[6] = 58                  // ICMPv6
            p[7] = 64
            memcpy(p.advanced(by: 8), b.advanced(by: 24), 16)
            memcpy(p.advanced(by: 24), b.advanced(by: 8), 16)

            p[40] = 1                  // type = destination unreachable
            p[41] = 4                  // code = port unreachable
            p[42] = 0x00; p[43] = 0x00 // checksum
            p[44] = 0x00; p[45] = 0x00; p[46] = 0x00; p[47] = 0x00
            memcpy(p.advanced(by: 48), b, quoteLen)

            let ck = transportChecksum6(p, next: 58, payloadLen: msgLen)
            p[42] = UInt8(ck >> 8)
            p[43] = UInt8(ck & 0xFF)
        }
        return out
    }

    /// IPv6 伪首部 + 传输层载荷的就地校验和（p 指向完整 IPv6 包起点）。
    @inline(__always)
    private static func transportChecksum6(_ p: UnsafePointer<UInt8>,
                                           next: UInt8,
                                           payloadLen: Int) -> UInt16 {
        var sum: UInt32 = 0
        // src(8..23) + dst(24..39)
        var i = 8
        while i < 40 {
            sum &+= (UInt32(p[i]) << 8) | UInt32(p[i + 1])
            i += 2
        }
        let len = UInt32(payloadLen)
        sum &+= len >> 16
        sum &+= len & 0xFFFF
        sum &+= UInt32(next)
        i = 40
        let end = 40 + payloadLen
        while i + 1 < end {
            sum &+= (UInt32(p[i]) << 8) | UInt32(p[i + 1])
            i += 2
        }
        if i < end { sum &+= UInt32(p[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
        return UInt16(~sum & 0xFFFF)
    }

    // MARK: - 工具

    @inline(__always)
    private static func checksum(_ p: UnsafePointer<UInt8>, offset: Int, length: Int) -> UInt16 {
        var sum: UInt32 = 0
        var i = offset
        let end = offset + length
        while i + 1 < end {
            sum &+= (UInt32(p[i]) << 8) | UInt32(p[i + 1])
            i += 2
        }
        if i < end { sum &+= UInt32(p[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
        return UInt16(~sum & 0xFFFF)
    }

    @inline(__always)
    private static func be32(_ p: UnsafePointer<UInt8>, _ i: Int) -> UInt32 {
        (UInt32(p[i]) << 24) | (UInt32(p[i + 1]) << 16)
            | (UInt32(p[i + 2]) << 8) | UInt32(p[i + 3])
    }

    @inline(__always)
    private static func writeBE32(_ p: UnsafeMutablePointer<UInt8>, _ i: Int, _ v: UInt32) {
        p[i] = UInt8(v >> 24)
        p[i + 1] = UInt8((v >> 16) & 0xFF)
        p[i + 2] = UInt8((v >> 8) & 0xFF)
        p[i + 3] = UInt8(v & 0xFF)
    }

    // MARK: - HTTP 拒绝响应（403 / REJECT-TINYGIF）

    /// 标准 1×1 透明 GIF89a（43 字节），供 `REJECT-TINYGIF` 返回。
    static let tinyGIFBytes = Data([
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00,
        0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0x21, 0xF9, 0x04, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44,
        0x01, 0x00, 0x3B,
    ])

    static let tinyGIFHTTPResponse: Data = {
        let head = "HTTP/1.1 200 OK\r\n"
            + "Content-Type: image/gif\r\n"
            + "Content-Length: \(tinyGIFBytes.count)\r\n"
            + "Connection: close\r\n\r\n"
        return Data(head.utf8) + tinyGIFBytes
    }()

    static let forbiddenHTTPResponse = Data(
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8
    )

    private static let errorPageLock = NSLock()
    private nonisolated(unsafe) static var _showErrorPageForReject = false

    static func setShowErrorPageForReject(_ enabled: Bool) {
        errorPageLock.lock()
        _showErrorPageForReject = enabled
        errorPageLock.unlock()
    }

    static var showErrorPageForReject: Bool {
        errorPageLock.lock(); defer { errorPageLock.unlock() }
        return _showErrorPageForReject
    }

    static func httpRejectResponse(host: String = "") -> Data {
        guard showErrorPageForReject else { return forbiddenHTTPResponse }
        let safeHost = host
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
        let body = """
        <!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>403 已拦截 - Flame</title>
        <style>body{font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#f5f6f8;color:#111827}
        .box{background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:24px 28px;max-width:440px;box-shadow:0 4px 16px rgba(0,0,0,.06)}
        h1{margin:0 0 8px;font-size:18px}p{margin:0;color:#6b7280;font-size:13px;line-height:1.5}code{background:#f3f4f6;padding:2px 6px;border-radius:4px;color:#111827}</style></head>
        <body><div class="box"><h1>连接已被 Flame 规则拦截</h1><p>请求目标 \(safeHost.isEmpty ? "当前地址" : "<code>\(safeHost)</code>") 命中了 REJECT 策略。</p></div></body></html>
        """
        let bodyData = Data(body.utf8)
        let head = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: \(bodyData.count)\r\nConnection: close\r\n\r\n"
        return Data(head.utf8) + bodyData
    }
}

/// 同主机高频 REJECT 自动升级为 REJECT-DROP 的滑窗追踪器。
///
/// 对齐 Surge 语义：
/// - 30 秒内同一主机触发 `REJECT` / `REJECT-TINYGIF` 达到 50 次，自动升级为 `REJECT-DROP`；
/// - `REJECT-DROP` 始终静默丢弃；
/// - `REJECT-NO-DROP` 始终立即拒绝，绝不自动升级。
final class RejectAutoDropTracker: @unchecked Sendable {
    static let shared = RejectAutoDropTracker()

    static let windowSeconds: TimeInterval = 30
    static let threshold = 50
    private static let maxHosts = 2048

    private let lock = NSLock()
    private var hitsByHost: [String: [TimeInterval]] = [:]

    private init() {}

    /// 记录一次命中并返回实际应执行的拒绝策略。
    func effectiveMode(for requested: RejectPolicy, host: String,
                       now: TimeInterval = Date().timeIntervalSince1970) -> RejectPolicy {
        switch requested {
        case .drop:
            return .drop
        case .noDrop:
            return .noDrop
        case .reject, .tinygif:
            let key = host.trimmingCharacters(in: .whitespaces).lowercased()
            guard !key.isEmpty else { return requested }
            let cutoff = now - Self.windowSeconds
            lock.lock()
            var stamps = hitsByHost[key] ?? []
            if let firstValid = stamps.firstIndex(where: { $0 >= cutoff }) {
                if firstValid > 0 { stamps.removeFirst(firstValid) }
            } else if !stamps.isEmpty {
                stamps.removeAll(keepingCapacity: true)
            }
            stamps.append(now)
            hitsByHost[key] = stamps
            let count = stamps.count
            if hitsByHost.count > Self.maxHosts {
                hitsByHost = hitsByHost.filter { ($0.value.last ?? 0) >= cutoff }
                if hitsByHost.count > Self.maxHosts {
                    let keep = hitsByHost
                        .sorted { ($0.value.last ?? 0) > ($1.value.last ?? 0) }
                        .prefix(Self.maxHosts / 2)
                    hitsByHost = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
                }
            }
            lock.unlock()
            return count >= Self.threshold ? .drop : requested
        }
    }

    /// 只读查询某主机当前是否已处于高频自动 DROP 状态（供 DNS 阶段判定）。
    func isAutoDropped(host: String, now: TimeInterval = Date().timeIntervalSince1970) -> Bool {
        let key = host.trimmingCharacters(in: .whitespaces).lowercased()
        guard !key.isEmpty else { return false }
        let cutoff = now - Self.windowSeconds
        lock.lock(); defer { lock.unlock() }
        guard let stamps = hitsByHost[key] else { return false }
        let validCount = stamps.reversed().prefix(while: { $0 >= cutoff }).count
        return validCount >= Self.threshold
    }
}
