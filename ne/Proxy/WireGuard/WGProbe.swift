import Foundation

/// WireGuard 延迟探测。
///
/// **关键思路**：构造一个 TCP SYN，直接从**本引擎**塞进隧道；对端收到后
/// 会回 RST 或 SYN-ACK，那个回包会经过解密循环，我们在那里配对、算 RTT。
///
/// 与被动测量的区别：被动测量等应用发 SYN，但 WG 引擎最终看到的是
/// **解密后的回包**——应用发出的原始 SYN 不进引擎。这里由我们主动构造，
/// 因此完全掌握配对关系。
///
/// 与「塞数据包触发握手」的区别：那种做法依赖 wireguard-go 内部状态机
/// 决定是否握手，而会话有效期内它不握。这里根本不关心握手，测的是
/// **隧道链路的真实往返**——对端收到 SYN 必须回（RST 或 SYN-ACK 都算），
/// 这比等 ICMP 响应可靠得多：任何有 IP 栈的机器都会回应发往关闭端口的 SYN。
final class WGProbe: @unchecked Sendable {
    static let shared = WGProbe()

    private struct Pending {
        let engine: String
        let target: String
        let source: String
        let sent: Date
    }

    /// 探测用的源端口区间，避开常用端口
    private var nextPort: UInt16 = 41000
    /// 已发出、等待回包的探测
    private var pending: [UInt16: Pending] = [:]
    private let lock = NSLock()

    private init() {}

    /// 构造并登记一次探测，返回要送进引擎的包。
    /// - Parameters:
    ///   - target: 隧道网段内的目标地址
    ///   - source: 本机在该隧道网段的地址
    func makeProbe(engine: String, target: String, source: String) -> Data? {
        lock.lock()
        nextPort = nextPort >= 42000 ? 41000 : nextPort + 1
        let srcPort = nextPort
        pending[srcPort] = Pending(engine: engine, target: target, source: source, sent: Date())
        // 表满时清掉最旧的，避免长时间无响应时无限增长
        if pending.count > 64 {
            let oldest = pending.min { $0.value.sent < $1.value.sent }
            if let (k, _) = oldest { pending.removeValue(forKey: k) }
        }
        lock.unlock()

        return Self.buildSYN(src: source, dst: target, srcPort: srcPort)
    }

    /// 在解密循环里调用。命中探测回包则记录 RTT 并返回 true（该包不写回应用）。
    func handleReply(_ packet: Data, engine: String) -> Bool {
        // 严格校验 IPv4 TCP 4 元组（源 IP == target、目的 IP == source、源端口 == 9、
        // 目的端口 == 探测源端口）以及引擎名，避免误吞无关的真实 TCP 包。
        guard packet.count >= 20 else { return false }
        let base = packet.startIndex
        let ver = packet[base] >> 4
        let ihl = Int(packet[base] & 0x0F) * 4
        guard ver == 4, ihl >= 20, packet.count >= ihl + 4, packet[base + 9] == 6 else {
            return false
        }
        let srcPort = (UInt16(packet[base + ihl]) << 8) | UInt16(packet[base + ihl + 1])
        let dstPort = (UInt16(packet[base + ihl + 2]) << 8) | UInt16(packet[base + ihl + 3])
        guard srcPort == 9 else { return false }
        let srcIP = "\(packet[base + 12]).\(packet[base + 13]).\(packet[base + 14]).\(packet[base + 15])"
        let dstIP = "\(packet[base + 16]).\(packet[base + 17]).\(packet[base + 18]).\(packet[base + 19])"

        lock.lock()
        guard let existing = pending[dstPort],
              existing.engine == engine,
              existing.target == srcIP,
              existing.source == dstIP else {
            lock.unlock(); return false
        }
        let entry = pending.removeValue(forKey: dstPort)!
        lock.unlock()

        let rtt = Date().timeIntervalSince(entry.sent)
        LatencyStore.shared.report(engine: entry.engine, rtt: rtt)
        Diag.log("latency", "\(entry.engine) SYN 往返 \(Int(rtt * 1000))ms")
        return true
    }

    /// 清理超时的探测
    func sweep() {
        lock.lock(); defer { lock.unlock() }
        let now = Date()
        pending = pending.filter { now.timeIntervalSince($0.value.sent) < 3 }
    }

    /// 构造一个 TCP SYN 包。
    ///
    /// 目的端即使没开这个端口也会回 RST——这正是我们要的：**任何有 IP 栈
    /// 的主机都会响应发往关闭端口的 SYN**，比等 ICMP 可靠。
    private static func buildSYN(src: String, dst: String, srcPort: UInt16) -> Data? {
        var s = in_addr(), d = in_addr()
        guard src.withCString({ inet_pton(AF_INET, $0, &s) }) == 1,
              dst.withCString({ inet_pton(AF_INET, $0, &d) }) == 1 else { return nil }
        let srcBytes = withUnsafeBytes(of: s.s_addr) { Array($0) }
        let dstBytes = withUnsafeBytes(of: d.s_addr) { Array($0) }

        let dstPort: UInt16 = 9      // discard 端口，正常不会有服务，回 RST 最快
        let seq: UInt32 = UInt32.random(in: 1...UInt32.max)

        // TCP 头（20 字节，无选项）
        var tcp: [UInt8] = []
        tcp.append(contentsOf: [UInt8(srcPort >> 8), UInt8(srcPort & 0xFF)])
        tcp.append(contentsOf: [UInt8(dstPort >> 8), UInt8(dstPort & 0xFF)])
        tcp.append(contentsOf: bytesOf(seq))
        tcp.append(contentsOf: [0, 0, 0, 0])          // ack = 0
        tcp.append(0x50)                               // data offset = 5
        tcp.append(0x02)                               // SYN
        tcp.append(contentsOf: [0xFF, 0xFF, 0, 0, 0, 0])   // window, checksum, urgent

        // TCP 校验和（含伪首部）
        let pseudo = srcBytes + dstBytes + [0, 6, 0, 20]
        var sum: UInt32 = 0
        for i in stride(from: 0, to: pseudo.count, by: 2) {
            sum += UInt32(pseudo[i]) << 8 | UInt32(pseudo[i + 1])
        }
        for i in stride(from: 0, to: tcp.count, by: 2) {
            sum += UInt32(tcp[i]) << 8 | UInt32(tcp[i + 1])
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let ck = UInt16(~sum & 0xFFFF)
        tcp[16] = UInt8(ck >> 8)
        tcp[17] = UInt8(ck & 0xFF)

        // IP 头 + TCP
        let totalLen = 20 + tcp.count
        var out: [UInt8] = [0x45, 0x00,
                            UInt8(totalLen >> 8), UInt8(totalLen & 0xFF),
                            0x00, 0x00, 0x00, 0x00,
                            64, 6, 0x00, 0x00]
        out.append(contentsOf: srcBytes)
        out.append(contentsOf: dstBytes)
        out.append(contentsOf: tcp)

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

    private static func bytesOf(_ v: UInt32) -> [UInt8] {
        [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
    }
}
