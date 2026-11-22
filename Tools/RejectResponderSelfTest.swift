import Foundation

/// REJECT 回包的纯逻辑自检：不需要 NE，也不发真实网络包。
///
/// 覆盖：
/// - IPv4：SYN 必须回 RST|ACK、seq=0、ack=seq+1；已建立连接回纯 RST、
///   seq=SEG.ACK、ack=0（带无效 ACK 会被 challenge ACK）
/// - IPv6：TCP 回 RST/RST|ACK 且校验和正确；UDP 回 ICMPv6 port unreachable；
///   带扩展头的包明确不回（偏移不可靠，不能猜）
@main
struct RejectResponderSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    private static func packet(src: String, dst: String,
                               srcPort: UInt16, dstPort: UInt16,
                               seq: UInt32, ack: UInt32,
                               flags: UInt8, payload: Int) -> Data {
        var p = [UInt8](repeating: 0, count: 20 + 20 + payload)
        p[0] = 0x45
        p[2] = UInt8((p.count >> 8) & 0xFF)
        p[3] = UInt8(p.count & 0xFF)
        p[8] = 64
        p[9] = 6
        func put(_ s: String, _ off: Int) {
            var a = in_addr()
            inet_pton(AF_INET, s, &a)
            withUnsafeBytes(of: a.s_addr) { raw in
                for i in 0..<4 { p[off + i] = raw[i] }
            }
        }
        put(src, 12); put(dst, 16)
        let t = 20
        p[t] = UInt8(srcPort >> 8); p[t+1] = UInt8(srcPort & 0xFF)
        p[t+2] = UInt8(dstPort >> 8); p[t+3] = UInt8(dstPort & 0xFF)
        func be32(_ v: UInt32, _ off: Int) {
            p[off] = UInt8(v >> 24); p[off+1] = UInt8((v >> 16) & 0xFF)
            p[off+2] = UInt8((v >> 8) & 0xFF); p[off+3] = UInt8(v & 0xFF)
        }
        be32(seq, t + 4); be32(ack, t + 8)
        p[t+12] = 0x50; p[t+13] = flags
        return Data(p)
    }

    private static func be32(_ d: Data, _ o: Int) -> UInt32 {
        (UInt32(d[o]) << 24) | (UInt32(d[o+1]) << 16)
            | (UInt32(d[o+2]) << 8) | UInt32(d[o+3])
    }

    private static func checkReply(_ name: String, input: Data,
                                   seq: UInt32, ack: UInt32, flags: UInt8) {
        guard let r = RejectResponder.response(for: input) else {
            check(name + " 有回包", false); return
        }
        let ipOK = r[12...15].elementsEqual([1, 2, 3, 4])
            && r[16...19].elementsEqual([10, 0, 0, 1])
        check(name + " 源/目的对调", ipOK)
        check(name + " seq=\(seq)", be32(r, 24) == seq)
        check(name + " ack=\(ack)", be32(r, 28) == ack)
        check(name + " flags=0x\(String(format: "%02x", flags))", r[33] == flags)
    }

    // MARK: - IPv6

    private static func ipv6(_ s: String) -> [UInt8] {
        var a = in6_addr()
        guard inet_pton(AF_INET6, s, &a) == 1 else { return [] }
        return withUnsafeBytes(of: a) { Array($0) }
    }

    /// 构造一个不带扩展头的 IPv6 包；proto 6 = TCP，17 = UDP。
    private static func packet6(src: String, dst: String,
                                srcPort: UInt16, dstPort: UInt16,
                                proto: UInt8,
                                seq: UInt32, ack: UInt32,
                                flags: UInt8, payload: Int) -> Data {
        let upperLen = (proto == 6 ? 20 : 8) + payload
        var p: [UInt8] = []
        p.append(0x60)
        p.append(contentsOf: [0x00, 0x00, 0x00])
        p.append(UInt8((upperLen >> 8) & 0xFF))
        p.append(UInt8(upperLen & 0xFF))
        p.append(proto)
        p.append(64)
        p.append(contentsOf: ipv6(src))
        p.append(contentsOf: ipv6(dst))
        p.append(UInt8(srcPort >> 8)); p.append(UInt8(srcPort & 0xFF))
        p.append(UInt8(dstPort >> 8)); p.append(UInt8(dstPort & 0xFF))
        if proto == 6 {
            func be32(_ v: UInt32) {
                p.append(UInt8(v >> 24)); p.append(UInt8((v >> 16) & 0xFF))
                p.append(UInt8((v >> 8) & 0xFF)); p.append(UInt8(v & 0xFF))
            }
            be32(seq); be32(ack)
            p.append(0x50); p.append(flags)
            p.append(contentsOf: [0, 0, 0, 0, 0, 0])
        } else {
            p.append(UInt8((upperLen >> 8) & 0xFF))
            p.append(UInt8(upperLen & 0xFF))
            p.append(contentsOf: [0, 0, 0, 0])
        }
        p.append(contentsOf: [UInt8](repeating: 0x41, count: payload))
        return Data(p)
    }

    private static func sum16(_ bytes: [UInt8]) -> UInt32 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < bytes.count {
            sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
            i += 2
        }
        if i < bytes.count { sum += UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return sum
    }

    /// 校验 IPv6 传输层校验和：伪首部 + 载荷（含校验和字段）求和应为 0xFFFF。
    private static func checksum6OK(_ r: Data, next: UInt8) -> Bool {
        guard r.count > 40 else { return false }
        let src = Array(r[8..<24])
        let dst = Array(r[24..<40])
        let payload = Array(r[40...])
        var pseudo = src + dst
        let len = UInt32(payload.count)
        pseudo += [UInt8((len >> 24) & 0xFF), UInt8((len >> 16) & 0xFF),
                   UInt8((len >> 8) & 0xFF), UInt8(len & 0xFF)]
        pseudo += [0, 0, 0, next]
        return sum16(pseudo + payload) == 0xFFFF
    }

    private static func checkTCP6(_ name: String, input: Data,
                                  src: String, dst: String,
                                  seq: UInt32, ack: UInt32, flags: UInt8) {
        guard let r = RejectResponder.response(for: input) else {
            check(name + " 有回包", false); return
        }
        check(name + " 是 IPv6", (r[0] >> 4) == 6)
        check(name + " 源/目的对调",
              Array(r[8..<24]) == ipv6(dst) && Array(r[24..<40]) == ipv6(src))
        check(name + " next header = TCP", r[6] == 6)
        check(name + " payload 长度 20", (Int(r[4]) << 8 | Int(r[5])) == 20)
        check(name + " seq=\(seq)", be32(r, 44) == seq)
        check(name + " ack=\(ack)", be32(r, 48) == ack)
        check(name + " flags=0x\(String(format: "%02x", flags))", r[53] == flags)
        check(name + " 校验和正确", checksum6OK(r, next: 6))
    }

    private static func checkICMP6(_ name: String, input: Data,
                                   src: String, dst: String) {
        guard let r = RejectResponder.response(for: input) else {
            check(name + " 有回包", false); return
        }
        check(name + " 是 IPv6", (r[0] >> 4) == 6)
        check(name + " 源/目的对调",
              Array(r[8..<24]) == ipv6(dst) && Array(r[24..<40]) == ipv6(src))
        check(name + " next header = ICMPv6", r[6] == 58)
        check(name + " type=1 code=4", r[40] == 1 && r[41] == 4)
        check(name + " 校验和正确", checksum6OK(r, next: 58))
        // 引用原包（原 IPv6 头必须原样带回）
        let quoted = Array(r[48...])
        check(name + " 引用原 IPv6 头",
              quoted.count >= 40 && Array(quoted[0..<40]) == Array(input[0..<40]))
    }

    static func main() {
        print("RejectResponderSelfTest")
        // SYN seq=100，无 ACK
        checkReply("SYN", input: packet(src: "10.0.0.1", dst: "1.2.3.4",
                                        srcPort: 5555, dstPort: 443,
                                        seq: 100, ack: 0, flags: 0x02,
                                        payload: 0),
                   seq: 0, ack: 101, flags: 0x14)
        // 已建立连接：seq=1000, ack=2000, ACK 置位，10 字节负载
        checkReply("EST", input: packet(src: "10.0.0.1", dst: "1.2.3.4",
                                        srcPort: 5555, dstPort: 443,
                                        seq: 1000, ack: 2000, flags: 0x18,
                                        payload: 10),
                   seq: 2000, ack: 0, flags: 0x04)

        // IPv6 TCP SYN：回 RST|ACK、ack=seq+1
        checkTCP6("v6 SYN",
                  input: packet6(src: "2001:db8::1", dst: "2001:db8::2",
                                 srcPort: 5555, dstPort: 443, proto: 6,
                                 seq: 100, ack: 0, flags: 0x02, payload: 0),
                  src: "2001:db8::1", dst: "2001:db8::2",
                  seq: 0, ack: 101, flags: 0x14)
        // IPv6 TCP 已建立：回纯 RST、seq=ack
        checkTCP6("v6 EST",
                  input: packet6(src: "2001:db8::1", dst: "2001:db8::2",
                                 srcPort: 5555, dstPort: 443, proto: 6,
                                 seq: 1000, ack: 2000, flags: 0x18, payload: 10),
                  src: "2001:db8::1", dst: "2001:db8::2",
                  seq: 2000, ack: 0, flags: 0x04)
        // IPv6 UDP：回 ICMPv6 port unreachable
        checkICMP6("v6 UDP",
                   input: packet6(src: "2001:db8::1", dst: "2001:db8::2",
                                  srcPort: 5555, dstPort: 443, proto: 17,
                                  seq: 0, ack: 0, flags: 0, payload: 12),
                   src: "2001:db8::1", dst: "2001:db8::2")
        // 扩展头：传输层偏移不可靠，明确不回包
        var ext = packet6(src: "2001:db8::1", dst: "2001:db8::2",
                          srcPort: 5555, dstPort: 443, proto: 6,
                          seq: 1, ack: 0, flags: 0x02, payload: 0)
        ext[6] = 0                       // hop-by-hop
        check("v6 扩展头不回包", RejectResponder.response(for: ext) == nil)

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
