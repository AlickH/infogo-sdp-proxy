import Foundation

/// REJECT 回包的纯逻辑自检：不需要 NE，也不发真实网络包。
///
/// 覆盖两个曾经出错的分支：
/// - SYN 必须回 RST|ACK、seq=0、ack=seq+1（客户端才会立即放弃）
/// - 已建立连接回纯 RST、seq=SEG.ACK、ack=0（带无效 ACK 会被 challenge ACK）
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

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
