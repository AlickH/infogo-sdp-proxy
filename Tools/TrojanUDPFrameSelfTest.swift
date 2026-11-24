import Foundation
import Network

/// Trojan UDP 帧（[ATYP+ADDR+PORT][length][CRLF][payload]）的纯逻辑自检。
@main
struct TrojanUDPFrameSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== Trojan UDP Frame 自检 ===")

        let payload = Data("hello".utf8)
        guard let frame = TrojanUDPFrame.encode(host: "1.2.3.4", port: 53, payload: payload) else {
            print("FAIL encode IPv4"); exit(1)
        }
        let expected: [UInt8] = [0x01, 1, 2, 3, 4, 0, 53, 0, 5, 0x0D, 0x0A] + Array(payload)
        check("IPv4 帧字节", [UInt8](frame) == expected)

        var buffer = frame
        if let parsed = TrojanUDPFrame.parse(&buffer) {
            check("IPv4 host", parsed.host == "1.2.3.4")
            check("IPv4 port", parsed.port == 53)
            check("IPv4 payload", parsed.payload == payload)
            check("IPv4 解析后 buffer 清空", buffer.isEmpty)
        } else {
            check("IPv4 解析", false)
        }

        var domainBuffer = TrojanUDPFrame.encode(host: "example.com", port: 443,
                                                 payload: Data("x".utf8))!
        if let parsed = TrojanUDPFrame.parse(&domainBuffer) {
            check("域名 host", parsed.host == "example.com")
            check("域名 port", parsed.port == 443)
            check("域名 payload", parsed.payload == Data("x".utf8))
        } else {
            check("域名解析", false)
        }

        var ipv6Buffer = TrojanUDPFrame.encode(host: "2001:db8::1", port: 853,
                                               payload: Data("6".utf8))!
        if let parsed = TrojanUDPFrame.parse(&ipv6Buffer) {
            check("IPv6 host 规范压缩格式", parsed.host == "2001:db8::1")
            check("IPv6 port", parsed.port == 853)
        } else {
            check("IPv6 解析", false)
        }

        // 两帧粘在一起
        let f1 = TrojanUDPFrame.encode(host: "1.1.1.1", port: 1, payload: Data("a".utf8))!
        let f2 = TrojanUDPFrame.encode(host: "2.2.2.2", port: 2, payload: Data("bb".utf8))!
        var two = f1 + f2
        check("连续帧 1", TrojanUDPFrame.parse(&two)?.payload == Data("a".utf8))
        check("连续帧 2", TrojanUDPFrame.parse(&two)?.payload == Data("bb".utf8))
        check("连续帧清空", two.isEmpty)

        // 半帧：不消费 buffer 且 parseResult == .needMore
        var partial = frame.prefix(frame.count - 1)
        let before = partial.count
        check("半帧返回 needMore", TrojanUDPFrame.parseResult(&partial) == .needMore)
        check("半帧不消费", partial.count == before)

        // 错误 CRLF -> .malformed
        var bad = frame
        bad[bad.index(bad.startIndex, offsetBy: 9)] = 0x00
        if case .malformed = TrojanUDPFrame.parseResult(&bad) {
            check("错误 CRLF 返回 malformed", true)
        } else {
            check("错误 CRLF 返回 malformed", false)
        }

        // 非法 ATYP -> .malformed
        var badAtyp = Data([0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x35, 0x00, 0x01, 0x0D, 0x0A, 0x41])
        if case .malformed = TrojanUDPFrame.parseResult(&badAtyp) {
            check("非法 ATYP 返回 malformed", true)
        } else {
            check("非法 ATYP 返回 malformed", false)
        }

        // >8192B 自动分片
        let big = Data(repeating: 0xAB, count: 10_000)
        if let frames = TrojanUDPFrame.encodeFrames(host: "1.2.3.4", port: 53, payload: big) {
            check(">8192B 拆为 2 帧", frames.count == 2)
            var joined = frames[0] + frames[1]
            let p1 = TrojanUDPFrame.parse(&joined)
            let p2 = TrojanUDPFrame.parse(&joined)
            check(">8192B 第 1 帧 8192B", p1?.payload.count == 8192)
            check(">8192B 第 2 帧 1808B", p2?.payload.count == 1808)
            check(">8192B 重组一致", (p1?.payload ?? Data()) + (p2?.payload ?? Data()) == big)
        } else {
            check(">8192B 分片编码", false)
        }

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }
}
