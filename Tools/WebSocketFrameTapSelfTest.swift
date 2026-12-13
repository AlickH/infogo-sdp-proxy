import Foundation

/// WSFrameTap 单元自检（纯逻辑，不起网络）。
///
/// 覆盖：掩码帧解码、分片重组、控制帧、permessage-deflate 解压、
/// 跨块喂入、大帧截断、非法长度丢弃。
@main
struct WebSocketFrameTapSelfTest {
    nonisolated(unsafe) private static var passed = 0
    nonisolated(unsafe) private static var failed = 0

    private static func check(_ name: String, _ ok: Bool,
                              _ detail: @autoclosure () -> String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)" + (extra.isEmpty ? "" : "  — \(extra)"))
        }
    }

    private static func frame(opcode: Int, fin: Bool, rsv1: Bool = false,
                              payload: Data, mask: Bool) -> Data {
        var bytes = Data()
        var first = UInt8(opcode)
        if fin { first |= 0x80 }
        if rsv1 { first |= 0x40 }
        bytes.append(first)
        let maskBit: UInt8 = mask ? 0x80 : 0
        if payload.count < 126 {
            bytes.append(maskBit | UInt8(payload.count))
        } else if payload.count < 65536 {
            bytes.append(maskBit | 126)
            bytes.append(UInt8(payload.count >> 8))
            bytes.append(UInt8(payload.count & 0xFF))
        } else {
            bytes.append(maskBit | 127)
            var len = UInt64(payload.count)
            var ext = [UInt8](repeating: 0, count: 8)
            for i in (0..<8).reversed() {
                ext[i] = UInt8(len & 0xFF)
                len >>= 8
            }
            bytes.append(contentsOf: ext)
        }
        var body = payload
        if mask {
            let key: [UInt8] = [0x37, 0xFA, 0x21, 0x3D]
            bytes.append(contentsOf: key)
            for i in body.indices {
                body[i] ^= key[i % 4]
            }
        }
        bytes.append(body)
        return bytes
    }

    /// 标准 permessage-deflate 载荷（zlib wbits=-15 + Z_SYNC_FLUSH 后保留同步尾），
    /// 解压后应为 "compressed hello"。
    private static let permessageLiteral: [UInt8] =
        [74, 206, 207, 45, 40, 74, 45, 46, 78, 77, 81, 200, 72, 205, 201, 201, 7, 0, 0, 0, 255, 255]

    static func main() {
        print("== 掩码文本帧与跨块喂入 ==")
        let tap1 = WSFrameTap(startedAt: Date(), permessageDeflate: false)
        let hello = frame(opcode: 1, fin: true, payload: Data("hello".utf8), mask: true)
        tap1.feed(.up, Data(hello.prefix(3)))
        check("半帧不产生记录", tap1.frames.isEmpty && tap1.messages.isEmpty)
        tap1.feed(.up, Data(hello.dropFirst(3)))
        check("掩码帧解出 1 帧", tap1.frames.count == 1, "\(tap1.frames.count)")
        check("payload 去掩码正确", tap1.frames.first?.payload == Data("hello".utf8))
        check("消息重组正确", tap1.messages.first?.payload == Data("hello".utf8)
              && tap1.messages.first?.direction == .up)
        check("帧元信息正确", tap1.frames.first?.fin == true
              && tap1.frames.first?.opcode == 1
              && tap1.frames.first?.originalSize == 5
              && tap1.frames.first?.truncated == false)

        print("== 分片重组与控制帧 ==")
        let tap2 = WSFrameTap(startedAt: Date(), permessageDeflate: false)
        tap2.feed(.down, frame(opcode: 1, fin: false, payload: Data("Hel".utf8), mask: false))
        tap2.feed(.down, frame(opcode: 0, fin: true, payload: Data("lo".utf8), mask: false))
        tap2.feed(.down, frame(opcode: 9, fin: true, payload: Data("pi".utf8), mask: false))
        check("分片帧逐帧记录", tap2.frames.count == 3, "\(tap2.frames.count)")
        check("分片重组为一条消息", tap2.messages.count == 1
              && tap2.messages.first?.payload == Data("Hello".utf8),
              "\(tap2.messages.map { String(data: $0.payload, encoding: .utf8) ?? "?" })")
        check("Ping 不生成消息", tap2.frames.last?.opcode == 9)

        print("== permessage-deflate ==")
        let tap3 = WSFrameTap(startedAt: Date(), permessageDeflate: true)
        let compressed = Data(permessageLiteral)
        tap3.feed(.down, frame(opcode: 1, fin: true, rsv1: true, payload: compressed, mask: false))
        check("压缩帧记录 RSV1", tap3.frames.first?.rsv1 == true)
        check("消息解压正确", tap3.messages.first?.payload == Data("compressed hello".utf8)
              && tap3.messages.first?.compressed == true,
              "\(tap3.messages.first.map { String(data: $0.payload, encoding: .utf8) ?? "?" } ?? "nil")")

        print("== 大帧截断与扩展长度 ==")
        let tap4 = WSFrameTap(startedAt: Date(), permessageDeflate: false)
        let big = Data(repeating: UInt8(0x61), count: 300 * 1024)
        tap4.feed(.down, frame(opcode: 2, fin: true, payload: big, mask: false))
        check("大帧截断标记", tap4.frames.first?.truncated == true
              && tap4.frames.first?.originalSize == big.count)
        check("截断后保留上限前缀", tap4.frames.first?.payload.count == WSFrameTap.framePayloadCap)
        check("大消息截断标记", tap4.messages.first?.truncated == true)

        print("== 非法长度丢弃 ==")
        let tap5 = WSFrameTap(startedAt: Date(), permessageDeflate: false)
        var bogus = Data([0x82, 0x7F])
        var huge: UInt64 = 128 * 1024 * 1024
        var ext = [UInt8](repeating: 0, count: 8)
        for i in (0..<8).reversed() {
            ext[i] = UInt8(huge & 0xFF)
            huge >>= 8
        }
        bogus.append(contentsOf: ext)
        tap5.feed(.down, bogus)
        tap5.feed(.down, frame(opcode: 1, fin: true, payload: Data("after".utf8), mask: false))
        check("非法帧后同一方向不再记录", tap5.frames.isEmpty)
        tap5.feed(.up, frame(opcode: 1, fin: true, payload: Data("up-ok".utf8), mask: true))
        check("另一方向不受影响", tap5.frames.count == 1 && tap5.frames.first?.direction == .up)

        print("")
        if failed == 0 {
            print("全部通过（\(passed)）")
        } else {
            print("失败 \(failed) 项，通过 \(passed) 项")
            exit(1)
        }
    }
}
