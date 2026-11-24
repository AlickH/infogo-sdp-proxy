import Foundation

/// LZO1X 自检工具：
/// - `gen <dir>`：为固定向量生成 `raw-N.bin` 与 `swift-N.lzo`（自研压缩器输出）
/// - `verify <dir> <refdir>`：用自研解压器解自研输出与 liblzo2 输出（`ref-N.lzo`），
///   并检查压缩帧的 round-trip
///
/// 脚本 `scripts/run-openvpn-comp-lzo-selftest.sh` 负责调用 liblzo2 生成参考流，
/// 因此两个方向都被官方实现交叉验证：
///   swift 压缩 → liblzo2 解压；liblzo2 压缩 → swift 解压。
enum LZOSelfTest {
    static func vectors() -> [(String, [UInt8])] {
        var out: [(String, [UInt8])] = []
        out.append(("zeros-1200", [UInt8](repeating: 0, count: 1200)))
        out.append(("A-100", [UInt8](repeating: 0x41, count: 100)))
        out.append(("seq-1280", (0..<1280).map { UInt8($0 & 0xFF) }))
        var lcg: UInt32 = 0x12345678
        var random: [UInt8] = []
        for _ in 0..<1200 {
            lcg = lcg &* 1103515245 &+ 12345
            random.append(UInt8((lcg >> 16) & 0xFF))
        }
        out.append(("random-1200", random))
        var repeatBlock: [UInt8] = []
        for _ in 0..<200 { repeatBlock += Array("ABCDEFGH".utf8) }
        out.append(("repeat-3250", repeatBlock + [UInt8](repeating: 0, count: 50) + repeatBlock))
        out.append(("tiny-1", [0x41]))
        out.append(("tiny-2", [0x41, 0x42]))
        out.append(("tiny-3", [0x41, 0x42, 0x43]))
        out.append(("tiny-4", [0x41, 0x42, 0x43, 0x44]))
        out.append(("edge-18", [UInt8](repeating: 0x5A, count: 18)))
        out.append(("edge-19", [UInt8](repeating: 0x5A, count: 19)))
        out.append(("edge-238", (0..<238).map { UInt8(($0 &* 37) & 0xFF) }))
        out.append(("edge-239", (0..<239).map { UInt8(($0 &* 37) & 0xFF) }))
        out.append(("edge-300", (0..<300).map { UInt8(($0 &* 37) & 0xFF) }))
        out.append(("edge-1000", (0..<1000).map { UInt8(($0 &* 37) & 0xFF) }))
        // 长匹配（M3 长度扩展）
        out.append(("long-match", [UInt8](repeating: 0x37, count: 5000)))
        // 远距离重复（M4）：前 20000 字节随机，后面重复前 3000 字节
        var far = random + (0..<8000).map { UInt8(($0 &* 13) & 0xFF) }
        far += Array(far.prefix(3000))
        out.append(("far-m4", far))
        // 真实形态的 IPv4 ICMP echo request（1200 字节，负载可压缩）
        out.append(("icmpv4-1200", icmpv4EchoRequest(size: 1200)))
        // 真实形态的 IPv6 ICMPv6 echo request（1200 字节）
        out.append(("icmpv6-1200", icmpv6EchoRequest(size: 1200)))
        // T-40: 触发 firstLiteralRun M1 长偏移（2049..3072）的 3 字节匹配向量
        var m1Long: [UInt8] = []
        var lcg2: UInt32 = 0x9e3779b9
        for _ in 0..<2600 {
            lcg2 = lcg2 &* 1664525 &+ 1013904223
            m1Long.append(UInt8((lcg2 >> 24) & 0xFF))
        }
        // 在距当前位置 2200 字节处取 3 字节并接在后面，再追加 32 字节不重复随机字节
        let matchSlice = Array(m1Long[400..<403])
        m1Long.append(contentsOf: matchSlice)
        for _ in 0..<32 {
            lcg2 = lcg2 &* 1664525 &+ 1013904223
            m1Long.append(UInt8((lcg2 >> 24) & 0xFF))
        }
        out.append(("m1-long-offset", m1Long))
        return out
    }

    static func icmpv4EchoRequest(size: Int) -> [UInt8] {
        let payload = (0..<max(0, size - 28)).map { UInt8(($0 &* 7 &+ 11) & 0xFF) }
        let total = 20 + 8 + payload.count
        var out: [UInt8] = [0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF),
                            0x12, 0x34, 0x00, 0x00, 64, 1, 0x00, 0x00,
                            10, 77, 0, 2, 10, 77, 0, 1]
        out += [8, 0, 0, 0, 0x12, 0x34, 0, 1]
        out += payload
        let ck = checksum16(out[20...])
        out[22] = UInt8(ck >> 8)
        out[23] = UInt8(ck & 0xFF)
        let ipck = checksum16(out[0...])
        out[10] = UInt8(ipck >> 8)
        out[11] = UInt8(ipck & 0xFF)
        return out
    }

    static func icmpv6EchoRequest(size: Int) -> [UInt8] {
        // 2001:db8::2 → 2001:db8::1
        let src: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        let dst: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        let payload = (0..<max(0, size - 48)).map { UInt8(($0 &* 7 &+ 11) & 0xFF) }
        let total = 40 + 8 + payload.count
        var out: [UInt8] = [0x60, 0, 0, 0, UInt8(total >> 8), UInt8(total & 0xFF), 58, 64]
        out += src + dst
        out += [128, 0, 0, 0, 0x12, 0x34, 0, 1]
        out += payload
        var pseudo = src + dst
        pseudo += [0, 0, 0, UInt8(total & 0xFF), 0, 0, 0, 58]
        let ck = checksum16(pseudo + out[40...])
        out[42] = UInt8(ck >> 8)
        out[43] = UInt8(ck & 0xFF)
        return out
    }

    static func checksum16(_ bytes: ArraySlice<UInt8>) -> UInt16 {
        var sum: UInt32 = 0
        var i = bytes.startIndex
        while i + 1 < bytes.endIndex {
            sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
            i += 2
        }
        if i < bytes.endIndex { sum += UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return UInt16(~sum & 0xFFFF)
    }

    static func write(_ data: [UInt8], to path: String) throws {
        try Data(data).write(to: URL(fileURLWithPath: path))
    }

    static func read(_ path: String) throws -> [UInt8] {
        [UInt8](try Data(contentsOf: URL(fileURLWithPath: path)))
    }

    static func run() -> Int32 {
        let args = CommandLine.arguments
        guard args.count >= 3 else {
            FileHandle.standardError.write(Data("用法：lzotest gen <dir> | verify <dir> <refdir>\n".utf8))
            return 2
        }
        let mode = args[1]
        let dir = args[2]
        do {
            switch mode {
            case "gen":
                try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
                for (index, vector) in vectors().enumerated() {
                    let (name, raw) = vector
                    guard let compressed = try? OVPNLZO.compress(raw) else {
                        throw OVPNLZO.Failure.malformed("\(name) 压缩失败")
                    }
                    try write(raw, to: "\(dir)/raw-\(index).bin")
                    try write(compressed, to: "\(dir)/swift-\(index).lzo")
                    print("gen \(index) \(name) raw=\(raw.count) lzo=\(compressed.count)")
                }
                return 0
            case "verify":
                guard args.count >= 4 else { return 2 }
                let refdir = args[3]
                var failures = 0
                for (index, vector) in vectors().enumerated() {
                    let (name, raw) = vector
                    let swiftPath = "\(dir)/swift-\(index).lzo"
                    let refPath = "\(refdir)/ref-\(index).lzo"
                    // 1. 自研解压器解自研压缩器
                    do {
                        let compressed = try read(swiftPath)
                        let decoded = try OVPNLZO.decompress(compressed)
                        guard decoded == raw else {
                            print("FAIL \(name)：自研解压自研输出不一致（\(decoded.count) vs \(raw.count)）")
                            failures += 1
                            continue
                        }
                    } catch {
                        print("FAIL \(name)：解自研输出抛错 \(error)")
                        failures += 1
                        continue
                    }
                    // 2. 自研解压器解 liblzo2 输出
                    do {
                        let reference = try read(refPath)
                        let decoded = try OVPNLZO.decompress(reference)
                        guard decoded == raw else {
                            print("FAIL \(name)：解 liblzo2 输出不一致（\(decoded.count) vs \(raw.count)）")
                            failures += 1
                            continue
                        }
                    } catch {
                        print("FAIL \(name)：解 liblzo2 输出抛错 \(error)")
                        failures += 1
                        continue
                    }
                    // 3. 压缩帧 round-trip
                    let framed = OVPNLZO.compressFrame(raw)
                    guard framed.first == OVPNLZO.lzoCompressByte || !framed.isEmpty else {
                        print("FAIL \(name)：压缩帧为空")
                        failures += 1
                        continue
                    }
                    do {
                        let decoded = try OVPNLZO.decompressFrame(framed)
                        guard decoded == raw else {
                            print("FAIL \(name)：压缩帧 round-trip 不一致")
                            failures += 1
                            continue
                        }
                    } catch {
                        print("FAIL \(name)：压缩帧解压抛错 \(error)")
                        failures += 1
                        continue
                    }
                    print("PASS \(index) \(name) raw=\(raw.count)")
                }
                // 负向：篡改/截断必须报错而不是崩溃或解出垃圾
                for (name, bad) in [("bad-header", [UInt8](repeating: 0x11, count: 16)),
                                    ("empty", [UInt8]())] {
                    do {
                        _ = try OVPNLZO.decompressFrame(bad)
                        print("FAIL \(name)：本该报错")
                        failures += 1
                    } catch {
                        print("PASS \(name) rejected: \(error.localizedDescription)")
                    }
                }
                if failures > 0 {
                    print("RESULT FAIL \(failures)")
                    return 1
                }
                print("RESULT PASS \(vectors().count)")
                return 0
            default:
                return 2
            }
        } catch {
            FileHandle.standardError.write(Data("失败：\(error)\n".utf8))
            return 1
        }
    }
}

@main
struct OVPNLZOSelfTestMain {
    static func main() {
        exit(LZOSelfTest.run())
    }
}
