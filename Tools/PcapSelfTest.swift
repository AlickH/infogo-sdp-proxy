import Foundation

/// 标准 `.pcap` 写侧自检：24 字节全局头（0xA1B2C3D4 / v2.4 / LINKTYPE_RAW=101）、
/// 16 字节包头、IPv4/IPv6 包内容与长度、包数统计、时长上限自动停止。
@main
struct PcapSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool,
                              _ detail: @autoclosure () -> String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }

    private static func le16(_ d: Data, _ o: Int) -> UInt16 {
        (UInt16(d[o]) | UInt16(d[o + 1]) << 8)
    }
    private static func le32(_ d: Data, _ o: Int) -> UInt32 {
        UInt32(d[o]) | UInt32(d[o + 1]) << 8 | UInt32(d[o + 2]) << 16
            | UInt32(d[o + 3]) << 24
    }

    private static func ipv4TCP() -> Data {
        var p = [UInt8](repeating: 0, count: 40)
        p[0] = 0x45
        p[2] = 0; p[3] = 40
        p[8] = 64; p[9] = 6
        p[12...15] = [10, 0, 0, 1]
        p[16...19] = [1, 2, 3, 4]
        p[20] = 0x15; p[21] = 0xB3   // 5555
        p[22] = 0x01; p[23] = 0xBB   // 443
        p[32] = 0x50; p[33] = 0x02   // SYN
        return Data(p)
    }

    private static func ipv6UDP() -> Data {
        var p = [UInt8](repeating: 0, count: 52)
        p[0] = 0x60
        p[4] = 0; p[5] = 12          // payload: UDP 8 + 4
        p[6] = 17; p[7] = 64
        p[8] = 0x20; p[9] = 0x01; p[10] = 0x0d; p[11] = 0xb8
        p[23] = 1
        p[24] = 0x20; p[25] = 0x01; p[26] = 0x0d; p[27] = 0xb8
        p[39] = 2
        p[40] = 0x15; p[41] = 0xB3
        p[42] = 0x01; p[43] = 0xBB
        p[44] = 0; p[45] = 12
        p[48...51] = [1, 2, 3, 4]
        return Data(p)
    }

    static func main() {
        print("PcapSelfTest")
        guard let root = try? FileManager.default.url(
            for: .itemReplacementDirectory, in: .userDomainMask,
            appropriateFor: URL(fileURLWithPath: NSTemporaryDirectory()),
            create: true) else {
            print("  FAIL  临时目录"); exit(1)
        }
        defer { try? FileManager.default.removeItem(at: root) }
        let dir = root.appendingPathComponent("pcap", isDirectory: true)

        guard let recorder = try? PcapRecorder(directory: dir) else {
            print("  FAIL  创建 recorder"); exit(1)
        }
        let v4 = ipv4TCP()
        let v6 = ipv6UDP()
        recorder.append(v4, outbound: false)
        recorder.append(v6, outbound: true)
        recorder.append(Data([0x00]), outbound: false)   // 太短：忽略
        let result = recorder.finish()

        guard let url = result.file, let data = try? Data(contentsOf: url) else {
            print("  FAIL  读取 pcap 文件"); exit(1)
        }
        check("扩展名为 .pcap", url.pathExtension == "pcap", url.lastPathComponent)
        check("文件存在且 >= 24B", data.count >= 24, "\(data.count)B")
        check("pcap 魔数 0xA1B2C3D4", le32(data, 0) == 0xA1B2_C3D4)
        check("版本 2.4", le16(data, 4) == 2 && le16(data, 6) == 4)
        check("LINKTYPE_RAW (101)", le32(data, 20) == 101, "\(le32(data, 20))")

        var offset = 24
        var captured: [Data] = []
        while offset + 16 <= data.count {
            let inclLen = Int(le32(data, offset + 8))
            let origLen = Int(le32(data, offset + 12))
            guard inclLen == origLen, offset + 16 + inclLen <= data.count else { break }
            captured.append(data.subdata(in: offset + 16..<offset + 16 + inclLen))
            offset += 16 + inclLen
        }
        check("文件末尾对齐", offset == data.count, "\(offset) vs \(data.count)")
        check("IPv4 包内容一致", captured.first == v4)
        check("IPv6 包内容一致", captured.count > 1 && captured[1] == v6)
        check("短包被忽略（仍只有 2 个包）", captured.count == 2 && result.packets == 2,
              "captured=\(captured.count), result.packets=\(result.packets)")
        check("字节数统计一致", result.bytes == UInt64(data.count),
              "\(result.bytes) vs \(data.count)")

        // 时长上限自动停止测试
        let sink = PcapSink()
        let started = sink.start(directory: dir, maxFileBytes: 1024 * 1024, maxDurationSeconds: 0.2)
        check("PcapSink 启动成功", started?.active == true)
        sink.append(v4, outbound: false)
        Thread.sleep(forTimeInterval: 0.35)
        let statusAfter = sink.statusSnapshot()
        check("时长上限自动停止生效",
              !statusAfter.active && statusAfter.lastStopReason == "max_duration",
              "active=\(statusAfter.active), reason=\(statusAfter.lastStopReason)")

        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
