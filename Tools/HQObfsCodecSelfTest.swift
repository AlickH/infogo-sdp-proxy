import Foundation

/// HQObfsCodec 回归自检：参数边界、加锁并发、Gecko 重组防护与各模式往返。
///
/// 覆盖 salamander / gecko / xplus / wechat 的编解码往返、gecko 分片
/// （含乱序、总字节上限、total 冲突、超限分片）与并发安全。

private var passed = 0
private var failed = 0

private func check(_ condition: Bool, _ message: String) {
    if condition {
        passed += 1
        print("  [PASS] \(message)")
    } else {
        failed += 1
        print("  [FAIL] \(message)")
    }
}

private func makeBytes(_ count: Int, seed: UInt8) -> [UInt8] {
    (0..<count).map { UInt8(truncatingIfNeeded: (Int(seed) &+ $0 &* 37) & 0xFF) }
}

private func ofb(_ psk: String) -> HQObfsCodec {
    // salamander 编解码器仅用于拆装 gecko 测试帧的 salamander 外壳。
    HQObfsCodec(type: "salamander", password: psk, minPacket: 0, maxPacket: 0)!
}

private func geckoWireFrame(
    msgID: UInt8,
    chunkIdx: Int,
    total: Int,
    payload: [UInt8],
    padLen: Int = 0,
    claimedPadLen: Int? = nil,
    builder: HQObfsCodec
) -> Data {
    let pad = claimedPadLen ?? padLen
    var frame: [UInt8] = [
        0x80,
        msgID,
        UInt8(truncatingIfNeeded: (chunkIdx << 4) | (total & 0x0F)),
        UInt8(truncatingIfNeeded: pad >> 8),
        UInt8(truncatingIfNeeded: pad & 0xFF),
    ]
    frame += [UInt8](repeating: 0xEE, count: padLen)
    frame += payload
    return builder.wrapOutgoing(Data(frame))[0]
}

private final class LockedBox: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [UInt32] = []
    private var failures: [String] = []
    private var successes: [Int] = []

    func addValue(_ value: UInt32) {
        lock.lock()
        values.append(value)
        lock.unlock()
    }

    func addFailure(_ message: String) {
        lock.lock()
        failures.append(message)
        lock.unlock()
    }

    func addSuccess(_ index: Int) {
        lock.lock()
        successes.append(index)
        lock.unlock()
    }

    var allValues: [UInt32] {
        lock.lock()
        defer { lock.unlock() }
        return values
    }

    var allFailures: [String] {
        lock.lock()
        defer { lock.unlock() }
        return failures
    }

    var successCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return successes.count
    }
}

private func testParameterValidation() {
    print("=== 1. 参数校验 ===")
    check(HQObfsCodec(type: "unknown", password: "p", minPacket: 0, maxPacket: 0) == nil,
          "未知类型返回 nil")
    check(HQObfsCodec(type: "salamander", password: "", minPacket: 0, maxPacket: 0) == nil,
          "salamander 拒绝空 PSK")
    check(HQObfsCodec(type: "xplus", password: "", minPacket: 0, maxPacket: 0) == nil,
          "xplus 拒绝空 PSK")
    check(HQObfsCodec(type: "wechat", password: "", minPacket: 0, maxPacket: 0) != nil,
          "wechat 允许空 PSK")
    check(HQObfsCodec(type: "salamander", password: "p", minPacket: 1200, maxPacket: 512) == nil,
          "minPacket > maxPacket 被拒绝（salamander）")
    check(HQObfsCodec(type: "gecko", password: "p", minPacket: 1200, maxPacket: 512) == nil,
          "minPacket > maxPacket 被拒绝（gecko）")
    check(HQObfsCodec(type: "gecko", password: "p", minPacket: 70000, maxPacket: 80000) == nil,
          "minPacket 超过钳制后的 maxPacket=65535 被拒绝")
    check(HQObfsCodec(type: "gecko", password: "p", minPacket: 512, maxPacket: 70000) != nil,
          "maxPacket=70000 被钳制到 65535 后可构造")
    check(HQObfsCodec(type: "gecko", password: "p", minPacket: 512, maxPacket: 65535) != nil,
          "maxPacket=65535 可构造")
    check(HQObfsCodec(type: "salamander", password: "p", minPacket: -1, maxPacket: 0) != nil,
          "负数包长按默认值处理")
    for kind in ["salamander", "gecko", "xplus", "wechat"] {
        let codec = HQObfsCodec(type: kind, password: "p", minPacket: 0, maxPacket: 0)!
        let frames = codec.wrapOutgoing(Data())
        check(frames == [Data()], "\(kind): 空包原样返回")
        check(codec.unwrapIncoming(Data([1, 2, 3])) == nil, "\(kind): 过短包返回 nil")
    }
}

private func testRoundTrips() {
    print("=== 2. 各模式往返 ===")
    let payload = makeBytes(700, seed: 0x80)

    let salamander = HQObfsCodec(type: "salamander", password: "sal-psk", minPacket: 0, maxPacket: 0)!
    let salWrapped = salamander.wrapOutgoing(Data(payload)).first!
    check(salWrapped.count == payload.count + 8, "salamander: 线上长度 = payload + 8")
    check(salamander.unwrapIncoming(salWrapped).map { [UInt8]($0) } == payload,
          "salamander: 往返一致")

    let xplus = HQObfsCodec(type: "xplus", password: "xplus-psk", minPacket: 0, maxPacket: 0)!
    let xpWrapped = xplus.wrapOutgoing(Data(payload)).first!
    check(xpWrapped.count == payload.count + 16, "xplus: 线上长度 = payload + 16")
    check(xplus.unwrapIncoming(xpWrapped).map { [UInt8]($0) } == payload,
          "xplus: 往返一致")

    let wechatPlain = HQObfsCodec(type: "wechat", password: "", minPacket: 0, maxPacket: 0)!
    let wcWrapped = wechatPlain.wrapOutgoing(Data(payload)).first!
    check(wcWrapped.count == payload.count + 13, "wechat(空 PSK): 线上长度 = payload + 13")
    check(wechatPlain.unwrapIncoming(wcWrapped).map { [UInt8]($0) } == payload,
          "wechat(空 PSK): 往返一致")

    let wechatPSK = HQObfsCodec(type: "wechat", password: "wc-psk", minPacket: 0, maxPacket: 0)!
    let wcPSKWrapped = wechatPSK.wrapOutgoing(Data(payload)).first!
    check(wcPSKWrapped.count == payload.count + 13 + 16,
          "wechat(带 PSK): 线上长度 = payload + 13 + 16")
    check(wechatPSK.unwrapIncoming(wcPSKWrapped).map { [UInt8]($0) } == payload,
          "wechat(带 PSK): 往返一致")

    // gecko 长头包分片 + 乱序重组。
    let gecko = HQObfsCodec(type: "gecko", password: "geo-psk",
                             minPacket: 512, maxPacket: 1200)!
    let geoPayload = [0x80] + makeBytes(299, seed: 0x33)
    let geoFrames = gecko.wrapOutgoing(Data(geoPayload))
    check((2...8).contains(geoFrames.count), "gecko: 长头包拆成 2..8 片（\(geoFrames.count)）")
    let builder = ofb("geo-psk")
    let frameSizesOK = geoFrames.allSatisfy { frame in
        let rawFrame = builder.unwrapIncoming(frame)
        return rawFrame.map { (512...1200).contains($0.count) } ?? false
    }
    check(frameSizesOK, "gecko: 每个外层包落在 [minPacket, maxPacket] 区间")
    var assembled: Data?
    var extraOutputs = 0
    for frame in geoFrames.reversed() {
        if let out = gecko.unwrapIncoming(frame) {
            if assembled == nil { assembled = out } else { extraOutputs += 1 }
        }
    }
    check(assembled.map { [UInt8]($0) } == geoPayload && extraOutputs == 0,
          "gecko: 乱序分片重组一致且只产出一次")

    // gecko 短头包不拆分。
    let shortFrame = [0x40] + makeBytes(30, seed: 0x11)
    let shortFrames = gecko.wrapOutgoing(Data(shortFrame))
    check(shortFrames.count == 1 && shortFrames[0].count == shortFrame.count + 8,
          "gecko: 短头包按 salamander 单包封装")
    check(gecko.unwrapIncoming(shortFrames[0]).map { [UInt8]($0) } == shortFrame,
          "gecko: 短头包往返一致")

    // 极小长头包：分片数大于载荷长度时产生空载荷分片，重组结果须不变。
    let tinyPayloads: [[UInt8]] = [[0x80], [0x80, 0x42], [0x80, 0x01, 0x02]]
    for tinyPayload in tinyPayloads {
        let tinyFrames = gecko.wrapOutgoing(Data(tinyPayload))
        var tinyAssembled: Data?
        for frame in tinyFrames {
            if let out = gecko.unwrapIncoming(frame) { tinyAssembled = out }
        }
        check(tinyAssembled.map { [UInt8]($0) } == tinyPayload,
              "gecko: \(tinyPayload.count)B 长头包（含空分片）重组一致")
    }

    // maxPacket 钳制后不得触发 UInt16 溢出。
    let clampedSmall = HQObfsCodec(type: "gecko", password: "geo-psk",
                                   minPacket: 512, maxPacket: 70000)!
    let smallPayload = [0x80] + makeBytes(399, seed: 0x55)
    let smallFrames = clampedSmall.wrapOutgoing(Data(smallPayload))
    check(smallFrames.allSatisfy { $0.count <= 65535 },
          "gecko: maxPacket=70000 钳制后外层包 <= 65535")
    var smallAssembled: Data?
    for frame in smallFrames {
        if let out = clampedSmall.unwrapIncoming(frame) { smallAssembled = out }
    }
    check(smallAssembled.map { [UInt8]($0) } == smallPayload,
          "gecko: maxPacket 钳制后 400B 长头包仍可重组")

    let clampedBig = HQObfsCodec(type: "gecko", password: "geo-psk",
                                 minPacket: 65000, maxPacket: 100000)!
    let bigPayload = [0x80] + makeBytes(99999, seed: 0x77)
    let bigFrames = clampedBig.wrapOutgoing(Data(bigPayload))
    check(!bigFrames.isEmpty && bigFrames.allSatisfy { $0.count <= 65535 },
          "gecko: min=65000/max=100000 不触发 UInt16 溢出，外层包 <= 65535")
}

private func testGeckoReassembly() {
    print("=== 3. Gecko 重组防护 ===")
    let psk = "reassembler"
    let gecko = HQObfsCodec(type: "gecko", password: psk, minPacket: 0, maxPacket: 0)!
    let builder = ofb(psk)

    // total 不一致：保留原条目，仅丢弃新分片。
    let a0 = makeBytes(20, seed: 0x10)
    let a1 = makeBytes(20, seed: 0x11)
    let a2 = makeBytes(20, seed: 0x12)
    let a3 = makeBytes(20, seed: 0x13)
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 7, chunkIdx: 0, total: 4,
                                              payload: a0, builder: builder)) == nil,
          "total=4 分片 0 暂存")
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 7, chunkIdx: 1, total: 4,
                                              payload: a1, builder: builder)) == nil,
          "total=4 分片 1 暂存")
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 7, chunkIdx: 2, total: 4,
                                              payload: a2, builder: builder)) == nil,
          "total=4 分片 2 暂存")
    let conflicting = makeBytes(20, seed: 0x99)
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 7, chunkIdx: 0, total: 5,
                                              payload: conflicting, builder: builder)) == nil,
          "total=5 冲突分片被丢弃")
    let done = gecko.unwrapIncoming(geckoWireFrame(msgID: 7, chunkIdx: 3, total: 4,
                                                   payload: a3, builder: builder))
    check(done.map { [UInt8]($0) } == a0 + a1 + a2 + a3,
          "total 冲突后原 total=4 条目仍可完整重组")

    // 总字节硬上限：累计超过 64 KiB 的新分片被丢弃，原条目保留。
    let big0 = makeBytes(50_000, seed: 0x21)
    let big1 = makeBytes(20_000, seed: 0x22)
    let big1OK = makeBytes(15_000, seed: 0x23)
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 9, chunkIdx: 0, total: 2,
                                              payload: big0, builder: builder)) == nil,
          "50000B 分片 0 暂存")
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 9, chunkIdx: 1, total: 2,
                                              payload: big1, builder: builder)) == nil,
          "累计 70000B 超限分片被丢弃")
    let limited = gecko.unwrapIncoming(geckoWireFrame(msgID: 9, chunkIdx: 1, total: 2,
                                                      payload: big1OK, builder: builder))
    check(limited.map { [UInt8]($0) } == big0 + big1OK,
          "超限分片被丢弃后，较小的分片 1 仍可完成重组")

    // 单个分片超限：不创建条目，后续分片仍可正常开始新条目。
    let huge = makeBytes(70_000, seed: 0x31)
    let c0 = makeBytes(10, seed: 0x32)
    let c1 = makeBytes(10, seed: 0x33)
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 10, chunkIdx: 0, total: 2,
                                              payload: huge, builder: builder)) == nil,
          "70000B 单个分片被丢弃")
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 10, chunkIdx: 1, total: 2,
                                              payload: c1, builder: builder)) == nil,
          "超限分片未创建条目：分片 1 作为新条目首片暂存")
    let recovered = gecko.unwrapIncoming(geckoWireFrame(msgID: 10, chunkIdx: 0, total: 2,
                                                        payload: c0, builder: builder))
    check(recovered.map { [UInt8]($0) } == c0 + c1,
          "超限分片丢弃后条目可重新开始并完成重组")

    // 重复分片忽略。
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 11, chunkIdx: 0, total: 2,
                                              payload: c0, builder: builder)) == nil,
          "msgID=11 分片 0 暂存")
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 11, chunkIdx: 0, total: 2,
                                              payload: c1, builder: builder)) == nil,
          "msgID=11 重复分片 0 被忽略")
    let dupDone = gecko.unwrapIncoming(geckoWireFrame(msgID: 11, chunkIdx: 1, total: 2,
                                                      payload: c1, builder: builder))
    check(dupDone.map { [UInt8]($0) } == c0 + c1,
          "重复分片不影响后续重组结果")

    // 非法分片头。
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 12, chunkIdx: 0, total: 1,
                                              payload: c0, builder: builder)) == nil,
          "total=1 非法被拒绝")
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 12, chunkIdx: 0, total: 9,
                                              payload: c0, builder: builder)) == nil,
          "total=9 非法被拒绝")
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 12, chunkIdx: 2, total: 2,
                                              payload: c0, builder: builder)) == nil,
          "chunkIdx >= total 被拒绝")
    check(gecko.unwrapIncoming(geckoWireFrame(msgID: 12, chunkIdx: 0, total: 2,
                                              payload: c0, padLen: 0, claimedPadLen: 100,
                                              builder: builder)) == nil,
          "padLen 超出实际帧长被拒绝")

    // msgID 起始随机化：多次新建 codec，首个 msgID 不应恒为 0。
    var firstIDs: [UInt8] = []
    for _ in 0..<64 {
        let fresh = HQObfsCodec(type: "gecko", password: psk, minPacket: 0, maxPacket: 0)!
        let frames = fresh.wrapOutgoing(Data([0x80] + makeBytes(100, seed: 1)))
        if let raw = builder.unwrapIncoming(frames[0]) {
            firstIDs.append(raw[1])
        }
    }
    check(firstIDs.count == 64 && Set(firstIDs).count > 1 && firstIDs.contains(where: { $0 != 0 }),
          "gecko: msgID 起始值随机化（64 个样本 \(Set(firstIDs).count) 种）")
}

private func testConcurrency() {
    print("=== 4. 并发编解码 ===")
    // wechat SN 并发自增：2000 个包序号必须互不重复。
    let wechat = HQObfsCodec(type: "wechat", password: "", minPacket: 0, maxPacket: 0)!
    let wechatBox = LockedBox()
    let wechatIterations = 2000
    DispatchQueue.concurrentPerform(iterations: wechatIterations) { _ in
        let frames = wechat.wrapOutgoing(Data([0x01, 0x02, 0x03, 0x04]))
        let bytes = [UInt8](frames[0])
        let sn = (UInt32(bytes[2]) << 24) | (UInt32(bytes[3]) << 16)
            | (UInt32(bytes[4]) << 8) | UInt32(bytes[5])
        wechatBox.addValue(sn)
        if wechat.unwrapIncoming(frames[0]) == nil {
            wechatBox.addFailure("wechat unwrap failed")
        }
    }
    let sns = wechatBox.allValues
    check(sns.count == wechatIterations && Set(sns).count == wechatIterations
            && wechatBox.allFailures.isEmpty,
          "wechat: 并发 2000 包 SN 互不重复（\(Set(sns).count) 个）")

    // gecko 并发 wrap/unwrap：200 个消息（msgID 互异）乱序分片同时重组。
    let psk = "concurrent-gecko"
    let gecko = HQObfsCodec(type: "gecko", password: psk, minPacket: 512, maxPacket: 1200)!
    let geckoBox = LockedBox()
    let geckoIterations = 200
    DispatchQueue.concurrentPerform(iterations: geckoIterations) { index in
        let payload = [0x80, UInt8(truncatingIfNeeded: index)] + makeBytes(180, seed: UInt8(truncatingIfNeeded: index))
        let packet = Data(payload)
        let frames = gecko.wrapOutgoing(packet)
        var assembled: Data?
        var extra = 0
        for frame in frames.reversed() {
            if let out = gecko.unwrapIncoming(frame) {
                if assembled == nil { assembled = out } else { extra += 1 }
            }
        }
        if assembled == packet && extra == 0 && (2...8).contains(frames.count) {
            geckoBox.addSuccess(index)
        } else {
            geckoBox.addFailure("index=\(index) frames=\(frames.count) extra=\(extra)")
        }
    }
    let geckoFailures = geckoBox.allFailures
    check(geckoFailures.isEmpty && geckoBox.successCount == geckoIterations,
          "gecko: 并发 200 消息乱序重组全部成功（失败 \(geckoFailures.count)）")
    if let firstFailure = geckoFailures.first {
        print("    首个失败：\(firstFailure)")
    }
}

@main
struct HQObfsCodecSelfTest {
    static func main() {
        testParameterValidation()
        testRoundTrips()
        testGeckoReassembly()
        testConcurrency()
        print("\n总计: \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
