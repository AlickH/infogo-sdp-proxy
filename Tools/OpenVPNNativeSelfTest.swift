import Foundation
import Darwin

/// OpenVPN 原生客户端的真实数据面自检（不启动 VPN / 不需要 utun）。
///
/// 对端是官方 openvpn 服务端 + `--dev-node unix:<脚本>`：脚本在 userspace
/// 实现一个最小 tun，把 ICMP echo request 变成 echo reply。因此这里发出
/// 的每个包都真的经过了 OpenVPN 的 TCP/UDP 传输、控制通道、数据通道
/// 加解密（以及可选的 LZO 压缩）。
///
/// 用法：`probe <config.json>`
/// JSON 是 `OpenVPNEngine.start(config:)` 的配置，外加：
///   - `mode`: "ipv4" / "ipv6"（默认 ipv4）
///   - `expect-local4` / `expect-local6` / `expect-route6`
///   - `sizes`: 逗号分隔的 ICMP 负载长度（默认 64,512,1200）
///   - `expect-cipher`: 断言数据通道最终协商到的 cipher
///   - `expect-mtu`: 断言引擎最终使用的 MTU
///   - `expect-occ`: 断言 key-method-2 里发给服务端的 OCC options 含该子串
///   - `rekey-promote-within`: 等一次服务端重协商，断言出向密钥在该秒数内
///     切到新 epoch（用于验证 `tran-window` 生效）
///   - `rekey-hold-seconds`: 等一次服务端重协商，断言出向密钥在该秒数内
///     保持旧 epoch（用于验证 `tran-window` 没有立即切换）
///   - `hold-seconds`: 握手后保持连接 N 秒再继续（触发服务端重协商）
@main
struct OpenVPNNativeSelfTestMain {
    static func main() {
        let code = OpenVPNNativeSelfTest.run()
        exit(code)
    }
}

enum OpenVPNNativeSelfTest {
    struct Failure: Error, CustomStringConvertible {
        let description: String
    }

    static func run() -> Int32 {
        let args = CommandLine.arguments
        guard args.count >= 2 else {
            FileHandle.standardError.write(Data("用法：probe <config.json>\n".utf8))
            return 2
        }
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: args[1]))
            guard var json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw Failure(description: "配置不是 JSON 对象")
            }
            let mode = (json.removeValue(forKey: "mode") as? String) ?? "ipv4"
            let expectLocal4 = json.removeValue(forKey: "expect-local4") as? String
            let expectLocal6 = json.removeValue(forKey: "expect-local6") as? String
            let expectRoute6 = json.removeValue(forKey: "expect-route6") as? String
            let expectTLS = json.removeValue(forKey: "expect-tls") as? String
            let expectCipher = json.removeValue(forKey: "expect-cipher") as? String
            let expectMTU = json.removeValue(forKey: "expect-mtu") as? Int
            let expectOCC = json.removeValue(forKey: "expect-occ") as? String
            let rekeyPromoteWithin = json.removeValue(forKey: "rekey-promote-within") as? Int
            let rekeyHold = json.removeValue(forKey: "rekey-hold-seconds") as? Int
            let holdSeconds = (json.removeValue(forKey: "hold-seconds") as? Int) ?? 0
            let peer4 = json.removeValue(forKey: "peer4") as? String
            let peer6 = json.removeValue(forKey: "peer6") as? String
            let expectDropError = json.removeValue(forKey: "expect-drop-error") as? String
            let dropDeadline = (json.removeValue(forKey: "drop-deadline-seconds") as? Int) ?? 30
            let echoTimeout = (json.removeValue(forKey: "echo-timeout-seconds") as? Int) ?? 15
            let expectRxMin = json.removeValue(forKey: "expect-rx-min") as? Int
            let sizes = ((json.removeValue(forKey: "sizes") as? String) ?? "64,512,1200")
                .split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
            try ping(engineConfig: json, mode: mode,
                     expectLocal4: expectLocal4, expectLocal6: expectLocal6,
                     expectRoute6: expectRoute6, expectTLS: expectTLS,
                     expectCipher: expectCipher, expectMTU: expectMTU, expectOCC: expectOCC,
                     rekeyPromoteWithin: rekeyPromoteWithin, rekeyHold: rekeyHold,
                     peer4: peer4, peer6: peer6, sizes: sizes,
                     holdSeconds: holdSeconds,
                     expectDropError: expectDropError, dropDeadline: dropDeadline,
                     echoTimeout: echoTimeout, expectRxMin: expectRxMin)
            return 0
        } catch {
            FileHandle.standardError.write(Data("FAIL \(error)\n".utf8))
            return 1
        }
    }

    // MARK: - 握手

    private static func ping(engineConfig: [String: Any], mode: String,
                             expectLocal4: String?, expectLocal6: String?,
                             expectRoute6: String?, expectTLS: String?,
                             expectCipher: String?, expectMTU: Int?, expectOCC: String?,
                             rekeyPromoteWithin: Int?, rekeyHold: Int?,
                             peer4: String?, peer6: String?,
                             sizes: [Int], holdSeconds: Int,
                             expectDropError: String?, dropDeadline: Int,
                             echoTimeout: Int, expectRxMin: Int?) throws {
        let startedAt = Date()
        let engine = OpenVPNEngine(name: "ovpn-selftest")
        let ready = DispatchSemaphore(value: 0)
        let queue = DispatchQueue(label: "ovpn-selftest.out")
        var received: [[UInt8]] = []
        engine.onOutbound { packet in
            queue.sync { received.append([UInt8](packet)) }
        }
        engine.setNetworkChangeHandler { ready.signal() }
        var startError: Error?
        engine.start(config: engineConfig) { error in startError = error }
        if let startError { throw Failure(description: "start 失败：\(startError)") }
        let readyDeadline = Date().addingTimeInterval(40)
        while ready.wait(timeout: .now() + 0.2) != .success {
            if Date() >= readyDeadline {
                throw Failure(description: "40s 内没有完成 OpenVPN 握手")
            }
            // 负向用例（证书/版本被拒、handshake-timeout）不该等满 40s：
            // 引擎记录错误后立刻退出。
            if engine.health() == false {
                let elapsed = String(format: "%.1f", Date().timeIntervalSince(startedAt))
                throw Failure(description: "OpenVPN 会话失败（\(elapsed)s）：\(engine.currentError ?? "unknown")")
            }
        }

        let tlsVersion = engine.tlsVersion ?? "?"
        let tlsCipher = engine.tlsCipher ?? "?"
        print("TLS version=\(tlsVersion) cipher=\(tlsCipher)")
        if let expectTLS, tlsVersion != expectTLS {
            throw Failure(description: "TLS 版本期望 \(expectTLS)，实际 \(tlsVersion)")
        }
        if let expectCipher {
            guard let negotiated = engine.negotiatedCipher else {
                throw Failure(description: "数据通道没有协商到 cipher")
            }
            guard negotiated == expectCipher else {
                throw Failure(description: "数据通道 cipher 期望 \(expectCipher)，实际 \(negotiated)")
            }
            print("PASS data-cipher=\(negotiated)")
        }
        if let expectMTU {
            guard engine.mtu == expectMTU else {
                throw Failure(description: "引擎 MTU 期望 \(expectMTU)，实际 \(engine.mtu)")
            }
            print("PASS mtu=\(engine.mtu)")
        }
        if let expectOCC {
            guard let occ = engine.occOptionsString else {
                throw Failure(description: "拿不到 key-method-2 的 OCC options 字符串")
            }
            guard occ.contains(expectOCC) else {
                throw Failure(description: "OCC options 里缺少「\(expectOCC)」：\(occ)")
            }
            print("PASS occ=\(occ)")
        }
        if let expectDropError {
            // 负向：会话必须自己断，且 reason 里能看出断开原因（例如
            // ping-restart）。引擎会按退避自动重连，所以要在断开的瞬间
            // 抓住 lastError，不能等重连成功后再看 health。
            let dropStart = Date()
            let deadline = dropStart.addingTimeInterval(Double(dropDeadline))
            while Date() < deadline {
                if engine.health() == false {
                    let elapsed = String(format: "%.1f", Date().timeIntervalSince(dropStart))
                    let error = engine.currentError ?? "unknown"
                    guard error.contains(expectDropError) else {
                        throw Failure(description: "会话在 \(elapsed)s 断开，但错误「\(error)」不含「\(expectDropError)」")
                    }
                    throw Failure(description: "OpenVPN 会话按预期在 \(elapsed)s 断开：\(error)")
                }
                usleep(20_000)
            }
            throw Failure(description: "\(dropDeadline)s 内 OpenVPN 会话没有按预期断开（期望错误含「\(expectDropError)」）")
        }
        if holdSeconds > 0 {
            print("holding \(holdSeconds)s 以触发服务端重协商 / 后握手消息")
            sleep(UInt32(holdSeconds))
            if engine.health() == false {
                throw Failure(description: "等待期间 OpenVPN 会话失败：\(engine.currentError ?? "unknown")")
            }
            print("after hold TLS=\(engine.tlsVersion ?? "?") cipher=\(engine.tlsCipher ?? "?")")
        }
        if let expectRxMin {
            guard let rx = engine.receivedPacketCount else {
                throw Failure(description: "拿不到数据通道收包计数")
            }
            guard rx >= expectRxMin else {
                throw Failure(description: "数据通道只收到 \(rx) 个包，期望至少 \(expectRxMin) 个（对端 keepalive ping 没有到达）")
            }
            print("PASS rx-packets=\(rx)")
        }
        if let promoteWithin = rekeyPromoteWithin {
            try verifyRekeyPromotion(engine: engine, within: promoteWithin)
        }
        if let hold = rekeyHold {
            try verifyRekeyHold(engine: engine, seconds: hold)
        }
        print("engine addresses=\(engine.addresses) routes=\(engine.routes)")
        let local4 = engine.tunnelSourceAddress
        let local6 = engine.tunnelSourceAddress6
        if let expectLocal4, local4 != expectLocal4 {
            throw Failure(description: "本地 IPv4 期望 \(expectLocal4)，实际 \(local4 ?? "nil")")
        }
        if let expectLocal6 {
            guard local6 == expectLocal6 else {
                throw Failure(description: "本地 IPv6 期望 \(expectLocal6)，实际 \(local6 ?? "nil")")
            }
            guard engine.addresses.contains(where: { $0.hasPrefix(expectLocal6 + "/") }) else {
                throw Failure(description: "addresses 里缺少 \(expectLocal6)/prefix：\(engine.addresses)")
            }
        }
        if let expectRoute6 {
            guard engine.routes.contains(expectRoute6) else {
                throw Failure(description: "routes 里缺少 \(expectRoute6)：\(engine.routes)")
            }
        }
        if mode == "ipv6" {
            // 真正下发给 utun 的设置：NEIPv6Settings 里必须有地址和路由。
            guard let settings = makeIPv6Settings(engines: [engine], extraExcludes: []) else {
                throw Failure(description: "makeIPv6Settings 没有生成 IPv6 设置")
            }
            let routes = (settings.includedRoutes ?? []).map {
                "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength.intValue)"
            }
            print("NEIPv6Settings addresses=\(settings.addresses) routes=\(routes)")
            guard let expectLocal6, settings.addresses.contains(expectLocal6) else {
                throw Failure(description: "NEIPv6Settings 缺少地址 \(expectLocal6 ?? "nil")")
            }
            if let expectRoute6 {
                guard routes.contains(expectRoute6) else {
                    throw Failure(description: "NEIPv6Settings 缺少路由 \(expectRoute6)：\(routes)")
                }
            }
        }

        switch mode {
        case "ipv4":
            guard let local4 else { throw Failure(description: "没有 IPv4 地址") }
            let target = try peer4 ?? derivePeer4(local4: local4, addresses: engine.addresses)
            for size in sizes {
                let request = icmpv4EchoRequest(src: local4, dst: target, payloadSize: size, seq: UInt16(size))
                try exchange(engine: engine, queue: queue, received: &received,
                             request: request, expectSeq: UInt16(size), family: 4, size: size,
                             timeout: echoTimeout)
            }
        case "ipv6":
            guard let local6 else { throw Failure(description: "没有 IPv6 地址") }
            let target = try peer6 ?? derivePeer6(local6: local6, addresses: engine.addresses)
            for size in sizes {
                let request = icmpv6EchoRequest(src: local6, dst: target, payloadSize: size, seq: UInt16(size))
                try exchange(engine: engine, queue: queue, received: &received,
                             request: request, expectSeq: UInt16(size), family: 6, size: size,
                             timeout: echoTimeout)
            }
        default:
            throw Failure(description: "未知 mode \(mode)")
        }
        engine.stop()
        print("RESULT PASS mode=\(mode) sizes=\(sizes)")
    }

    // MARK: - 重协商 / tran-window

    /// 等到服务端发起一次重协商（keyID 变化）。返回新 epoch。
    private static func waitForKeyEpochChange(engine: OpenVPNEngine,
                                              timeout: TimeInterval = 25) throws -> UInt8 {
        guard let initial = engine.keyID else {
            throw Failure(description: "没有可用的数据密钥 epoch")
        }
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if engine.health() == false {
                throw Failure(description: "等待重协商时会话失败：\(engine.currentError ?? "unknown")")
            }
            if let current = engine.keyID, current != initial { return current }
            usleep(20_000)
        }
        throw Failure(description: "\(Int(timeout))s 内没有等到服务端重协商（keyID 仍为 \(initial)）")
    }

    /// `tran-window` 短：重协商后出向密钥必须在给定秒数内切到新 epoch。
    private static func verifyRekeyPromotion(engine: OpenVPNEngine, within seconds: Int) throws {
        let newKey = try waitForKeyEpochChange(engine: engine)
        guard let outbound = engine.outboundKeyID else {
            throw Failure(description: "读不到出向密钥 epoch")
        }
        print("重协商完成 keyID=\(newKey) outKeyID=\(outbound)")
        let deadline = Date().addingTimeInterval(Double(seconds) + 2)
        while Date() < deadline {
            if engine.keyID != newKey {
                // 观察窗口里又发生了一次重协商：重新开始等这次的切换。
                let current = try waitForKeyEpochChange(engine: engine)
                if engine.outboundKeyID == current {
                    print("PASS rekey promote keyID=\(current)")
                    return
                }
                continue
            }
            if engine.outboundKeyID == newKey {
                print("PASS rekey promote keyID=\(newKey)（≤\(seconds)s）")
                return
            }
            usleep(20_000)
        }
        throw Failure(description: "promote-within=\(seconds)s：出向密钥 \(engine.outboundKeyID ?? 255) 没有在期限内切到 \(newKey)")
    }

    /// `tran-window` 长：重协商后出向密钥必须继续停留在旧 epoch。
    private static func verifyRekeyHold(engine: OpenVPNEngine, seconds: Int) throws {
        let newKey = try waitForKeyEpochChange(engine: engine)
        guard let outbound = engine.outboundKeyID, outbound != newKey else {
            throw Failure(description: "重协商后出向密钥立即切到 \(newKey)，没有可观测的过渡窗口")
        }
        print("重协商完成 keyID=\(newKey) outKeyID=\(outbound)，保持 \(seconds)s")
        let deadline = Date().addingTimeInterval(Double(seconds))
        while Date() < deadline {
            if engine.health() == false {
                throw Failure(description: "保持期间会话失败：\(engine.currentError ?? "unknown")")
            }
            if engine.keyID != newKey { break }
            if engine.outboundKeyID == newKey {
                throw Failure(description: "tran-window 未生效：出向密钥在 \(seconds)s 内切到了 \(newKey)")
            }
            usleep(20_000)
        }
        print("PASS rekey hold keyID=\(newKey) outKeyID=\(engine.outboundKeyID ?? 255)")
    }

    private static func derivePeer4(local4: String, addresses: [String]) throws -> String {
        guard let cidr = addresses.first(where: { !$0.contains(":") }),
              let prefix = IPPrefix(cidr: cidr),
              let local = IPPrefix.parseIP(local4) else {
            throw Failure(description: "无法推导 IPv4 对端地址")
        }
        // topology subnet：服务端占网段第一个可用地址。local 是 10.77.0.2 时
        // 网段基址 +1 就是 10.77.0.1。
        let candidate = (local & prefix.mask) &+ 1
        guard candidate != local else { throw Failure(description: "对端地址与本地相同") }
        return IPPrefix.string(candidate)
    }

    private static func derivePeer6(local6: String, addresses: [String]) throws -> String {
        guard let cidr = addresses.first(where: { $0.contains(":") }),
              let prefix = IPv6Prefix(cidr: cidr) else {
            throw Failure(description: "无法推导 IPv6 对端地址")
        }
        var bytes = prefix.address
        bytes[15] = bytes[15] &+ 1
        guard bytes != (IPv6Prefix.parseIP(local6) ?? []) else {
            throw Failure(description: "IPv6 对端地址与本地相同")
        }
        return IPv6Prefix.string(bytes)
    }

    // MARK: - 收发

    private static func exchange(engine: OpenVPNEngine, queue: DispatchQueue,
                                 received: inout [[UInt8]],
                                 request: [UInt8], expectSeq: UInt16,
                                 family: Int, size: Int, timeout: Int) throws {
        queue.sync { received.removeAll() }
        engine.deliver(Data(request), domain: nil, policy: nil)
        let deadline = Date().addingTimeInterval(Double(timeout))
        while Date() < deadline {
            var reply: [UInt8]?
            queue.sync {
                if let index = received.firstIndex(where: { isEchoReply($0, family: family, seq: expectSeq) }) {
                    reply = received.remove(at: index)
                }
            }
            if let reply {
                try verifyReply(reply, request: request, family: family, size: size)
                print("PASS ipv\(family) size=\(size) reply=\(reply.count)B")
                return
            }
            usleep(20_000)
        }
        let seen = queue.sync { received.map { packet -> String in
            let hex = packet.prefix(56).map { String(format: "%02x", $0) }.joined()
            return "[v\(packet.first.map { Int($0 >> 4) } ?? -1) \(packet.count)B \(hex)]"
        } }
        throw Failure(description: "ipv\(family) size=\(size) \(timeout)s 内没收到 echo reply；已收到 \(seen)")
    }

    private static func isEchoReply(_ packet: [UInt8], family: Int, seq: UInt16) -> Bool {
        if family == 4 {
            guard packet.count >= 28, packet[0] >> 4 == 4, packet[9] == 1 else { return false }
            let ihl = Int(packet[0] & 0x0F) * 4
            guard packet.count >= ihl + 8 else { return false }
            return packet[ihl] == 0 && (UInt16(packet[ihl + 6]) << 8 | UInt16(packet[ihl + 7])) == seq
        }
        guard packet.count >= 48, packet[0] >> 4 == 6, packet[6] == 58 else { return false }
        return packet[40] == 129 && (UInt16(packet[46]) << 8 | UInt16(packet[47])) == seq
    }

    private static func verifyReply(_ reply: [UInt8], request: [UInt8], family: Int, size: Int) throws {
        let header = family == 4 ? 20 : 40
        guard reply.count == request.count else {
            throw Failure(description: "ipv\(family) size=\(size) 回包长度 \(reply.count) != 请求 \(request.count)")
        }
        let requestPayload = Array(request[(header + 8)...])
        let replyPayload = Array(reply[(header + 8)...])
        guard requestPayload == replyPayload else {
            throw Failure(description: "ipv\(family) size=\(size) 回包负载与请求不一致")
        }
    }

    // MARK: - 构包

    static func icmpv4EchoRequest(src: String, dst: String, payloadSize: Int, seq: UInt16) -> [UInt8] {
        var s = in_addr(); var d = in_addr()
        _ = src.withCString { inet_pton(AF_INET, $0, &s) }
        _ = dst.withCString { inet_pton(AF_INET, $0, &d) }
        let payload = Array((0..<payloadSize).map { UInt8(($0 &* 7 &+ 11) & 0xFF) })
        let total = 20 + 8 + payload.count
        var out: [UInt8] = [0x45, 0x00, UInt8(total >> 8), UInt8(total & 0xFF),
                            0x00, 0x00, 0x00, 0x00, 64, 1, 0x00, 0x00]
        out += withUnsafeBytes(of: s) { Array($0) }
        out += withUnsafeBytes(of: d) { Array($0) }
        out += [8, 0, 0, 0, 0x12, 0x34, UInt8(seq >> 8), UInt8(seq & 0xFF)]
        out += payload
        var ck = checksum(out[20...])
        out[22] = UInt8(ck >> 8); out[23] = UInt8(ck & 0xFF)
        ck = checksum(out[0...])
        out[10] = UInt8(ck >> 8); out[11] = UInt8(ck & 0xFF)
        return out
    }

    static func icmpv6EchoRequest(src: String, dst: String, payloadSize: Int, seq: UInt16) -> [UInt8] {
        guard let s = IPv6Prefix.parseIP(src), let d = IPv6Prefix.parseIP(dst) else { return [] }
        let payload = Array((0..<payloadSize).map { UInt8(($0 &* 7 &+ 11) & 0xFF) })
        let total = 40 + 8 + payload.count
        var out: [UInt8] = [0x60, 0, 0, 0, UInt8(total >> 8), UInt8(total & 0xFF), 58, 64]
        out += s + d
        out += [128, 0, 0, 0, 0x12, 0x34, UInt8(seq >> 8), UInt8(seq & 0xFF)]
        out += payload
        var pseudo = s + d
        pseudo += [0, 0, 0, UInt8(total & 0xFF), 0, 0, 0, 58]
        let ck = checksum(pseudo + out[40...])
        out[42] = UInt8(ck >> 8); out[43] = UInt8(ck & 0xFF)
        return out
    }

    static func checksum(_ bytes: ArraySlice<UInt8>) -> UInt16 {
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
}
