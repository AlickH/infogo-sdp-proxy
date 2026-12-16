import CryptoKit
import Foundation
import Network

/// v2ray mKCP 客户端传输（VMess / VLESS 的 `network: kcp`）。
///
/// 协议依据（逐项对照上游源码实现，不是翻译；wire 行为必须严格一致）：
///
/// - Xray-core `transport/internet/kcp`（`segment.go` / `sending.go` /
///   `receiving.go` / `connection.go`）：mKCP 段格式、ACK 列表、发送/接收
///   窗口、RTO 计算、关闭状态机。mihomo `transport/mkcp` 是同一协议的另一
///   份 Go 实现，两者段格式、命令号、选项位、窗口语义逐字节一致。
/// - Xray-core `config.go`：默认值（MTU 1350、TTI 50ms、uplink 5MB/s、
///   downlink 20MB/s、write/read buffer 2MB、congestion false）。
/// - mihomo `transport/mkcp/auth.go`：seed 混淆。空 seed 是「FNV-1a 32 校验
///   + 2 字节长度 + 前向 XOR 链」；非空 seed 是 SHA256(seed) 前 16 字节为
///   密钥的 AES-128-GCM（12 字节随机 nonce 前置）。
/// - mihomo `transport/mkcp/header.go`：header 伪装。本实现只做 `none` 与
///   `srtp`（4 字节：0xb5e8 + 递增序号）；`utp` / `wechat-video` / `dtls` /
///   `wireguard` 明确拒绝，不静默按 none 处理。
///
/// 线上格式：每个 UDP 数据报恰好一个段：
///
///     [header 伪装字节][seed 混淆 (段字节)]  或  [header 伪装字节][段字节]
///
/// 段（大端；conv=会话 ID）：
///
///     data      := conv(2) cmd=1(1) opt(1) timestamp(4) number(4)
///                  sendingNext(4) length(2) payload
///     ack       := conv(2) cmd=0(1) opt(1) receivingWindow(4) receivingNext(4)
///                  timestamp(4) count(1) number[count](4×n)
///     terminate := conv(2) cmd=2(1) opt(1) sendingNext(4) receivingNext(4) peerRTO(4)
///     ping      := conv(2) cmd=3(1) opt(1) 同 terminate（16 字节）
///
/// 没有握手：客户端用随机 conv 直接发 data 段，服务端按 (源地址, conv) 建会话，
/// 收到第一个非 terminate 段即 accept。因此「对端是否活着」只能靠首个入站段
/// 判断；这里用 8 秒首包超时把「错误 seed/header、对端不是 mKCP」变成明确
/// 失败，而不是让上层无限等待。
enum MKCP {
    /// node 配置里的 network 取值：mihomo 的 vmess outbound 同时接受
    /// `mkcp` 与 `kcp`（`case "mkcp", "kcp":`），v2ray/xray 客户端写 `kcp`。
    static let networkNames: Set<String> = ["kcp", "mkcp"]

    static func isKCPNetwork(_ network: String) -> Bool {
        networkNames.contains(network.lowercased())
    }

    /// header 伪装的实现范围。其余类型（mihomo 支持 utp/wechat-video/dtls/
    /// wireguard）没有实现，解析阶段返回明确错误。
    static let supportedHeaders = ["none", "noop", "srtp"]

    static func open(server: String, port: UInt16, options: MKCPOptions,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let connection = MKCPConnection(server: server, port: port,
                                        options: options, queue: queue)
        let stream = MKCPStream(connection: connection, options: options, queue: queue)
        connection.onPayload = { [weak stream] payload in
            stream?.ingest(payload)
        }
        connection.onFailure = { [weak stream] error in
            stream?.connectionFailed(error)
        }
        connection.onWritable = { [weak stream] in
            stream?.pumpWrites()
        }
        connection.onReadStateChanged = { [weak stream] in
            stream?.connectionReadStateChanged()
        }
        connection.start { error in
            if let error {
                completion(.failure(error))
            } else {
                completion(.success(stream))
            }
        }
    }
}

// MARK: - 参数

/// 参数解析失败原因（把可读文本直接带给注册/建连日志）。
struct MKCPConfigError: Error, LocalizedError, Equatable {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

/// mKCP 的初始化参数（与 mihomo `MKCPOptions` / Xray `kcp.Config` 同义）。
///
/// 默认值全部按上游「字段缺省」语义：`0` / 空串 = 用默认值。
struct MKCPOptions: Sendable, Equatable {
    var mtu = 1350
    var tti = 50
    var uplinkCapacity = 5
    var downlinkCapacity = 20
    var congestion = false
    var writeBuffer = 2 * 1024 * 1024
    /// 与上游一样只解析、不参与窗口计算：Xray 的 `GetReadBufferSize` 已注释、
    /// mihomo 的 `receivingBufferSize()` 也没有调用点；接收窗口按
    /// `downlinkCapacity` 折算的段数限制。
    var readBuffer = 2 * 1024 * 1024
    var seed = ""
    var header = MKCPHeaderMode.none

    /// `uplink-capacity * 1024 * 1024 / mtu / (1000 / tti)`，最小 8
    /// （Xray `GetSendingInFlightSize`）。
    var sendingInFlightSize: Int {
        max(8, uplinkCapacity * 1024 * 1024 / mtu / max(1, 1000 / tti))
    }

    /// 同上，用 downlink-capacity（Xray `GetReceivingInFlightSize`）。
    var receivingInFlightSize: Int {
        max(8, downlinkCapacity * 1024 * 1024 / mtu / max(1, 1000 / tti))
    }

    /// 发送窗口里能排队的段数上限（Xray `GetSendingBufferSize`）。
    var sendingBufferSize: Int { max(1, writeBuffer / mtu) }

    /// 单包额外开销：header 伪装 + seed 混淆。
    var packetOverhead: Int { header.size + MKCPSecurity.overhead(seed: seed) }

    /// 一个 data 段能携带的明文长度。
    ///
    /// mihomo 的公式是 `mtu - writer.overhead() - 18` 且下限 576
    /// （`newConn` 里 mss < 576 时抬到 576）。这里保持同一公式，服务端只按
    /// 段内的 length 解析，不检查 MTU，所以数值与上游一致即可。
    var mss: Int { max(576, mtu - packetOverhead - MKCPDataSegment.overhead) }

    /// 从节点配置解析 `mkcp-opts` / `kcp-opts`（嵌套 map）与 `mkcp-*`
    /// 平铺字段。嵌套 map 是 mihomo 订阅的标准写法，优先级高于平铺字段；
    /// 平铺字段只作为界面直配的便捷路径。
    ///
    /// 所有非法/未实现取值都返回可读原因，不静默使用默认值。
    static func parse(config: [String: String],
                      maps: [String: [String: String]]) -> Result<MKCPOptions, MKCPConfigError> {
        let nested = maps["kcp-opts"] ?? maps["mkcp-opts"]
        let flat = config
        var options = MKCPOptions()

        let allowedKeys: Set<String> = [
            "mtu", "tti", "uplink-capacity", "downlink-capacity", "congestion",
            "write-buffer", "read-buffer", "seed", "header",
        ]
        if let nested, !nested.isEmpty {
            for key in nested.keys where !allowedKeys.contains(key) {
                return .failure(MKCPConfigError("mkcp-opts 不支持字段「\(key)」；支持："
                    + allowedKeys.sorted().joined(separator: "/")))
            }
        }

        func raw(_ key: String) -> String? {
            if let value = nested?[key] { return value }
            return flat["mkcp-\(key)"]
        }

        func parseUInt(_ key: String, _ text: String) -> Result<UInt32, MKCPConfigError> {
            let trimmed = text.trimmingCharacters(in: .whitespaces)
            guard let value = UInt32(trimmed) else {
                return .failure(MKCPConfigError("mkcp-opts.\(key)=「\(text)」不是无符号整数"))
            }
            return .success(value)
        }

        if let text = raw("mtu") {
            switch parseUInt("mtu", text) {
            case .failure(let error): return .failure(error)
            case .success(let value):
                // 0 = 未设置。mKCP 的 mtu 不含 IP/UDP 头；576..1500 覆盖
                // v2ray 文档的合法区间，超出后单包必然分片或超出以太网 MTU。
                if value != 0 {
                    guard value >= 576, value <= 1500 else {
                        return .failure(MKCPConfigError("mkcp-opts.mtu=\(value) 超出 576...1500"))
                    }
                    options.mtu = Int(value)
                }
            }
        }
        if let text = raw("tti") {
            switch parseUInt("tti", text) {
            case .failure(let error): return .failure(error)
            case .success(let value):
                // 0 = 未设置。上限 1000：上游用 `1000 / tti` 算窗口，tti > 1000
                // 时该除法为 0（Go 会 panic），这里直接拒绝。
                if value != 0 {
                    guard value <= 1000 else {
                        return .failure(MKCPConfigError("mkcp-opts.tti=\(value) 超出 1...1000 毫秒"))
                    }
                    options.tti = Int(value)
                }
            }
        }
        if let text = raw("uplink-capacity") {
            switch parseUInt("uplink-capacity", text) {
            case .failure(let error): return .failure(error)
            case .success(let value):
                if value != 0 { options.uplinkCapacity = Int(value) }
            }
        }
        if let text = raw("downlink-capacity") {
            switch parseUInt("downlink-capacity", text) {
            case .failure(let error): return .failure(error)
            case .success(let value):
                if value != 0 { options.downlinkCapacity = Int(value) }
            }
        }
        if let text = raw("write-buffer") {
            switch parseUInt("write-buffer", text) {
            case .failure(let error): return .failure(error)
            case .success(let value):
                if value != 0 {
                    guard Int(value) >= options.mtu else {
                        return .failure(MKCPConfigError("mkcp-opts.write-buffer=\(value) 小于 mtu，"
                            + "发送窗口会永远凑不出一个段"))
                    }
                    options.writeBuffer = Int(value)
                }
            }
        }
        if let text = raw("read-buffer") {
            switch parseUInt("read-buffer", text) {
            case .failure(let error): return .failure(error)
            case .success(let value):
                if value != 0 { options.readBuffer = Int(value) }
            }
        }
        if let text = raw("congestion") {
            switch parseBool(text) {
            case .failure(let error):
                return .failure(MKCPConfigError("mkcp-opts.congestion=「\(text)」不是布尔值"))
            case .success(let value): options.congestion = value
            }
        }
        if let text = raw("seed") { options.seed = text }
        if let text = raw("header") {
            switch MKCPHeaderMode.parse(text) {
            case .failure(let error): return .failure(error)
            case .success(let mode): options.header = mode
            }
        }
        return .success(options)
    }

    private static func parseBool(_ text: String) -> Result<Bool, MKCPConfigError> {
        switch text.trimmingCharacters(in: .whitespaces).lowercased() {
        case "", "false", "0", "no", "off": return .success(false)
        case "true", "1", "yes", "on": return .success(true)
        default: return .failure(MKCPConfigError("mkcp-opts.congestion=「\(text)」不是布尔值"))
        }
    }
}

/// header 伪装（mihomo `transport/mkcp/header.go` 里对应类型）。
///
/// 服务端只会按类型大小剥掉前缀，不校验内容；这里仍按上游逐字节生成，
/// 避免被中间设备按固定模式识别。
enum MKCPHeaderMode: String, Sendable, Equatable {
    case none
    case srtp

    var size: Int {
        switch self {
        case .none: return 0
        case .srtp: return 4
        }
    }

    static func parse(_ text: String) -> Result<MKCPHeaderMode, MKCPConfigError> {
        switch text.trimmingCharacters(in: .whitespaces).lowercased() {
        case "", "none", "noop": return .success(.none)
        case "srtp": return .success(.srtp)
        case "utp", "wechat-video", "wechat", "dtls", "wireguard":
            return .failure(MKCPConfigError("mkcp-opts.header=「\(text)」未实现；原生实现支持 "
                + MKCP.supportedHeaders.joined(separator: "/")))
        default:
            return .failure(MKCPConfigError("mkcp-opts.header=「\(text)」不是已知类型；mKCP 的合法取值是 "
                + "none/srtp/utp/wechat-video/dtls/wireguard（本实现只支持 none/srtp）"))
        }
    }
}

// MARK: - seed 混淆

/// seed 混淆：空 seed 用「FNV-1a 校验 + XOR 链」，非空 seed 用 AES-128-GCM。
///
/// 对齐 mihomo `transport/mkcp/auth.go` / `config.go` 的 `security()`：
/// 空 seed 的 `simpleAuthenticator` 是 6 字节头（u32 FNV-1a 校验 + u16 长度）
/// 后接明文，再从第 4 字节起做前向 XOR 链；GCM 的 key 是 SHA256(seed) 前
/// 16 字节，每个 UDP 包随机 12 字节 nonce 前置。
struct MKCPSecurity: @unchecked Sendable {
    private enum Backend {
        case simple
        case aesGCM(SymmetricKey)
    }

    private let backend: Backend

    static func overhead(seed: String) -> Int {
        seed.isEmpty ? 6 : 12 + 16
    }

    init(seed: String) {
        if seed.isEmpty {
            backend = .simple
        } else {
            let digest = SHA256.hash(data: Data(seed.utf8))
            backend = .aesGCM(SymmetricKey(data: Data(digest.prefix(16))))
        }
    }

    var overhead: Int {
        switch backend {
        case .simple: return 6
        case .aesGCM: return 12 + 16
        }
    }

    func seal(_ plaintext: Data) throws -> Data {
        switch backend {
        case .simple:
            return MKCPSecurity.simpleSeal(plaintext)
        case .aesGCM(let key):
            let sealed = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce())
            guard let combined = sealed.combined else {
                throw MKCPError.security("AES-GCM combined 生成失败")
            }
            return combined
        }
    }

    func open(_ ciphertext: Data) throws -> Data {
        switch backend {
        case .simple:
            guard let plain = MKCPSecurity.simpleOpen(ciphertext) else {
                throw MKCPError.security("seed 混淆校验失败（空 seed 的 FNV-1a 不匹配）")
            }
            return plain
        case .aesGCM(let key):
            guard ciphertext.count >= 12 + 16 else {
                throw MKCPError.security("seed 混淆包过短：\(ciphertext.count) 字节")
            }
            do {
                let box = try AES.GCM.SealedBox(combined: ciphertext)
                return try AES.GCM.open(box, using: key)
            } catch {
                throw MKCPError.security("seed 混淆认证失败（seed 不匹配或包被篡改）")
            }
        }
    }

    /// FNV-1a 32（Go `hash/fnv` 的 New32a）。
    static func fnv1a32(_ bytes: ArraySlice<UInt8>) -> UInt32 {
        bytes.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else { return 0x811c_9dc5 }
            return fnv1a32Raw(base, count: buf.count)
        }
    }

    @inline(__always)
    private static func fnv1a32Raw(_ base: UnsafePointer<UInt8>, count: Int) -> UInt32 {
        var hash: UInt32 = 0x811c_9dc5
        for i in 0..<count {
            hash ^= UInt32(base[i])
            hash = hash &* 0x0100_0193
        }
        return hash
    }

    /// 空 seed 的封印：`u32 FNV1a(len|plain) | u16 len | plain`，然后把从第
    /// 4 字节开始的内容整体做前向 XOR 链（`x[i] ^= x[i-4]`）。单次分配原地完成。
    static func simpleSeal(_ plaintext: Data) -> Data {
        let plainCount = plaintext.count
        let total = 6 + plainCount
        var out = Data(count: total)
        out.withUnsafeMutableBytes { rawOut in
            guard let dst = rawOut.bindMemory(to: UInt8.self).baseAddress else { return }
            dst[4] = UInt8(truncatingIfNeeded: plainCount >> 8)
            dst[5] = UInt8(truncatingIfNeeded: plainCount)
            if plainCount > 0 {
                plaintext.withUnsafeBytes { rawIn in
                    if let src = rawIn.baseAddress {
                        memcpy(dst.advanced(by: 6), src, plainCount)
                    }
                }
            }
            let hash = fnv1a32Raw(dst.advanced(by: 4), count: 2 + plainCount)
            dst[0] = UInt8(truncatingIfNeeded: hash >> 24)
            dst[1] = UInt8(truncatingIfNeeded: hash >> 16)
            dst[2] = UInt8(truncatingIfNeeded: hash >> 8)
            dst[3] = UInt8(truncatingIfNeeded: hash)
            for i in 4..<total {
                dst[i] ^= dst[i - 4]
            }
        }
        return out
    }

    /// 空 seed 的解封：利用 `plain[i] = ct[i] ^ ct[i-4]` 单趟前向解封并同步校验 FNV-1a 与长度。
    static func simpleOpen(_ ciphertext: Data) -> Data? {
        let total = ciphertext.count
        guard total >= 6 else { return nil }
        let plainLen = total - 6
        var out = Data(count: plainLen)
        let ok: Bool = ciphertext.withUnsafeBytes { rawIn in
            guard let src = rawIn.bindMemory(to: UInt8.self).baseAddress else { return false }
            let expectedHash = (UInt32(src[0]) << 24) | (UInt32(src[1]) << 16)
                | (UInt32(src[2]) << 8) | UInt32(src[3])
            let b4 = src[4] ^ src[0]
            let b5 = src[5] ^ src[1]
            let length = (Int(b4) << 8) | Int(b5)
            guard length == plainLen else { return false }
            var hash: UInt32 = 0x811c_9dc5
            hash ^= UInt32(b4); hash = hash &* 0x0100_0193
            hash ^= UInt32(b5); hash = hash &* 0x0100_0193
            if plainLen > 0 {
                out.withUnsafeMutableBytes { rawOut in
                    guard let dst = rawOut.bindMemory(to: UInt8.self).baseAddress else { return }
                    for i in 0..<plainLen {
                        let b = src[6 + i] ^ src[2 + i]
                        dst[i] = b
                        hash ^= UInt32(b)
                        hash = hash &* 0x0100_0193
                    }
                }
            }
            return hash == expectedHash
        }
        return ok ? out : nil
    }
}

// MARK: - 段

enum MKCPCommand: UInt8 {
    case ack = 0
    case data = 1
    case terminate = 2
    case ping = 3
}

/// 关闭标记位（Xray `SegmentOptionClose`）。放在 ack/data/ping 的 option 字节。
let mKCPOptionClose: UInt8 = 1

struct MKCPDataSegment {
    static let overhead = 18

    var conv: UInt16 = 0
    var option: UInt8 = 0
    var timestamp: UInt32 = 0
    var number: UInt32 = 0
    var sendingNext: UInt32 = 0
    var payload = Data()

    // 客户端发送窗口内部的记账字段（不上线）。
    var timeout: UInt32 = 0
    var transmit: UInt32 = 0

    func serialize() -> Data {
        let payloadCount = payload.count
        var out = Data(count: Self.overhead + payloadCount)
        out.withUnsafeMutableBytes { rawOut in
            guard let dst = rawOut.bindMemory(to: UInt8.self).baseAddress else { return }
            dst[0] = UInt8(truncatingIfNeeded: conv >> 8)
            dst[1] = UInt8(truncatingIfNeeded: conv)
            dst[2] = MKCPCommand.data.rawValue
            dst[3] = option
            dst[4] = UInt8(truncatingIfNeeded: timestamp >> 24)
            dst[5] = UInt8(truncatingIfNeeded: timestamp >> 16)
            dst[6] = UInt8(truncatingIfNeeded: timestamp >> 8)
            dst[7] = UInt8(truncatingIfNeeded: timestamp)
            dst[8] = UInt8(truncatingIfNeeded: number >> 24)
            dst[9] = UInt8(truncatingIfNeeded: number >> 16)
            dst[10] = UInt8(truncatingIfNeeded: number >> 8)
            dst[11] = UInt8(truncatingIfNeeded: number)
            dst[12] = UInt8(truncatingIfNeeded: sendingNext >> 24)
            dst[13] = UInt8(truncatingIfNeeded: sendingNext >> 16)
            dst[14] = UInt8(truncatingIfNeeded: sendingNext >> 8)
            dst[15] = UInt8(truncatingIfNeeded: sendingNext)
            dst[16] = UInt8(truncatingIfNeeded: payloadCount >> 8)
            dst[17] = UInt8(truncatingIfNeeded: payloadCount)
            if payloadCount > 0 {
                payload.withUnsafeBytes { rawIn in
                    if let src = rawIn.baseAddress {
                        memcpy(dst.advanced(by: 18), src, payloadCount)
                    }
                }
            }
        }
        return out
    }
}

struct MKCPAckSegment {
    var conv: UInt16 = 0
    var option: UInt8 = 0
    var receivingWindow: UInt32 = 0
    var receivingNext: UInt32 = 0
    var timestamp: UInt32 = 0
    var numberList: [UInt32] = []

    func serialize() -> Data {
        var out = Data(capacity: 17 + numberList.count * 4)
        mkcpAppendU16BE(&out, conv)
        out.append(MKCPCommand.ack.rawValue)
        out.append(option)
        mkcpAppendU32BE(&out, receivingWindow)
        mkcpAppendU32BE(&out, receivingNext)
        mkcpAppendU32BE(&out, timestamp)
        out.append(UInt8(numberList.count))
        for number in numberList { mkcpAppendU32BE(&out, number) }
        return out
    }
}

struct MKCPCmdSegment {
    var conv: UInt16 = 0
    var command: MKCPCommand = .ping
    var option: UInt8 = 0
    var sendingNext: UInt32 = 0
    var receivingNext: UInt32 = 0
    var peerRTO: UInt32 = 0

    func serialize() -> Data {
        var out = Data(capacity: 16)
        mkcpAppendU16BE(&out, conv)
        out.append(command.rawValue)
        out.append(option)
        mkcpAppendU32BE(&out, sendingNext)
        mkcpAppendU32BE(&out, receivingNext)
        mkcpAppendU32BE(&out, peerRTO)
        return out
    }
}

enum MKCPSegment {
    case data(MKCPDataSegment)
    case ack(MKCPAckSegment)
    case cmd(MKCPCmdSegment)
}

enum MKCPSegmentCodec {
    /// 解析一个数据报里的全部段（Xray `KCPPacketReader.Read` 允许一次多个段，
    /// 上游客户端每包只发一个段；这里按同样方式循环解析）。
    static func parse(_ bytes: [UInt8]) -> [MKCPSegment] {
        bytes.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else { return [] }
            return parseRaw(base, count: buf.count)
        }
    }

    static func parse(_ data: Data) -> [MKCPSegment] {
        data.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return [] }
            return parseRaw(base, count: raw.count)
        }
    }

    private static func parseRaw(_ base: UnsafePointer<UInt8>, count total: Int) -> [MKCPSegment] {
        var segments: [MKCPSegment] = []
        segments.reserveCapacity(1)
        var cursor = 0
        while total - cursor >= 4 {
            let conv = (UInt16(base[cursor]) << 8) | UInt16(base[cursor + 1])
            let rawCommand = base[cursor + 2]
            let option = base[cursor + 3]
            let body = cursor + 4
            guard let command = MKCPCommand(rawValue: rawCommand) else {
                return segments
            }
            switch command {
            case .data:
                guard total - body >= 14 else { return segments }
                let length = (Int(base[body + 12]) << 8) | Int(base[body + 13])
                guard total - body >= 14 + length else { return segments }
                var segment = MKCPDataSegment()
                segment.conv = conv
                segment.option = option
                segment.timestamp = mkcpReadU32Raw(base, at: body)
                segment.number = mkcpReadU32Raw(base, at: body + 4)
                segment.sendingNext = mkcpReadU32Raw(base, at: body + 8)
                segment.payload = length > 0 ? Data(bytes: base.advanced(by: body + 14), count: length) : Data()
                segments.append(.data(segment))
                cursor = body + 14 + length
            case .ack:
                guard total - body >= 13 else { return segments }
                let count = Int(base[body + 12])
                guard total - body >= 13 + count * 4 else { return segments }
                var segment = MKCPAckSegment()
                segment.conv = conv
                segment.option = option
                segment.receivingWindow = mkcpReadU32Raw(base, at: body)
                segment.receivingNext = mkcpReadU32Raw(base, at: body + 4)
                segment.timestamp = mkcpReadU32Raw(base, at: body + 8)
                segment.numberList.reserveCapacity(count)
                for index in 0..<count {
                    segment.numberList.append(
                        mkcpReadU32Raw(base, at: body + 13 + index * 4))
                }
                segments.append(.ack(segment))
                cursor = body + 13 + count * 4
            case .terminate, .ping:
                guard total - body >= 12 else { return segments }
                var segment = MKCPCmdSegment()
                segment.conv = conv
                segment.command = command
                segment.option = option
                segment.sendingNext = mkcpReadU32Raw(base, at: body)
                segment.receivingNext = mkcpReadU32Raw(base, at: body + 4)
                segment.peerRTO = mkcpReadU32Raw(base, at: body + 8)
                segments.append(.cmd(segment))
                cursor = body + 12
            }
        }
        return segments
    }
}

// MARK: - header 伪装写入

/// header 伪装包头的状态（每包递增的字段必须在一条连接内连续）。
private struct MKCPHeaderWriter {
    let mode: MKCPHeaderMode
    private var sequence: UInt16

    init(mode: MKCPHeaderMode) {
        self.mode = mode
        self.sequence = UInt16.random(in: 0...UInt16.max)
    }

    mutating func serialize() -> Data {
        switch mode {
        case .none:
            return Data()
        case .srtp:
            // mihomo `srtpHeader.serialize`：0xb5e8 + number（先自增再写）。
            sequence &+= 1
            var out = Data(capacity: 4)
            mkcpAppendU16BE(&out, 0xb5e8)
            mkcpAppendU16BE(&out, sequence)
            return out
        }
    }
}

// MARK: - 错误

enum MKCPError: LocalizedError {
    case closed(String)
    case security(String)
    case transport(String)

    var errorDescription: String? {
        switch self {
        case .closed(let message): return message
        case .security(let message): return message
        case .transport(let message): return message
        }
    }
}

// MARK: - 连接（ARQ 状态机 + UDP 收发）

/// 一条 mKCP 连接。所有状态都在 `queue` 上串行访问；对外的回调也在 `queue` 上。
///
/// 客户端状态机与 Xray `kcp.Connection` 一致（mihomo 服务端是同一协议）：
/// - 发送窗口按 `sendingBufferSize` 排队，ACK 的 receivingNext 清窗；
/// - 收包先按 conv 过滤，data 段按 receivingInFlightSize 缓存并回 ACK；
/// - 每 TTI 刷新 ACK / 重传 / ping，30 秒无入站进入关闭流程；
/// - 关闭：本地 Close → option=Close 发完窗口数据 → terminate 段每 TTI 重发
///   8 秒 → 销毁；对端 terminate → 直接对端终止流程。
final class MKCPConnection: @unchecked Sendable {
    private enum State: Int32 {
        case active = 0
        case readyToClose = 1
        case peerClosed = 2
        case terminating = 3
        case peerTerminating = 4
        case terminated = 5
    }

    private struct AckItem {
        var number: UInt32
        var timestamp: UInt32
        var nextFlush: UInt32
    }

    /// 首个入站包的超时：没有握手，只能靠对端 ACK 证明「seed/header 对、
    /// 对端是 mKCP 服务端」。超时到就给上层明确错误（而不是无限等响应）。
    private static let firstInboundTimeoutMs: UInt32 = 8_000
    private static let startTimeout: TimeInterval = 6

    private let options: MKCPOptions
    private let security: MKCPSecurity
    private let server: String
    private let port: UInt16
    private let queue: DispatchQueue
    private let conv: UInt16

    private var udp: ManagedNWConnection?
    private var timer: DispatchSourceTimer?
    private var startTimer: DispatchSourceTimer?
    private var started = false
    private var udpReady = false
    private var finished = false
    private var startCompletion: ((Error?) -> Void)?
    private var headerWriter: MKCPHeaderWriter
    private var pendingDatagrams: [Data] = []

    private let createdMs: UInt32 = MKCPConnection.nowMs()

    // 对端可观察状态
    var onPayload: ((Data) -> Void)?
    var onFailure: ((Error) -> Void)?
    var onWritable: (() -> Void)?

    // 状态机
    private var state: State = .active
    private var stateBegin: UInt32 = 0
    private var lastIncoming: UInt32 = 0
    private var lastPing: UInt32 = 0

    // RTT（Xray RoundTripInfo）
    private var rto: UInt32 = 100
    private var srtt: UInt32 = 0
    private var rttVariation: UInt32 = 0
    private var minRTT: UInt32
    private var rtoUpdated: UInt32 = 0

    // 接收侧
    private var receiveCache: [UInt32: Data] = [:]
    private var receiveNext: UInt32 = 0
    private var ackList: [AckItem] = []
    private var ackDirty = false

    // 发送侧
    private var sendWindow: [MKCPDataSegment] = []
    private var sendNext: UInt32 = 0
    private var firstUnacked: UInt32 = 0
    private var remoteReceiveNext: UInt32 = 32
    private var totalInFlightSize: UInt32 = 0
    private var controlWindow: UInt32 = 0
    private var firstUnackedUpdated = false

    // 首包存活探测
    private var firstDataSentAt: UInt32 = 0
    private var receivedAnyInbound = false

    init(server: String, port: UInt16, options: MKCPOptions, queue: DispatchQueue) {
        self.server = server
        self.port = port
        self.options = options
        self.security = MKCPSecurity(seed: options.seed)
        self.queue = queue
        self.minRTT = UInt32(options.tti)
        self.controlWindow = UInt32(options.sendingInFlightSize)
        self.headerWriter = MKCPHeaderWriter(mode: options.header)
        var conv = UInt16.random(in: 0...UInt16.max)
        if conv == 0 { conv = 1 }
        self.conv = conv
    }

    private static func nowMs() -> UInt32 {
        UInt32(truncatingIfNeeded: DispatchTime.now().uptimeNanoseconds / 1_000_000)
    }

    /// 连接建立（UDP socket ready）后回调；之后才能安全写数据。
    func start(completion: @escaping (Error?) -> Void) {
        queue.async { [self] in
            guard !started else { return }
            started = true
            startCompletion = completion
            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                finishStart(.failure(DialerError.badConfig("mKCP 端口非法：\(port)")))
                return
            }
            let connection = ManagedNWConnection(host: NWEndpoint.Host(server),
                                                 port: nwPort, using: .udp)
            udp = connection
            connection.stateUpdateHandler = { [weak self, weak connection] newState in
                guard let self, connection != nil else { return }
                switch newState {
                case .ready:
                    self.activate()
                case .failed(let error):
                    self.fail(MKCPError.transport("mKCP UDP 连接失败：\(error)"))
                case .cancelled:
                    if !self.finished {
                        self.fail(MKCPError.transport("mKCP UDP 连接被取消"))
                    }
                default:
                    break
                }
            }
            connection.start(queue: queue)

            let timeout = DispatchSource.makeTimerSource(queue: queue)
            timeout.schedule(deadline: .now() + Self.startTimeout)
            timeout.setEventHandler { [weak self] in
                guard let self, !self.udpReady, !self.finished else { return }
                self.fail(MKCPError.transport(
                    "mKCP UDP 连接在 \(Int(Self.startTimeout)) 秒内未就绪（\(self.server):\(self.port)）"))
            }
            timeout.resume()
            startTimer = timeout
        }
    }

    private func activate() {
        guard !udpReady, !finished else { return }
        udpReady = true
        startTimer?.cancel()
        startTimer = nil
        finishStart(.success(()))

        let source = DispatchSource.makeTimerSource(queue: queue)
        source.schedule(deadline: .now(), repeating: .milliseconds(options.tti),
                        leeway: .milliseconds(1))
        source.setEventHandler { [weak self] in self?.flush() }
        source.resume()
        timer = source

        let backlog = pendingDatagrams
        pendingDatagrams.removeAll()
        for datagram in backlog { sendNow(datagram) }
        receiveLoop()
    }

    private func finishStart(_ result: Result<Void, Error>) {
        guard let callback = startCompletion else { return }
        startCompletion = nil
        switch result {
        case .success: callback(nil)
        case .failure(let error): callback(error)
        }
    }

    // MARK: - UDP 收发

    private func receiveLoop() {
        guard let udp, !finished else { return }
        udp.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if self.finished { return }
            if let error {
                self.fail(MKCPError.transport("mKCP 收包失败：\(error)"))
                return
            }
            if let data, !data.isEmpty {
                self.handleDatagram(data)
            }
            self.receiveLoop()
        }
    }

    private func sendDatagram(_ segmentBytes: Data) {
        guard !finished else { return }
        let sealed: Data
        do {
            sealed = try security.seal(segmentBytes)
        } catch {
            fail(MKCPError.security("mKCP 发包混淆失败：\(error.localizedDescription)"))
            return
        }
        let packet: Data
        if headerWriter.mode == .none {
            packet = sealed
        } else {
            var combined = Data(capacity: headerWriter.mode.size + sealed.count)
            combined.append(headerWriter.serialize())
            combined.append(sealed)
            packet = combined
        }
        guard udpReady else {
            pendingDatagrams.append(packet)
            return
        }
        sendNow(packet)
    }

    private func sendNow(_ datagram: Data) {
        guard let udp, !finished else { return }
        udp.send(content: datagram, completion: .contentProcessed { [weak self] error in
            guard let self, let error else { return }
            self.queue.async {
                self.fail(MKCPError.transport("mKCP 发包失败：\(error)"))
            }
        })
    }

    private func handleDatagram(_ datagram: Data) {
        guard !finished else { return }
        let headerSize = options.header.size
        guard datagram.count > headerSize else { return }
        let body = headerSize > 0
            ? datagram[(datagram.startIndex + headerSize)...]
            : datagram
        guard let plain = try? security.open(body) else { return }
        let segments = MKCPSegmentCodec.parse(plain)
        guard !segments.isEmpty else { return }
        input(segments)
    }

    // MARK: - 对外写

    /// 把一段明文排进发送窗口。返回 false 表示窗口满（调用方稍后重试；
    /// `onWritable` 会在窗口腾出时回调）。数据必须按调用顺序发送。
    func push(_ data: Data, flushNow: Bool = true) -> Bool {
        guard state == .active else { return false }
        guard sendWindow.count <= options.sendingBufferSize else { return false }
        guard !data.isEmpty else { return true }
        var segment = MKCPDataSegment()
        segment.conv = conv
        segment.number = sendNext
        segment.payload = data
        sendNext &+= 1
        sendWindow.append(segment)
        firstUnackedUpdated = true
        if flushNow { flush() }
        return true
    }

    func flushNow() {
        flush()
    }

    var isClosed: Bool {
        state != .active || finished
    }

    /// 关闭写侧：进入 ReadyToClose，把剩余数据带着 Close 标记发完，
    /// 之后按状态机发 terminate。读侧仍可取出已缓存的数据。
    func closeWrite() {
        guard state == .active else { return }
        setState(.readyToClose)
        flush()
    }

    /// 立刻销毁（cancel 路径）：不再走协议关闭握手，直接关 socket。
    func cancel() {
        guard !finished else { return }
        finished = true
        timer?.cancel()
        timer = nil
        startTimer?.cancel()
        startTimer = nil
        udp?.close()
        udp = nil
        state = .terminated
        signalRead()
        signalWrite()
        finishStart(.success(()))
    }

    // MARK: - 输入

    private func input(_ segments: [MKCPSegment]) {
        guard !finished else { return }
        let current = elapsed()
        lastIncoming = current
        receivedAnyInbound = true

        var terminateNow = false
        for segment in segments {
            switch segment {
            case .data(let seg):
                guard seg.conv == conv else { continue }
                handleOption(seg.option)
                processSendingNext(seg.sendingNext)
                let index = seg.number &- receiveNext
                if index < UInt32(options.receivingInFlightSize) {
                    if let existingIdx = ackList.firstIndex(where: { $0.number == seg.number }) {
                        ackList[existingIdx].timestamp = seg.timestamp
                        ackList[existingIdx].nextFlush = 0
                    } else if ackList.count < max(options.receivingInFlightSize, 256) {
                        ackList.append(AckItem(number: seg.number,
                                               timestamp: seg.timestamp, nextFlush: 0))
                    }
                    ackDirty = true
                    if receiveCache[seg.number] == nil {
                        receiveCache[seg.number] = seg.payload
                    }
                }
                deliver()
            case .ack(let seg):
                guard seg.conv == conv else { continue }
                handleOption(seg.option)
                if seg.receivingWindow > remoteReceiveNext {
                    remoteReceiveNext = seg.receivingWindow
                }
                processReceivingNext(seg.receivingNext)
                if !seg.numberList.isEmpty {
                    var maxAck: UInt32 = 0
                    var maxAckRemoved = false
                    for number in seg.numberList {
                        let removed = processAck(number)
                        if maxAck < number {
                            maxAck = number
                            maxAckRemoved = removed
                        }
                    }
                    if maxAckRemoved {
                        handleFastAck(maxAck)
                        if current &- seg.timestamp < 10_000 {
                            updateRTT(current &- seg.timestamp, current: current)
                        }
                    }
                }
            case .cmd(let seg):
                guard seg.conv == conv else { continue }
                handleOption(seg.option)
                if seg.command == .terminate {
                    switch state {
                    case .active, .peerClosed:
                        setState(.peerTerminating)
                    case .readyToClose:
                        setState(.terminating)
                    case .terminating:
                        setState(.terminated)
                        terminateNow = true
                    default:
                        break
                    }
                }
                if seg.option == mKCPOptionClose || seg.command == .terminate {
                    signalRead()
                    signalWrite()
                }
                processReceivingNext(seg.receivingNext)
                processSendingNext(seg.sendingNext)
                updatePeerRTO(seg.peerRTO, current: current)
            }
        }
        if terminateNow {
            terminate()
        } else {
            flush()
        }
    }

    private func handleOption(_ option: UInt8) {
        guard option & mKCPOptionClose == mKCPOptionClose else { return }
        switch state {
        case .readyToClose: setState(.terminating)
        case .active: setState(.peerClosed)
        default: break
        }
    }

    private func deliver() {
        while let payload = receiveCache[receiveNext] {
            receiveCache.removeValue(forKey: receiveNext)
            receiveNext &+= 1
            onPayload?(payload)
        }
    }

    // MARK: - 窗口

    private func processSendingNext(_ next: UInt32) {
        guard !ackList.isEmpty else { return }
        var kept: [AckItem] = []
        kept.reserveCapacity(ackList.count)
        var changed = false
        for item in ackList {
            if item.number >= next {
                kept.append(item)
            } else {
                changed = true
            }
        }
        ackList = kept
        if changed { ackDirty = true }
    }

    private func processReceivingNext(_ next: UInt32) {
        var changed = false
        var kept: [MKCPDataSegment] = []
        kept.reserveCapacity(sendWindow.count)
        for segment in sendWindow {
            if segment.number < next {
                changed = true
                continue
            }
            kept.append(segment)
        }
        sendWindow = kept
        findFirstUnacked()
        if changed { signalWrite() }
    }

    private func processAck(_ number: UInt32) -> Bool {
        // number < firstUnacked || number >= sendNext
        if number &- firstUnacked > 0x7fff_ffff || number &- sendNext < 0x7fff_ffff {
            return false
        }
        guard let index = sendWindow.firstIndex(where: { $0.number == number }) else {
            return false
        }
        if totalInFlightSize > 0 { totalInFlightSize -= 1 }
        sendWindow.remove(at: index)
        findFirstUnacked()
        signalWrite()
        return true
    }

    private func handleFastAck(_ number: UInt32) {
        guard !sendWindow.isEmpty else { return }
        let reduction = rto / 3
        guard reduction > 0 else { return }
        for index in sendWindow.indices {
            let segmentNumber = sendWindow[index].number
            if number == segmentNumber || number &- segmentNumber > 0x7fff_ffff {
                return
            }
            if sendWindow[index].transmit > 0, sendWindow[index].timeout > reduction {
                sendWindow[index].timeout -= reduction
            }
        }
    }

    private func findFirstUnacked() {
        let first = firstUnacked
        if let head = sendWindow.first {
            firstUnacked = head.number
        } else {
            firstUnacked = sendNext
        }
        if first != firstUnacked { firstUnackedUpdated = true }
    }

    // MARK: - 刷新

    private func flush() {
        guard !finished else { return }
        let current = elapsed()

        if state == .active && current &- lastIncoming >= 30_000 {
            closeWrite()
        }
        if state == .readyToClose && sendWindow.isEmpty {
            setState(.terminating)
        }
        if state == .terminating {
            sendPing(current: current, command: .terminate)
            if current &- stateBegin > 8_000 {
                setState(.terminated)
                terminate()
            }
            return
        }
        if state == .peerTerminating && current &- stateBegin > 4_000 {
            setState(.terminating)
        }
        if state == .readyToClose && current &- stateBegin > 15_000 {
            setState(.terminating)
        }

        flushAcks(current: current)
        flushSend(current: current)

        if firstDataSentAt != 0, !receivedAnyInbound,
           current &- firstDataSentAt > Self.firstInboundTimeoutMs {
            fail(MKCPError.transport(
                "mKCP 对端无响应：已发送首个数据段但 \(Self.firstInboundTimeoutMs / 1000) 秒内"
                    + "没有任何入站包（seed/header 不匹配，或 \(server):\(port) 不是 mKCP 服务端）"))
            return
        }

        if current &- lastPing >= 3_000 {
            sendPing(current: current, command: .ping)
        }
    }

    private func flushAcks(current: UInt32) {
        guard !ackList.isEmpty else { return }
        var candidates: [UInt32] = []
        candidates.reserveCapacity(128)

        var ack = newAckSegment()
        var index = 0
        while index < ackList.count {
            var item = ackList[index]
            if item.nextFlush > current {
                if candidates.count < 128 { candidates.append(item.number) }
                index += 1
                continue
            }
            ack.numberList.append(item.number)
            if item.timestamp &- ack.timestamp < 0x7fff_ffff {
                ack.timestamp = item.timestamp
            }
            var timeout = rto / 2
            if timeout < 20 { timeout = 20 }
            item.nextFlush = current &+ timeout
            ackList[index] = item

            if ack.numberList.count == 128 {
                sendSegment(.ack(ack))
                ack = newAckSegment()
                ackDirty = false
            }
            index += 1
        }
        if ackDirty || !ack.numberList.isEmpty {
            for number in candidates {
                if ack.numberList.count == 128 { break }
                ack.numberList.append(number)
            }
            sendSegment(.ack(ack))
            ackDirty = false
        }
    }

    private func flushSend(current: UInt32) {
        guard !sendWindow.isEmpty else {
            if firstUnackedUpdated {
                firstUnackedUpdated = false
                sendPing(current: current, command: .ping)
            }
            return
        }

        var cwnd = UInt32(options.sendingInFlightSize)
        let remoteWindow = remoteReceiveNext &- firstUnacked
        if cwnd > remoteWindow { cwnd = remoteWindow }
        if options.congestion, cwnd > controlWindow { cwnd = controlWindow }
        cwnd &*= 20

        var lost: UInt32 = 0
        var inFlight: UInt32 = 0
        var index = 0
        while index < sendWindow.count {
            var segment = sendWindow[index]
            if current &- segment.timeout >= 0x7fff_ffff {
                index += 1
                continue
            }
            if segment.transmit == 0 {
                totalInFlightSize &+= 1
            } else {
                lost &+= 1
            }
            segment.conv = conv
            segment.timestamp = current
            segment.sendingNext = firstUnacked
            segment.option = state == .readyToClose ? mKCPOptionClose : 0
            segment.transmit &+= 1
            var timeout = rto
            if timeout < UInt32(options.tti) { timeout = UInt32(options.tti) }
            segment.timeout = current &+ timeout
            sendWindow[index] = segment
            sendSegment(.data(segment))
            if firstDataSentAt == 0 { firstDataSentAt = current }
            inFlight &+= 1
            index += 1
            if inFlight >= cwnd { break }
        }

        if options.congestion, inFlight > 0, totalInFlightSize != 0 {
            let rate = lost &* 100 / totalInFlightSize
            onPacketLoss(rate)
        }
        firstUnackedUpdated = false
    }

    private func newAckSegment() -> MKCPAckSegment {
        var ack = MKCPAckSegment()
        ack.conv = conv
        ack.receivingNext = receiveNext
        ack.receivingWindow = receiveNext &+ UInt32(options.receivingInFlightSize)
        if state == .readyToClose { ack.option = mKCPOptionClose }
        return ack
    }

    private func sendPing(current: UInt32, command: MKCPCommand) {
        var segment = MKCPCmdSegment()
        segment.conv = conv
        segment.command = command
        segment.receivingNext = receiveNext
        segment.sendingNext = firstUnacked
        segment.peerRTO = rto
        if state == .readyToClose { segment.option = mKCPOptionClose }
        lastPing = current
        sendSegment(.cmd(segment))
    }

    private func sendSegment(_ segment: MKCPSegment) {
        switch segment {
        case .data(let data):
            sendDatagram(data.serialize())
        case .ack(let ack):
            sendDatagram(ack.serialize())
        case .cmd(let cmd):
            sendDatagram(cmd.serialize())
        }
    }

    // MARK: - RTT / 拥塞

    private func updateRTT(_ rtt: UInt32, current: UInt32) {
        guard rtt <= 0x7fff_ffff else { return }
        if srtt == 0 {
            srtt = rtt
            rttVariation = rtt / 2
        } else {
            var delta = rtt &- srtt
            if srtt > rtt { delta = srtt &- rtt }
            rttVariation = (3 &* rttVariation &+ delta) / 4
            srtt = (7 &* srtt &+ rtt) / 8
            if srtt < minRTT { srtt = minRTT }
        }
        var value: UInt32
        if minRTT < 4 &* rttVariation {
            value = srtt &+ 4 &* rttVariation
        } else {
            value = srtt &+ rttVariation
        }
        if value > 10_000 { value = 10_000 }
        rto = value &* 5 / 4
        rtoUpdated = current
    }

    private func updatePeerRTO(_ peerRTO: UInt32, current: UInt32) {
        guard peerRTO != 0, current &- rtoUpdated >= 3_000 else { return }
        rtoUpdated = current
        rto = peerRTO
    }

    private func onPacketLoss(_ lossRate: UInt32) {
        guard rto != 0 else { return }
        if lossRate >= 15 {
            controlWindow = 3 &* controlWindow / 4
        } else if lossRate <= 5 {
            controlWindow = controlWindow &+ controlWindow / 4
        }
        if controlWindow < 16 { controlWindow = 16 }
        let maximum = 2 &* UInt32(options.sendingInFlightSize)
        if controlWindow > maximum { controlWindow = maximum }
    }

    // MARK: - 状态 / 失败

    private func setState(_ newState: State) {
        guard state != newState else { return }
        state = newState
        stateBegin = elapsed()
        switch newState {
        case .readyToClose:
            signalRead()
            signalWrite()
        case .peerClosed:
            sendWindow.removeAll()
            signalWrite()
        case .terminating:
            sendWindow.removeAll()
            signalRead()
            signalWrite()
        case .peerTerminating:
            sendWindow.removeAll()
            signalRead()
            signalWrite()
        case .terminated:
            sendWindow.removeAll()
            signalRead()
            signalWrite()
        case .active:
            break
        }
    }

    private func terminate() {
        guard !finished else { return }
        finished = true
        timer?.cancel()
        timer = nil
        startTimer?.cancel()
        startTimer = nil
        udp?.close()
        udp = nil
        state = .terminated
        signalRead()
        signalWrite()
    }

    private func fail(_ error: Error) {
        guard !finished else { return }
        finished = true
        timer?.cancel()
        timer = nil
        startTimer?.cancel()
        startTimer = nil
        udp?.close()
        udp = nil
        state = .terminated
        finishStart(.failure(error))
        onFailure?(error)
        signalRead()
        signalWrite()
    }

    /// 读侧状态变化（对端 terminate / 本地 close / 失败）：让 MKCPStream
    /// 把等待中的 receive 以 EOF 或错误收尾，而不是永远挂着。
    private func signalRead() {
        onReadStateChanged?()
    }

    private func signalWrite() {
        onWritable?()
    }

    var onReadStateChanged: (() -> Void)?

    var readFinished: Bool {
        state == .readyToClose || state == .terminating || state == .terminated
    }

    private func elapsed() -> UInt32 {
        MKCPConnection.nowMs() &- createdMs
    }
}

// MARK: - ProxyStream 封装

/// 把一条 mKCP 连接暴露成 `ProxyStream`（字节流 + 半关闭）。
///
/// mKCP 本身没有独立连接握手，所以 `start` 在 UDP socket ready 时就完成；
/// VMess/VLESS 请求头随即写入。对端无响应由连接的 8 秒首包超时给出明确错误。
final class MKCPStream: ProxyStream, @unchecked Sendable {
    private static let compactThreshold = 65_536

    private struct PendingWrite {
        var data: Data
        var offset: Int
        var completion: (Error?) -> Void
    }

    private let connection: MKCPConnection
    private let options: MKCPOptions
    private let queue: DispatchQueue

    private var inbound = Data()
    private var inboundOffset: Int = 0
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var pendingWrites: [PendingWrite] = []
    private var pendingWritesHead: Int = 0
    private var failure: Error?
    private var closed = false
    private var sendClosed = false
    /// finishSend 时若还有没进发送窗口的数据，等它们推进去再发 Close。
    private var finishRequested = false

    var onFailure: ((Error) -> Void)?

    init(connection: MKCPConnection, options: MKCPOptions, queue: DispatchQueue) {
        self.connection = connection
        self.options = options
        self.queue = queue
    }

    // MARK: 连接回调（连接保证在 queue 上调用）

    fileprivate func ingest(_ payload: Data) {
        guard !payload.isEmpty else {
            deliverReceive()
            return
        }
        if inboundOffset == inbound.count,
           let completion = pendingReceive,
           pendingMaximum >= payload.count {
            pendingReceive = nil
            pendingMaximum = 0
            completion(payload, false, nil)
            return
        }
        if inboundOffset == inbound.count {
            inbound = payload
            inboundOffset = 0
        } else {
            inbound.append(payload)
        }
        deliverReceive()
    }

    fileprivate func connectionReadStateChanged() {
        deliverReceive()
    }

    fileprivate func connectionFailed(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pendingMaximum = 0
        let writes = Array(pendingWrites[pendingWritesHead...])
        pendingWrites.removeAll()
        pendingWritesHead = 0
        for write in writes { write.completion(error) }
        pending?(nil, false, error)
        onFailure?(error)
    }

    fileprivate func pumpWrites() {
        guard failure == nil, !closed else { return }
        if connection.isClosed {
            let error = DialerError.transport("mKCP 连接已关闭")
            let writes = Array(pendingWrites[pendingWritesHead...])
            pendingWrites.removeAll()
            pendingWritesHead = 0
            for write in writes { write.completion(error) }
            return
        }
        var pushedAny = false
        while pendingWritesHead < pendingWrites.count {
            var write = pendingWrites[pendingWritesHead]
            let available = write.data.count - write.offset
            let count = min(options.mss, available)
            let start = write.data.startIndex + write.offset
            let chunk = (write.offset == 0 && count == write.data.count)
                ? write.data
                : write.data.subdata(in: start..<(start + count))
            guard connection.push(chunk, flushNow: false) else { break }
            pushedAny = true
            write.offset += count
            if write.offset == write.data.count {
                pendingWritesHead += 1
                if pendingWritesHead == pendingWrites.count {
                    pendingWrites.removeAll(keepingCapacity: true)
                    pendingWritesHead = 0
                } else if pendingWritesHead >= 64 && pendingWritesHead * 2 >= pendingWrites.count {
                    pendingWrites.removeFirst(pendingWritesHead)
                    pendingWritesHead = 0
                }
                write.completion(nil)
            } else {
                pendingWrites[pendingWritesHead] = write
            }
        }
        if pushedAny {
            connection.flushNow()
        }
        if finishRequested, pendingWritesHead == pendingWrites.count {
            finishRequested = false
            sendClosed = true
        }
    }

    // MARK: ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard !data.isEmpty else {
            completion(nil)
            return
        }
        queue.async { [self] in
            if let failure {
                completion(failure)
                return
            }
            if closed || sendClosed || connection.isClosed {
                completion(DialerError.transport("mKCP 流已关闭"))
                return
            }
            pendingWrites.append(PendingWrite(data: data, offset: 0,
                                              completion: completion))
            pumpWrites()
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        queue.async { [self] in
            if let failure {
                completion(nil, false, failure)
                return
            }
            let available = inbound.count - inboundOffset
            if available > 0 {
                let count = min(max(1, maximumLength), available)
                let chunk = takeInbound(count: count, available: available)
                completion(chunk, false, nil)
                return
            }
            if closed || connection.readFinished {
                completion(nil, true, nil)
                return
            }
            pendingReceive = completion
            pendingMaximum = maximumLength
            deliverReceive()
        }
    }

    /// 半关闭写侧：mKCP 无独立半关闭帧（Close 会拆除整条双向连接），因此不发
    /// closeWrite 也不提前让 receive 返回 EOF，只停止接受后续 send。
    func finishSend() {
        queue.async { [self] in
            guard !sendClosed, !closed else { return }
            if pendingWritesHead == pendingWrites.count {
                sendClosed = true
            } else {
                finishRequested = true
                pumpWrites()
            }
        }
    }

    func cancel() {
        queue.async { [self] in
            guard !closed else { return }
            closed = true
            let error = DialerError.transport("mKCP 流已取消")
            let pending = pendingReceive
            pendingReceive = nil
            pendingMaximum = 0
            let writes = Array(pendingWrites[pendingWritesHead...])
            pendingWrites.removeAll()
            pendingWritesHead = 0
            connection.cancel()
            for write in writes { write.completion(error) }
            pending?(nil, false, error)
        }
    }

    private func takeInbound(count: Int, available: Int) -> Data {
        if inboundOffset == 0 && count == available {
            let chunk = inbound
            inbound.removeAll(keepingCapacity: true)
            inboundOffset = 0
            return chunk
        }
        let start = inbound.startIndex + inboundOffset
        let chunk = inbound.subdata(in: start..<(start + count))
        inboundOffset += count
        if inboundOffset == inbound.count {
            inbound.removeAll(keepingCapacity: true)
            inboundOffset = 0
        } else if inboundOffset >= Self.compactThreshold && inboundOffset * 2 >= inbound.count {
            inbound.removeFirst(inboundOffset)
            inboundOffset = 0
        }
        return chunk
    }

    private func deliverReceive() {
        guard let completion = pendingReceive else { return }
        let available = inbound.count - inboundOffset
        if available > 0 {
            let count = min(max(1, pendingMaximum), available)
            let chunk = takeInbound(count: count, available: available)
            pendingReceive = nil
            pendingMaximum = 0
            completion(chunk, false, nil)
            return
        }
        if failure != nil || closed || connection.readFinished {
            pendingReceive = nil
            pendingMaximum = 0
            completion(nil, true, failure)
        }
    }
}

// MARK: - 字节序工具

@inline(__always)
func mkcpAppendU16BE(_ data: inout Data, _ value: UInt16) {
    data.append(UInt8(truncatingIfNeeded: value >> 8))
    data.append(UInt8(truncatingIfNeeded: value))
}

@inline(__always)
func mkcpAppendU32BE(_ data: inout Data, _ value: UInt32) {
    data.append(UInt8(truncatingIfNeeded: value >> 24))
    data.append(UInt8(truncatingIfNeeded: value >> 16))
    data.append(UInt8(truncatingIfNeeded: value >> 8))
    data.append(UInt8(truncatingIfNeeded: value))
}

@inline(__always)
func mkcpReadU16BE(_ bytes: [UInt8], at index: Int) -> UInt16 {
    (UInt16(bytes[index]) << 8) | UInt16(bytes[index + 1])
}

@inline(__always)
func mkcpReadU32BE(_ bytes: [UInt8], at index: Int) -> UInt32 {
    (UInt32(bytes[index]) << 24) | (UInt32(bytes[index + 1]) << 16)
        | (UInt32(bytes[index + 2]) << 8) | UInt32(bytes[index + 3])
}

@inline(__always)
private func mkcpReadU32Raw(_ base: UnsafePointer<UInt8>, at index: Int) -> UInt32 {
    (UInt32(base[index]) << 24) | (UInt32(base[index + 1]) << 16)
        | (UInt32(base[index + 2]) << 8) | UInt32(base[index + 3])
}
