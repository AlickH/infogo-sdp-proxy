import Foundation

/// WireGuard 扩展报文编解码器（兼容 AmneziaWG v3 参数规范）。
struct WGAmneziaConfig: Sendable {
    struct UInt32Range: Sendable, Equatable {
        let lo: UInt32
        let hi: UInt32

        init(_ lo: UInt32, _ hi: UInt32) {
            self.lo = lo
            self.hi = hi
        }

        init?(string: String) {
            let parts = string.split(separator: "-", maxSplits: 1)
            guard let first = parts.first,
                  let a = UInt32(first.trimmingCharacters(in: .whitespaces)) else { return nil }
            if parts.count == 2 {
                guard let b = UInt32(parts[1].trimmingCharacters(in: .whitespaces)), b >= a else { return nil }
                self.lo = a
                self.hi = b
            } else {
                self.lo = a
                self.hi = a
            }
        }

        func contains(_ v: UInt32) -> Bool { v >= lo && v <= hi }
        func pick() -> UInt32 { lo == hi ? lo : UInt32.random(in: lo...hi) }
        func overlaps(_ other: UInt32Range) -> Bool { lo <= other.hi && other.lo <= hi }
    }

    var jc: Int = 0
    var jmin: Int = 0
    var jmax: Int = 0

    var s1: Int = 0
    var s2: Int = 0
    var s3: Int = 0
    var s4: Int = 0

    var h1 = UInt32Range(WGConstants.msgInitiation, WGConstants.msgInitiation)
    var h2 = UInt32Range(WGConstants.msgResponse, WGConstants.msgResponse)
    var h3 = UInt32Range(WGConstants.msgCookieReply, WGConstants.msgCookieReply)
    var h4 = UInt32Range(WGConstants.msgTransport, WGConstants.msgTransport)

    var iPackets: [String] = []
    var headerProtectionKey: Data? = nil
    var contentPaddingAddition: UInt32Range? = nil
    var randomTrailers: Bool = false
    var disableCookies: Bool = false
    var rekeyAfterTime: UInt32Range? = nil
    var rekeyTimeout: UInt32Range? = nil
    var rejectAfterTime: UInt32Range? = nil
    var keepaliveTimeout: UInt32Range? = nil
    var maxHandshakeAttempts: UInt32Range? = nil

    var isEnabled: Bool {
        jc > 0 || s1 > 0 || s2 > 0 || s3 > 0 || s4 > 0
            || h1 != UInt32Range(1, 1) || h2 != UInt32Range(2, 2)
            || h3 != UInt32Range(3, 3) || h4 != UInt32Range(4, 4)
            || !iPackets.isEmpty || headerProtectionKey != nil
            || contentPaddingAddition != nil || randomTrailers || disableCookies
            || rekeyAfterTime != nil || rekeyTimeout != nil || rejectAfterTime != nil
            || keepaliveTimeout != nil || maxHandshakeAttempts != nil
    }
}

final class WGAmneziaCodec: @unchecked Sendable {
    let config: WGAmneziaConfig
    private let chains: [TagChain]

    init(config: WGAmneziaConfig) throws {
        self.config = config
        let headers = [config.h1, config.h2, config.h3, config.h4]
        for i in 0..<headers.count {
            for j in (i + 1)..<headers.count where headers[i].overlaps(headers[j]) {
                throw WGError.invalidConfig("h1..h4 区间不能重叠")
            }
        }
        if config.headerProtectionKey != nil {
            for (idx, s) in [config.s1, config.s2, config.s3, config.s4].enumerated() where s < 12 {
                throw WGError.invalidConfig("启用 header_protection_key 时 s\(idx + 1) 必须 >= 12")
            }
        }
        var parsed: [TagChain] = []
        for spec in config.iPackets where !spec.isEmpty {
            if let chain = try TagChain.parse(spec) {
                parsed.append(chain)
            }
        }
        self.chains = parsed
    }

    func makeHandshakePreambles() -> [Data] {
        var out: [Data] = []
        for chain in chains {
            out.append(chain.generate(src: Data()))
        }
        if config.jc > 0, config.jmax >= config.jmin, config.jmax > 0 {
            for _ in 0..<config.jc {
                let len = config.jmin == config.jmax
                    ? config.jmin
                    : Int.random(in: config.jmin...config.jmax)
                if len > 0 {
                    out.append(WGCrypto.randomBytes(len))
                }
            }
        }
        return out
    }

    func encodeOutbound(_ packet: Data) -> Data {
        guard config.isEnabled, packet.count >= 4 else { return packet }
        let msgType = packet.readLE32(at: 0)
        let padLen: Int
        let headerRange: WGAmneziaConfig.UInt32Range
        switch msgType {
        case WGConstants.msgInitiation:
            padLen = config.s1; headerRange = config.h1
        case WGConstants.msgResponse:
            padLen = config.s2; headerRange = config.h2
        case WGConstants.msgCookieReply:
            padLen = config.s3; headerRange = config.h3
        case WGConstants.msgTransport:
            padLen = config.s4; headerRange = config.h4
        default:
            return packet
        }

        var bytes = [UInt8](repeating: 0, count: padLen + packet.count)
        if padLen > 0 {
            bytes.withUnsafeMutableBytes { ptr in
                if let base = ptr.baseAddress { arc4random_buf(base, padLen) }
            }
        }
        packet.copyBytes(to: &bytes[padLen], count: packet.count)

        let newType = headerRange.pick()
        bytes[padLen + 0] = UInt8(newType & 0xFF)
        bytes[padLen + 1] = UInt8((newType >> 8) & 0xFF)
        bytes[padLen + 2] = UInt8((newType >> 16) & 0xFF)
        bytes[padLen + 3] = UInt8((newType >> 24) & 0xFF)

        if let hpKey = config.headerProtectionKey, padLen >= 12 {
            let nonce12 = Data(bytes[0..<12])
            let protectEnd = min(bytes.count, padLen + 4)
            if protectEnd > 12 {
                WGCrypto.rawChaCha20XOR(key: hpKey, nonce12: nonce12, data: &bytes, range: 12..<protectEnd)
            }
        }
        return Data(bytes)
    }

    /// 按 AmneziaWG `content_padding_addition` 计算本次传输报文额外填充字节数。
    func extraTransportPadding() -> Int {
        guard let range = config.contentPaddingAddition else { return 0 }
        return Int(range.pick())
    }

    func decodeInbound(_ datagram: Data) -> Data? {
        guard config.isEnabled else { return datagram }
        let count = datagram.count
        let base = datagram.startIndex
        let candidates: [(pad: Int, range: WGAmneziaConfig.UInt32Range, stdType: UInt32, expectedMin: Int)] = [
            (config.s4, config.h4, WGConstants.msgTransport, WGConstants.minTransportSize),
            (config.s1, config.h1, WGConstants.msgInitiation, WGConstants.initiationSize),
            (config.s2, config.h2, WGConstants.msgResponse, WGConstants.responseSize),
            (config.s3, config.h3, WGConstants.msgCookieReply, WGConstants.cookieReplySize),
        ]

        for c in candidates {
            guard count >= c.pad + c.expectedMin else { continue }
            let rawType: UInt32
            if let hpKey = config.headerProtectionKey, c.pad >= 12 {
                // 仅解密前 pad+4 字节用于识别消息类型，避免拷贝整个 UDP 报文
                let prefixLen = c.pad + 4
                var prefix = Array(datagram[base..<(base + prefixLen)])
                let nonce12 = Data(prefix[0..<12])
                WGCrypto.rawChaCha20XOR(key: hpKey, nonce12: nonce12, data: &prefix, range: 12..<prefixLen)
                rawType = UInt32(prefix[c.pad])
                    | (UInt32(prefix[c.pad + 1]) << 8)
                    | (UInt32(prefix[c.pad + 2]) << 16)
                    | (UInt32(prefix[c.pad + 3]) << 24)
            } else {
                rawType = datagram.readLE32(at: c.pad)
            }
            guard c.range.contains(rawType) else { continue }

            var stripped = Data(datagram[(base + c.pad)..<datagram.endIndex])
            stripped[0] = UInt8(c.stdType & 0xFF)
            stripped[1] = UInt8((c.stdType >> 8) & 0xFF)
            stripped[2] = UInt8((c.stdType >> 16) & 0xFF)
            stripped[3] = UInt8((c.stdType >> 24) & 0xFF)
            return stripped
        }
        return nil
    }

    private enum TagOp: Sendable {
        case bytes(Data)
        case timestamp
        case rand(Int)
        case randChars(Int)
        case randDigits(Int)
        case data
        case dataString
        case dataSize(Int)
    }

    private struct TagChain: Sendable {
        let ops: [TagOp]

        static func parse(_ spec: String) throws -> TagChain? {
            var ops: [TagOp] = []
            var rem = spec[...]
            while let start = rem.firstIndex(of: "<") {
                guard let end = rem[start...].firstIndex(of: ">") else {
                    throw WGError.invalidConfig("标签缺少闭合 '>'")
                }
                let tag = rem[rem.index(after: start)..<end]
                let parts = tag.split(whereSeparator: { $0.isWhitespace })
                guard let key = parts.first else {
                    throw WGError.invalidConfig("空标签")
                }
                let val = parts.count > 1 ? String(parts[1]) : ""
                switch key {
                case "b":
                    let hex = val.hasPrefix("0x") || val.hasPrefix("0X") ? String(val.dropFirst(2)) : val
                    guard !hex.isEmpty, let d = WGCrypto.data(fromHex: hex) else {
                        throw WGError.invalidConfig("<b> 参数非法: \(val)")
                    }
                    ops.append(.bytes(d))
                case "t": ops.append(.timestamp)
                case "r":
                    guard let n = Int(val), n >= 0 else { throw WGError.invalidConfig("<r> 非法") }
                    ops.append(.rand(n))
                case "rc":
                    guard let n = Int(val), n >= 0 else { throw WGError.invalidConfig("<rc> 非法") }
                    ops.append(.randChars(n))
                case "rd":
                    guard let n = Int(val), n >= 0 else { throw WGError.invalidConfig("<rd> 非法") }
                    ops.append(.randDigits(n))
                case "d": ops.append(.data)
                case "ds": ops.append(.dataString)
                case "dz":
                    guard let n = Int(val), n > 0 else { throw WGError.invalidConfig("<dz> 非法") }
                    ops.append(.dataSize(n))
                default:
                    throw WGError.invalidConfig("未知标签 <\(key)>")
                }
                rem = rem[rem.index(after: end)...]
            }
            return ops.isEmpty ? nil : TagChain(ops: ops)
        }

        private static let chars52 = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".utf8)
        private static let digits10 = Array("0123456789".utf8)

        func generate(src: Data) -> Data {
            var out = Data()
            for op in ops {
                switch op {
                case .bytes(let d): out.append(d)
                case .timestamp:
                    var t = UInt32(Date().timeIntervalSince1970).bigEndian
                    withUnsafeBytes(of: &t) { out.append(contentsOf: $0) }
                case .rand(let n): out.append(WGCrypto.randomBytes(n))
                case .randChars(let n):
                    for _ in 0..<n { out.append(Self.chars52[Int.random(in: 0..<52)]) }
                case .randDigits(let n):
                    for _ in 0..<n { out.append(Self.digits10[Int.random(in: 0..<10)]) }
                case .data: out.append(src)
                case .dataString:
                    let b64 = src.base64EncodedString().replacingOccurrences(of: "=", with: "")
                    out.append(Data(b64.utf8))
                case .dataSize(let n):
                    var len = src.count
                    var buf = [UInt8](repeating: 0, count: n)
                    for i in stride(from: n - 1, through: 0, by: -1) {
                        buf[i] = UInt8(len & 0xFF)
                        len >>= 8
                    }
                    out.append(contentsOf: buf)
                }
            }
            return out
        }
    }
}
