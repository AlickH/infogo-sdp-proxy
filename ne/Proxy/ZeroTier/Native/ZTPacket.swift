import Compression
import CryptoKit
import Foundation

/// ZeroTier VL1 报文与配置字典编解码（严格对齐 `zerotier-go/packet.go` 与 `dictionary.go`）。
enum ZTCipher: UInt8, Sendable {
    case c25519Poly1305None = 0
    case c25519Poly1305Salsa2012 = 1
    case trustedPath = 2
    case aesGMACSIV = 3
}

enum ZTVerb: UInt8, Sendable {
    case nop = 0x00
    case hello = 0x01
    case error = 0x02
    case ok = 0x03
    case whois = 0x04
    case rendezvous = 0x05
    case frame = 0x06
    case extFrame = 0x07
    case echo = 0x08
    case multicastLike = 0x09
    case networkCredentials = 0x0A
    case networkConfigRequest = 0x0B
    case networkConfig = 0x0C
    case multicastGather = 0x0D
    case multicastFrame = 0x0E
    case pushDirectPaths = 0x10
    case ack = 0x12
}

struct ZTPacket: Sendable {
    static let minSize = 28
    static let maxSize = 7 * 1432
    static let ivOffset = 0
    static let destOffset = 8
    static let srcOffset = 13
    static let flagsOffset = 18
    static let macOffset = 19
    static let verbOffset = 27
    static let payloadOffset = 28
    static let flagFragmented: UInt8 = 0x40
    static let flagExtendedArmor: UInt8 = 0x80
    static let verbCompressed: UInt8 = 0x80

    var data: Data

    init(destination: ZTAddress, source: ZTAddress, verb: ZTVerb, payload: Data = Data()) {
        var d = Data(capacity: Self.minSize + payload.count)
        d.append(WGCrypto.randomBytes(8))
        d.append(destination.bytes)
        d.append(source.bytes)
        d.append(0) // flags
        d.append(Data(count: 8)) // MAC
        d.append(verb.rawValue)
        d.append(payload)
        self.data = d
    }

    init?(wire: Data) {
        guard wire.count >= Self.minSize, wire.count <= Self.maxSize else { return nil }
        self.data = wire
    }

    var packetID: UInt64 {
        let b = data.startIndex
        return (UInt64(data[b]) << 56) | (UInt64(data[b + 1]) << 48)
            | (UInt64(data[b + 2]) << 40) | (UInt64(data[b + 3]) << 32)
            | (UInt64(data[b + 4]) << 24) | (UInt64(data[b + 5]) << 16)
            | (UInt64(data[b + 6]) << 8)  | UInt64(data[b + 7])
    }

    var destination: ZTAddress {
        let b = data.startIndex + Self.destOffset
        return ZTAddress(bytes: Data(data[b..<(b + 5)])) ?? ZTAddress(0)
    }

    var source: ZTAddress {
        let b = data.startIndex + Self.srcOffset
        return ZTAddress(bytes: Data(data[b..<(b + 5)])) ?? ZTAddress(0)
    }

    var cipher: ZTCipher {
        get { ZTCipher(rawValue: (data[data.startIndex + Self.flagsOffset] & 0x38) >> 3) ?? .c25519Poly1305None }
        set {
            let idx = data.startIndex + Self.flagsOffset
            data[idx] = (data[idx] & 0xC7) | ((newValue.rawValue << 3) & 0x38)
        }
    }

    var hops: UInt8 { data[data.startIndex + Self.flagsOffset] & 0x07 }
    var isFragmented: Bool { (data[data.startIndex + Self.flagsOffset] & Self.flagFragmented) != 0 }
    var isCompressed: Bool { (data[data.startIndex + Self.verbOffset] & Self.verbCompressed) != 0 }
    var verb: ZTVerb { ZTVerb(rawValue: data[data.startIndex + Self.verbOffset] & 0x1F) ?? .nop }

    var payload: Data {
        Data(data[(data.startIndex + Self.payloadOffset)..<data.endIndex])
    }

    /// 选择性加密尾随字段（对齐 `Packet::cryptField`）：Salsa20/12，IV 为 packetID
    /// 大端字节且末字节掩掉低 3 位。HELLO 的 moon 列表用它加密（独立于整包 armor）。
    mutating func cryptField(sharedKey: Data, start: Int, length: Int) {
        guard sharedKey.count >= 32, length > 0, start >= 0,
              start + length <= data.count - data.startIndex else { return }
        var iv = [UInt8](repeating: 0, count: 8)
        for i in 0..<8 { iv[i] = data[data.startIndex + i] }
        iv[7] &= 0xF8
        let key32 = [UInt8](sharedKey.prefix(32))
        data.withUnsafeMutableBytes { raw in
            let base = raw.bindMemory(to: UInt8.self).baseAddress!
            let ptr = base + start
            key32.withUnsafeBufferPointer { kPtr in
                iv.withUnsafeBufferPointer { ivPtr in
                    native_salsa20_xor(kPtr.baseAddress!, ivPtr.baseAddress!, 0, 12, ptr, ptr, length)
                }
            }
        }
    }

    /// 原始 LZ4 块压缩（无帧头/无长度前缀，对齐 `Packet.Compress()`）。
    mutating func compressIfSmaller() {
        guard !isCompressed, data.count > Self.payloadOffset else { return }
        let payloadLen = data.count - Self.payloadOffset
        let dstCap = payloadLen + 64
        let compressedLen = withUnsafeTemporaryAllocation(of: UInt8.self, capacity: dstCap) { dstPtr in
            let n = data.withUnsafeBytes { rawPtr in
                let srcBase = rawPtr.bindMemory(to: UInt8.self).baseAddress! + Self.payloadOffset
                return compression_encode_buffer(dstPtr.baseAddress!, dstCap, srcBase, payloadLen, nil, COMPRESSION_LZ4_RAW)
            }
            guard n > 0, n < payloadLen else { return 0 }
            data.withUnsafeMutableBytes { rawOut in
                let outBase = rawOut.bindMemory(to: UInt8.self).baseAddress! + Self.payloadOffset
                memcpy(outBase, dstPtr.baseAddress!, n)
            }
            return n
        }
        if compressedLen > 0 {
            data.removeLast(payloadLen - compressedLen)
            data[data.startIndex + Self.verbOffset] |= Self.verbCompressed
        }
    }

    /// 原始 LZ4 块解压（对齐 `Packet.Uncompress()`）。
    mutating func uncompress() throws {
        guard isCompressed else { return }
        let srcLen = data.count - Self.payloadOffset
        let maxOut = Self.maxSize - Self.payloadOffset
        let decodedLen = withUnsafeTemporaryAllocation(of: UInt8.self, capacity: maxOut) { dstPtr in
            let n = data.withUnsafeBytes { rawPtr in
                let srcBase = rawPtr.bindMemory(to: UInt8.self).baseAddress! + Self.payloadOffset
                return compression_decode_buffer(dstPtr.baseAddress!, maxOut, srcBase, srcLen, nil, COMPRESSION_LZ4_RAW)
            }
            guard n > 0 else { return 0 }
            data.replaceSubrange((data.startIndex + Self.payloadOffset)..<data.endIndex,
                                 with: UnsafeBufferPointer(start: dstPtr.baseAddress!, count: n))
            return n
        }
        guard decodedLen > 0 else { throw ZTError.invalidPacket }
        data[data.startIndex + Self.verbOffset] &= ~Self.verbCompressed
    }

    /// 封装：Salsa20/12 + Poly1305（`encrypt=false` 仅做 Poly1305 认证，用于明文 HELLO）。
    mutating func armor(sharedKey: Data, encrypt: Bool = true) throws {
        guard sharedKey.count >= 32, data.count >= Self.minSize else { throw ZTError.invalidPacket }
        cipher = encrypt ? .c25519Poly1305Salsa2012 : .c25519Poly1305None
        let bodyLen = data.count - Self.verbOffset
        let totalLen = data.count

        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 32 + 64 + bodyLen + 16) { tmp in
            let mangled = tmp.baseAddress!
            let stream = mangled + 32
            let tag = stream + 64 + bodyLen
            memset(stream, 0, 64 + bodyLen)

            _ = sharedKey.withUnsafeBytes { skPtr in
                memcpy(mangled, skPtr.baseAddress!, 32)
            }
            data.withUnsafeMutableBytes { dRaw in
                let dPtr = dRaw.bindMemory(to: UInt8.self).baseAddress!
                for i in 0..<18 { mangled[i] ^= dPtr[i] }
                mangled[18] ^= dPtr[Self.flagsOffset] & 0xF8
                mangled[19] ^= UInt8(totalLen & 0xFF)
                mangled[20] ^= UInt8((totalLen >> 8) & 0xFF)

                native_salsa20_xor(mangled, dPtr, 0, 12, stream, stream, 64 + bodyLen)

                let bodyPtr = dPtr + Self.verbOffset
                if encrypt {
                    let ks = stream + 64
                    for i in 0..<bodyLen {
                        bodyPtr[i] ^= ks[i]
                    }
                }

                native_poly1305_mac(stream, bodyPtr, bodyLen, tag)
                memcpy(dPtr + Self.macOffset, tag, 8)
            }
        }
    }

    /// 解封并校验 Poly1305 认证标签。
    mutating func dearmor(sharedKey: Data) throws {
        guard sharedKey.count >= 32, data.count >= Self.minSize else { throw ZTError.invalidPacket }
        let suite = cipher
        guard suite == .c25519Poly1305None || suite == .c25519Poly1305Salsa2012 else {
            throw ZTError.unsupportedCipher
        }
        let bodyLen = data.count - Self.verbOffset
        let totalLen = data.count

        let macOK: Bool = withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 32 + 64 + bodyLen + 16) { tmp in
            let mangled = tmp.baseAddress!
            let stream = mangled + 32
            let tag = stream + 64 + bodyLen
            memset(stream, 0, 64 + bodyLen)

            _ = sharedKey.withUnsafeBytes { skPtr in
                memcpy(mangled, skPtr.baseAddress!, 32)
            }
            return data.withUnsafeMutableBytes { dRaw in
                let dPtr = dRaw.bindMemory(to: UInt8.self).baseAddress!
                for i in 0..<18 { mangled[i] ^= dPtr[i] }
                mangled[18] ^= dPtr[Self.flagsOffset] & 0xF8
                mangled[19] ^= UInt8(totalLen & 0xFF)
                mangled[20] ^= UInt8((totalLen >> 8) & 0xFF)

                native_salsa20_xor(mangled, dPtr, 0, 12, stream, stream, 64 + bodyLen)

                let bodyPtr = dPtr + Self.verbOffset
                native_poly1305_mac(stream, bodyPtr, bodyLen, tag)

                var diff: UInt8 = 0
                for i in 0..<8 { diff |= dPtr[Self.macOffset + i] ^ tag[i] }
                guard diff == 0 else { return false }

                if suite == .c25519Poly1305Salsa2012 {
                    let ks = stream + 64
                    for i in 0..<bodyLen {
                        bodyPtr[i] ^= ks[i]
                    }
                }
                return true
            }
        }
        guard macOK else { throw ZTError.invalidPacket }
    }
}

// MARK: - ZeroTier 配置字典与 NetworkConfig 解析

struct ZTDictionary: Sendable {
    var entries: [String: Data] = [:]

    static func parse(_ raw: Data) throws -> ZTDictionary {
        let slice: Data
        if let nul = raw.firstIndex(of: 0) {
            slice = Data(raw[raw.startIndex..<nul])
        } else {
            slice = raw
        }
        var dict = ZTDictionary()
        var lineStart = slice.startIndex
        func processLine(_ line: Data) throws {
            guard !line.isEmpty else { return }
            guard let eq = line.firstIndex(of: UInt8(ascii: "=")), eq > line.startIndex else {
                throw ZTError.invalidDictionary
            }
            let key = String(decoding: line[line.startIndex..<eq], as: UTF8.self)
            guard dict.entries[key] == nil else { return }
            let valSlice = line[line.index(after: eq)..<line.endIndex]
            dict.entries[key] = try unescape(valSlice)
        }
        for idx in slice.indices {
            if slice[idx] == 0x0A || slice[idx] == 0x0D {
                try processLine(Data(slice[lineStart..<idx]))
                lineStart = slice.index(after: idx)
            }
        }
        if lineStart < slice.endIndex {
            try processLine(Data(slice[lineStart..<slice.endIndex]))
        }
        return dict
    }

    private static func unescape(_ slice: Data.SubSequence) throws -> Data {
        var out = Data(capacity: slice.count)
        var i = slice.startIndex
        while i < slice.endIndex {
            let b = slice[i]
            if b != UInt8(ascii: "\\") {
                out.append(b)
                i = slice.index(after: i)
                continue
            }
            i = slice.index(after: i)
            guard i < slice.endIndex else { throw ZTError.invalidDictionary }
            switch slice[i] {
            case UInt8(ascii: "0"): out.append(0)
            case UInt8(ascii: "r"): out.append(0x0D)
            case UInt8(ascii: "n"): out.append(0x0A)
            case UInt8(ascii: "e"): out.append(UInt8(ascii: "="))
            case UInt8(ascii: "\\"): out.append(UInt8(ascii: "\\"))
            default: out.append(slice[i])
            }
            i = slice.index(after: i)
        }
        return out
    }

    static func encode(_ pairs: [(String, Data)]) -> Data {
        var out = Data()
        for (idx, (k, v)) in pairs.enumerated() {
            if idx > 0 { out.append(0x0A) }
            out.append(contentsOf: k.utf8)
            out.append(UInt8(ascii: "="))
            for b in v {
                switch b {
                case 0: out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "0")])
                case 0x0D: out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "r")])
                case 0x0A: out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "n")])
                case UInt8(ascii: "\\"): out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "\\")])
                case UInt8(ascii: "="): out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "e")])
                default: out.append(b)
                }
            }
        }
        return out
    }

    func uintHex(_ key: String, fallback: UInt64 = 0) -> UInt64 {
        guard let d = entries[key], !d.isEmpty,
              let s = String(data: d, encoding: .utf8),
              let v = UInt64(s, radix: 16) else { return fallback }
        return v
    }

    func string(_ key: String) -> String {
        guard let d = entries[key] else { return "" }
        if let nul = d.firstIndex(of: 0) {
            return String(decoding: d[d.startIndex..<nul], as: UTF8.self)
        }
        return String(decoding: d, as: UTF8.self)
    }
}

struct ZTNetworkConfig: Sendable {
    let networkID: UInt64
    let revision: UInt64
    let timestamp: UInt64
    let issuedTo: ZTAddress
    let name: String
    let mtu: Int
    let assigned: [String]  // e.g. ["10.147.20.5/24"]
    let routes: [String]    // e.g. ["10.147.20.0/24", "192.168.1.0/24 via 10.147.20.1"]
    let dnsDomain: String
    let dnsServers: [String]
    let comRaw: Data?
    /// 网络类型（字典 "t"，1=public）：缺省按官方默认 PRIVATE。public 网络
    /// 不做 COM 门控；private 网络的入站门控见 ZTNode 的 peerAllowedOnNetwork。
    let isPublic: Bool
    /// 配置是否带规则/能力/标签条目：第一阶段只检测告警、不执行求值（见 Z1）。
    let hasRules: Bool
    let hasCapabilities: Bool
    let hasTags: Bool

    static func parse(_ raw: Data) throws -> ZTNetworkConfig {
        let dict = try ZTDictionary.parse(raw)
        let nwid = dict.uintHex("nwid")
        let issuedTo = ZTAddress(dict.uintHex("id"))
        guard nwid != 0, !issuedTo.isZero else { throw ZTError.invalidDictionary }
        let mtuRaw = Int(dict.uintHex("mtu", fallback: 2800))
        let mtu = max(1280, min(mtuRaw, 10000))

        var assigned: [String] = []
        if let ipData = dict.entries["I"] {
            var pos = 0
            while pos < ipData.count {
                let (ep, n) = try ZTWorld.parseInetAddress(ipData, offset: pos)
                pos += n
                if case let .udp(host, bits) = ep {
                    assigned.append("\(host)/\(bits)")
                }
            }
        }

        var routes: [String] = []
        if let rtData = dict.entries["RT"] {
            var pos = 0
            while pos < rtData.count {
                let (target, n1) = try ZTWorld.parseInetAddress(rtData, offset: pos); pos += n1
                let (via, n2) = try ZTWorld.parseInetAddress(rtData, offset: pos); pos += n2
                guard pos + 4 <= rtData.count else { break }
                pos += 4 // flags + metric
                let targetStr: String
                if case let .udp(host, bits) = target {
                    targetStr = "\(host)/\(bits)"
                } else if case let .udp(viaHost, _) = via {
                    targetStr = viaHost.contains(":") ? "::/0" : "0.0.0.0/0"
                } else {
                    continue
                }
                if case let .udp(viaHost, _) = via {
                    routes.append("\(targetStr) via \(viaHost)")
                } else {
                    routes.append(targetStr)
                }
            }
        }

        var dnsDomain = ""
        var dnsServers: [String] = []
        if let dnsData = dict.entries["DNS"], dnsData.count >= 128 {
            let domSlice = dnsData.prefix(128)
            if let nul = domSlice.firstIndex(of: 0) {
                dnsDomain = String(decoding: domSlice[domSlice.startIndex..<nul], as: UTF8.self)
            } else {
                dnsDomain = String(decoding: domSlice, as: UTF8.self)
            }
            var pos = 128
            for _ in 0..<4 {
                guard pos < dnsData.count else { break }
                let (ep, n) = try ZTWorld.parseInetAddress(dnsData, offset: pos)
                pos += n
                if case let .udp(host, _) = ep { dnsServers.append(host) }
            }
        }

        return ZTNetworkConfig(
            networkID: nwid,
            revision: dict.uintHex("r"),
            timestamp: dict.uintHex("ts"),
            issuedTo: issuedTo,
            name: dict.string("n"),
            mtu: mtu,
            assigned: assigned,
            routes: routes,
            dnsDomain: dnsDomain,
            dnsServers: dnsServers,
            comRaw: dict.entries["C"],
            isPublic: dict.uintHex("t") == 1,
            hasRules: !(dict.entries["R"]?.isEmpty ?? true),
            hasCapabilities: !(dict.entries["CAP"]?.isEmpty ?? true),
            hasTags: !(dict.entries["TAG"]?.isEmpty ?? true)
        )
    }
}

/// ZeroTier 成员证书（COM）：线格式与 zerotier-go `ParseCertificateOfMembership`
/// 及 C++ `CertificateOfMembership::deserialize` 一致：
/// `[1B type=1][u16BE qualifierCount]{id,value,maxDelta 各 u64BE}…[signedBy 5B][signature 96B]`。
struct ZTCertificateOfMembership: Sendable {
    struct Qualifier: Sendable {
        let id: UInt64
        let value: UInt64
        let maxDelta: UInt64
    }

    static let maxQualifiers = 8
    static let signatureSize = 96

    let qualifiers: [Qualifier]
    let signedBy: ZTAddress
    let signature: Data

    /// 保留 id：0=timestamp，1=networkId，2=issuedTo 地址，3..6=身份公钥哈希字。
    var timestamp: UInt64 { qualifierValue(0) ?? 0 }
    var networkID: UInt64 { qualifierValue(1) ?? 0 }
    var issuedTo: ZTAddress { ZTAddress(qualifierValue(2) ?? 0) }

    /// 与上游一致：重复 id 取最后一个（C++ map 覆盖语义）。
    func qualifierValue(_ id: UInt64) -> UInt64? {
        for q in qualifiers.reversed() where q.id == id { return q.value }
        return nil
    }

    func qualifierMaxDelta(_ id: UInt64) -> UInt64? {
        for q in qualifiers.reversed() where q.id == id { return q.maxDelta }
        return nil
    }

    static func parse(_ data: Data, offset: Int) throws -> (cert: ZTCertificateOfMembership, consumed: Int) {
        let bytes = [UInt8](data)
        guard offset >= 0, offset + 3 <= bytes.count, bytes[offset] == 1 else {
            throw ZTError.invalidPacket
        }
        let count = Int(bytes[offset + 1]) << 8 | Int(bytes[offset + 2])
        guard count > 0, count <= maxQualifiers else { throw ZTError.invalidPacket }
        var pos = offset + 3
        var qualifiers: [Qualifier] = []
        qualifiers.reserveCapacity(count)
        var lastID: UInt64 = 0
        for i in 0..<count {
            guard pos + 24 <= bytes.count else { throw ZTError.invalidPacket }
            func be64(_ at: Int) -> UInt64 {
                var v: UInt64 = 0
                for k in 0..<8 { v = (v << 8) | UInt64(bytes[at + k]) }
                return v
            }
            let qid = be64(pos)
            if i > 0 && qid < lastID { throw ZTError.invalidPacket }
            lastID = qid
            qualifiers.append(Qualifier(id: qid, value: be64(pos + 8), maxDelta: be64(pos + 16)))
            pos += 24
        }
        guard pos + 5 <= bytes.count else { throw ZTError.invalidPacket }
        var signerBytes = [UInt8](repeating: 0, count: 5)
        signerBytes[0] = bytes[pos]
        signerBytes[1] = bytes[pos + 1]
        signerBytes[2] = bytes[pos + 2]
        signerBytes[3] = bytes[pos + 3]
        signerBytes[4] = bytes[pos + 4]
        guard let signedBy = ZTAddress(bytes: Data(signerBytes)) else { throw ZTError.invalidPacket }
        pos += 5
        var signature = Data()
        if !signedBy.isZero {
            guard pos + signatureSize <= bytes.count else { throw ZTError.invalidPacket }
            signature = Data(bytes[pos..<(pos + signatureSize)])
            pos += signatureSize
        }
        return (ZTCertificateOfMembership(qualifiers: qualifiers, signedBy: signedBy,
                                          signature: signature), pos - offset)
    }

    /// 被签名的字节序列：每 qualifier 的三元组大端拼接（与上游 signedData 一致）。
    func signedData() -> Data {
        var out = Data(capacity: qualifiers.count * 24)
        for q in qualifiers {
            for v in [q.id, q.value, q.maxDelta] {
                for shift in stride(from: 56, through: 0, by: -8) {
                    out.append(UInt8((v >> UInt64(shift)) & 0xff))
                }
            }
        }
        return out
    }

    /// 与 zerotier-go `Verify` 一致：signedBy 须等于控制器身份地址且等于
    /// `controllerFor(networkID)`，签名由控制器身份验证。
    func verify(controller: ZTIdentity) -> Bool {
        guard !signedBy.isZero,
              signedBy == controller.address,
              signedBy == ZTAddress.controller(ofNetworkID: networkID) else { return false }
        return controller.verify(signedData(), signature: signature)
    }

    /// 与 zerotier-go `agreesWithPublicKeyHash` 一致：本证书每个 qualifier 都须在
    /// 对方证书中存在且差值不超过本证书的 maxDelta；本证书含 3..6 号 qualifier
    /// 时再核对对方身份哈希四字。
    func agrees(with other: ZTCertificateOfMembership, otherPublicKeyHash: [UInt8]) -> Bool {
        guard !qualifiers.isEmpty, !other.qualifiers.isEmpty, otherPublicKeyHash.count >= 48 else {
            return false
        }
        var checkIdentityHash = false
        for q in qualifiers {
            guard let value = other.qualifierValue(q.id) else { return false }
            let diff = q.value >= value ? q.value - value : value - q.value
            if diff > q.maxDelta { return false }
            if q.id >= 3 && q.id <= 6 { checkIdentityHash = true }
        }
        if checkIdentityHash {
            for i in 0..<4 {
                guard let value = other.qualifierValue(UInt64(i + 3)) else { return false }
                var word: UInt64 = 0
                for k in 0..<8 { word = (word << 8) | UInt64(otherPublicKeyHash[i * 8 + k]) }
                if value != word { return false }
            }
        }
        return true
    }

    /// 与 zerotier-go `Identity.publicKeyHash` 一致：
    /// SHA-384(address(5B) ‖ publicKey(64B)) 前 48 字节。
    static func publicKeyHash(address: ZTAddress, publicKey: Data) -> [UInt8] {
        var input = Data(capacity: 5 + publicKey.count)
        input.append(address.bytes)
        input.append(publicKey)
        return [UInt8](SHA384.hash(data: input))
    }
}
