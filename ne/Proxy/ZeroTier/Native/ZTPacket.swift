import CommonCrypto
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

    /// 解封并校验认证标签（支持 Poly1305+Salsa20/12 与 AES-GMAC-SIV）。
    mutating func dearmor(sharedKey: Data) throws {
        guard sharedKey.count >= 32, data.count >= Self.minSize else { throw ZTError.invalidPacket }
        let suite = cipher
        if suite == .aesGMACSIV {
            try dearmorAESGMACSIV(sharedKey: sharedKey)
            return
        }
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

    // MARK: - AES-GMAC-SIV (CipherSuite = 3)

    /// 从 48 字节共享密钥派生 AES-GMAC-SIV 认证密钥 K0 与加密密钥 K1
    /// （对齐 ZeroTier SP 800-108 KBKDF / `zerotier-go/internal/ztcrypto/gmac_siv.go`）。
    private static func deriveGMACSIVKeys(_ sharedKey: Data) -> (k0: Data, k1: Data) {
        let master = SymmetricKey(data: sharedKey.prefix(48))
        func derive(_ label: UInt8) -> Data {
            let msg: [UInt8] = [
                0x00, 0x00, 0x00, 0x00,
                0x5A, 0x54, label,
                0x00, 0x00,
                0x00, 0x00, 0x01, 0x80,
            ]
            let mac = HMAC<SHA384>.authenticationCode(for: msg, using: master)
            return Data(mac.prefix(32))
        }
        return (derive(UInt8(ascii: "0")), derive(UInt8(ascii: "1")))
    }

    private static func aes256ECB(key: Data, block16: Data, encrypt: Bool) throws -> Data {
        guard key.count == kCCKeySizeAES256, block16.count == kCCBlockSizeAES128 else {
            throw ZTError.invalidPacket
        }
        var out = Data(count: kCCBlockSizeAES128)
        var outLen = 0
        let status: CCCryptorStatus = out.withUnsafeMutableBytes { outBuf in
            block16.withUnsafeBytes { inBuf in
                key.withUnsafeBytes { keyBuf in
                    CCCrypt(
                        CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyBuf.baseAddress, kCCKeySizeAES256,
                        nil,
                        inBuf.baseAddress, kCCBlockSizeAES128,
                        outBuf.baseAddress, kCCBlockSizeAES128,
                        &outLen
                    )
                }
            }
        }
        guard status == kCCSuccess, outLen == kCCBlockSizeAES128 else {
            throw ZTError.invalidPacket
        }
        return out
    }

    private static func aes256CTR(key: Data, iv16: Data, input: Data) throws -> Data {
        guard key.count == kCCKeySizeAES256, iv16.count == kCCBlockSizeAES128 else {
            throw ZTError.invalidPacket
        }
        if input.isEmpty { return Data() }
        var cryptor: CCCryptorRef?
        let createStatus: CCCryptorStatus = key.withUnsafeBytes { keyBuf in
            iv16.withUnsafeBytes { ivBuf in
                CCCryptorCreateWithMode(
                    CCOperation(kCCEncrypt),
                    CCMode(kCCModeCTR),
                    CCAlgorithm(kCCAlgorithmAES),
                    CCPadding(ccNoPadding),
                    ivBuf.baseAddress,
                    keyBuf.baseAddress, kCCKeySizeAES256,
                    nil, 0, 0,
                    CCModeOptions(kCCModeOptionCTR_BE),
                    &cryptor
                )
            }
        }
        guard createStatus == kCCSuccess, let cryptor else {
            throw ZTError.invalidPacket
        }
        defer { CCCryptorRelease(cryptor) }

        var out = Data(count: input.count)
        var outLen = 0
        let updateStatus: CCCryptorStatus = out.withUnsafeMutableBytes { outBuf in
            input.withUnsafeBytes { inBuf in
                CCCryptorUpdate(
                    cryptor,
                    inBuf.baseAddress, input.count,
                    outBuf.baseAddress, input.count,
                    &outLen
                )
            }
        }
        guard updateStatus == kCCSuccess, outLen == input.count else {
            throw ZTError.invalidPacket
        }
        return out
    }

    private static func gmacSIVFoldedTag(k0: Data, iv8: Data, aad: Data, plaintext: Data) throws -> Data {
        guard k0.count == 32, iv8.count == 8 else { throw ZTError.invalidPacket }
        var nonce12 = Data(capacity: 12)
        nonce12.append(iv8)
        nonce12.append(contentsOf: [0, 0, 0, 0])

        let paddedAADLen = (aad.count + 15) & ~15
        var gmacInput = Data(capacity: paddedAADLen + plaintext.count)
        gmacInput.append(aad)
        if paddedAADLen > aad.count {
            gmacInput.append(Data(count: paddedAADLen - aad.count))
        }
        gmacInput.append(plaintext)

        let sealed = try AES.GCM.seal(
            Data(),
            using: SymmetricKey(data: k0),
            nonce: AES.GCM.Nonce(data: nonce12),
            authenticating: gmacInput
        )
        let tag = [UInt8](sealed.tag)
        guard tag.count == 16 else { throw ZTError.invalidPacket }
        var folded = Data(count: 8)
        for i in 0..<8 {
            folded[i] = tag[i] ^ tag[8 + i]
        }
        return folded
    }

    private mutating func dearmorAESGMACSIV(sharedKey: Data) throws {
        guard sharedKey.count >= 48, data.count >= Self.minSize else {
            throw ZTError.invalidPacket
        }
        let (k0, k1) = Self.deriveGMACSIVKeys(sharedKey)
        let base = data.startIndex

        var opaque = Data(capacity: 16)
        opaque.append(data[base..<(base + 8)])
        opaque.append(data[(base + Self.macOffset)..<(base + Self.verbOffset)])

        let synthetic = try Self.aes256ECB(key: k1, block16: opaque, encrypt: false)
        var ctr = opaque
        ctr[12] &= 0x7F

        let ciphertext = Data(data[(base + Self.verbOffset)..<data.endIndex])
        let plaintext = try Self.aes256CTR(key: k1, iv16: ctr, input: ciphertext)

        var aad = Data(data[(base + Self.destOffset)..<(base + Self.macOffset)])
        aad[10] &= 0xF8

        let expectedFolded = try Self.gmacSIVFoldedTag(
            k0: k0,
            iv8: Data(synthetic[0..<8]),
            aad: aad,
            plaintext: plaintext
        )
        var diff: UInt8 = 0
        for i in 0..<8 {
            diff |= expectedFolded[i] ^ synthetic[8 + i]
        }
        guard diff == 0 else { throw ZTError.invalidPacket }

        data.replaceSubrange((base + Self.verbOffset)..<data.endIndex, with: plaintext)
    }

    /// 使用 AES-GMAC-SIV（cipher=3）封装报文（与 `zerotier-go/packet.go` `armorAESWithKeys` 对齐）。
    mutating func armorAESGMACSIV(sharedKey: Data) throws {
        guard sharedKey.count >= 48, data.count >= Self.minSize else {
            throw ZTError.invalidPacket
        }
        cipher = .aesGMACSIV
        let (k0, k1) = Self.deriveGMACSIVKeys(sharedKey)
        let base = data.startIndex

        let iv8 = Data(data[base..<(base + 8)])
        var aad = Data(data[(base + Self.destOffset)..<(base + Self.macOffset)])
        aad[10] &= 0xF8
        let plaintext = Data(data[(base + Self.verbOffset)..<data.endIndex])

        let folded = try Self.gmacSIVFoldedTag(k0: k0, iv8: iv8, aad: aad, plaintext: plaintext)
        var synthetic = Data(capacity: 16)
        synthetic.append(iv8)
        synthetic.append(folded)

        let opaque = try Self.aes256ECB(key: k1, block16: synthetic, encrypt: true)
        var ctr = opaque
        ctr[12] &= 0x7F
        let ciphertext = try Self.aes256CTR(key: k1, iv16: ctr, input: plaintext)

        data.replaceSubrange(base..<(base + 8), with: opaque[0..<8])
        data.replaceSubrange((base + Self.macOffset)..<(base + Self.verbOffset), with: opaque[8..<16])
        data.replaceSubrange((base + Self.verbOffset)..<data.endIndex, with: ciphertext)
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
    /// 配置是否带规则/能力/标签条目（第二阶段起已实际求值/交换，仅保留兼容读点）。
    let hasRules: Bool
    let hasCapabilities: Bool
    let hasTags: Bool
    /// 字典 "f"：位 0x08 为「未知 MATCH 码的结果」开关（上游 RULES_RESULT_OF_UNSUPPORTED_MATCH）。
    let flags: UInt64
    /// 字典 "ctmd"：远端凭据 timestamp 与本配置 ts 的最大允许差（毫秒）。
    let credentialTimeMaxDelta: UInt64
    /// 字典 "R" 规则集；public 且无 R 段时解析层合成单个 ACCEPT（见 parse 内注），
    /// private 且无 R 段时为空集（求值结果 NO_MATCH，与 C++ v>=6 解析一致）。
    let rules: [ZTRule]
    /// 字典 "CAP"：控制器直接签发给本节点的能力（策略求值时作为出站侧能力集）。
    let capabilities: [ZTCapability]
    /// 字典 "TAG"：控制器直接签发给本节点的标签（求值时的 localTags）。
    let tags: [ZTTag]
    /// 字典 "COO"：控制器直接签发给本节点的 ownership 证书（出站 CHARACTERISTICS 用）。
    let ownershipCertificates: [ZTCertificateOfOwnership]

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

        let isPublic = dict.uintHex("t") == 1

        // "COO"：与 Go ParseNetworkConfig 一致，任一条解析失败整配置拒绝
        // （注意与下面 TAG/CAP 的「截断保留已解析部分」不对称，照 Go 版）。
        var ownershipCertificates: [ZTCertificateOfOwnership] = []
        if let cooData = dict.entries["COO"], !cooData.isEmpty {
            var pos = 0
            while pos < cooData.count {
                let (cert, consumed) = try ZTCertificateOfOwnership.parse(cooData, offset: pos)
                guard consumed > 0 else { throw ZTError.invalidDictionary }
                if ownershipCertificates.count < 4 { ownershipCertificates.append(cert) }
                pos += consumed
            }
        }

        // "TAG"：解析失败即截断、保留此前条目（Go break 语义；C++ try/catch 同效）。
        var tags: [ZTTag] = []
        if let tagData = dict.entries["TAG"], !tagData.isEmpty {
            var pos = 0
            while pos < tagData.count, tags.count < 128 {
                guard let (tag, consumed) = try? ZTTag.parse(tagData, offset: pos), consumed > 0 else { break }
                tags.append(tag)
                pos += consumed
            }
            tags = tags.enumerated().sorted { ($0.element.id, $0.offset) < ($1.element.id, $1.offset) }.map { $0.element }
        }

        // "CAP"：同 TAG 的截断语义，上限 128。
        var capabilities: [ZTCapability] = []
        if let capData = dict.entries["CAP"], !capData.isEmpty {
            var pos = 0
            while pos < capData.count, capabilities.count < 128 {
                guard let (cap, consumed) = try? ZTCapability.parse(capData, offset: pos), consumed > 0 else { break }
                capabilities.append(cap)
                pos += consumed
            }
            capabilities = capabilities.enumerated().sorted { ($0.element.id, $0.offset) < ($1.element.id, $1.offset) }.map { $0.element }
        }

        // "R"：长度/越界错误按 Go ParseNetworkRules 整配置拒绝（throw 上抛）；
        // 超过 1024 条截断保留前 1024（两边一致）。无 R 段时：C++ v>=6 与 Go 均
        // 不合成（ruleCount=0 → NO_MATCH），但控制器对 public 网络总是显式下发
        // ACCEPT 规则、且任务要求公网无规则默认放行（保持第一阶段行为），故仅
        // public 合成单个 ACCEPT；private 保持空集（走能力集否则 DROP，官方语义）。
        var rules: [ZTRule] = []
        if let rulesData = dict.entries["R"], !rulesData.isEmpty {
            rules = try ZTRule.parse(rulesData)
        } else if isPublic {
            rules = [ZTRule(type: ZTRule.Action.accept.rawValue, value: Data())]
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
            isPublic: isPublic,
            hasRules: !(dict.entries["R"]?.isEmpty ?? true),
            hasCapabilities: !(dict.entries["CAP"]?.isEmpty ?? true),
            hasTags: !(dict.entries["TAG"]?.isEmpty ?? true),
            flags: dict.uintHex("f"),
            credentialTimeMaxDelta: dict.uintHex("ctmd"),
            rules: rules,
            capabilities: capabilities,
            tags: tags,
            ownershipCertificates: ownershipCertificates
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

// MARK: - Flow Rules 二进制解析与求值（第二阶段，对齐 zerotier-go rules.go / capability.go / tag.go）

/// 大端整数读写小工具（本文件新解析代码专用）。
enum ZTBE {
    static func u16(_ b: [UInt8], _ at: Int) -> Int { (Int(b[at]) << 8) | Int(b[at + 1]) }
    static func u32(_ b: [UInt8], _ at: Int) -> UInt32 {
        (UInt32(b[at]) << 24) | (UInt32(b[at + 1]) << 16) | (UInt32(b[at + 2]) << 8) | UInt32(b[at + 3])
    }
    static func u64(_ b: [UInt8], _ at: Int) -> UInt64 {
        var v: UInt64 = 0
        for k in 0..<8 { v = (v << 8) | UInt64(b[at + k]) }
        return v
    }
    static func appendU16(_ d: inout Data, _ v: UInt16) {
        d.append(UInt8(v >> 8)); d.append(UInt8(v & 0xFF))
    }
    static func appendU32(_ d: inout Data, _ v: UInt32) {
        for shift in stride(from: 24, through: 0, by: -8) { d.append(UInt8((v >> UInt32(shift)) & 0xFF)) }
    }
    static func appendU64(_ d: inout Data, _ v: UInt64) {
        for shift in stride(from: 56, through: 0, by: -8) { d.append(UInt8((v >> UInt64(shift)) & 0xFF)) }
    }
    static func address(_ b: [UInt8], _ at: Int) -> ZTAddress {
        ZTAddress(bytes: Data(b[at..<(at + 5)])) ?? ZTAddress(0)
    }
    static let signedMagic: UInt64 = 0x7f7f_7f7f_7f7f_7f7f
}

func ztAbsDiff(_ a: UInt64, _ b: UInt64) -> UInt64 { a >= b ? a - b : b - a }

/// 一条网络规则：`[1B type(低6位码 OR=0x40 NOT=0x80)][1B 值长度][值]`，
/// 与 Go `NetworkRule`、C++ `Capability::deserializeRules` 逐字节一致。
struct ZTRule: Sendable {
    enum Action: UInt8, Sendable {
        case drop = 0, accept = 1, tee = 2, watch = 3, redirect = 4, breakRule = 5, priority = 6
        static let maxID: UInt8 = 15
    }
    enum Match: UInt8, Sendable {
        case sourceZTAddress = 24, destZTAddress = 25
        case vlanID = 26, vlanPCP = 27, vlanDEI = 28
        case macSource = 29, macDest = 30
        case ipv4Source = 31, ipv4Dest = 32, ipv6Source = 33, ipv6Dest = 34
        case ipTOS = 35, ipProtocol = 36, etherType = 37, icmp = 38
        case ipSourcePortRange = 39, ipDestPortRange = 40
        case characteristics = 41, frameSizeRange = 42, random = 43
        case tagsDifference = 44, tagsBitwiseAND = 45, tagsBitwiseOR = 46, tagsBitwiseXOR = 47, tagsEqual = 48
        case tagSender = 49, tagReceiver = 50, integerRange = 51
    }
    static let flagOR: UInt8 = 0x40
    static let flagNOT: UInt8 = 0x80
    static let maxRules = 1024

    let type: UInt8
    let value: Data

    var code: UInt8 { type & 0x3F }

    /// 与 Go ParseNetworkRules 一致：不足 2 字节头或值越界抛错（整配置拒绝）；
    /// 第 1025 条起静默截断（break）。Go 的 `type&0x3f > 63` 恒假，系死检查，不移植。
    static func parse(_ data: Data) throws -> [ZTRule] {
        let bytes = [UInt8](data)
        var rules: [ZTRule] = []
        var pos = 0
        while pos < bytes.count {
            if rules.count >= maxRules { break }
            guard bytes.count - pos >= 2 else { throw ZTError.invalidDictionary }
            let ruleType = bytes[pos]
            let fieldLength = Int(bytes[pos + 1])
            pos += 2
            guard bytes.count - pos >= fieldLength else { throw ZTError.invalidDictionary }
            rules.append(ZTRule(type: ruleType, value: Data(bytes[pos..<(pos + fieldLength)])))
            pos += fieldLength
        }
        return rules
    }

    /// TEE/WATCH/REDIRECT 操作数：值须 14 字节 = [目标地址 BE64][flags BE32][长度 BE16]，
    /// 目标地址须非保留地址（对齐 Go parseRuleForward）。
    static func parseForward(_ value: Data) -> (target: ZTAddress, length: Int)? {
        let b = [UInt8](value)
        guard b.count == 14 else { return nil }
        let target = ZTAddress(ZTBE.u64(b, 0))
        guard !target.isReserved else { return nil }
        return (target, ZTBE.u16(b, 12))
    }
}

/// 能力（capability）：网络级规则的委托子集，带托管链签名（对齐 Go capability.go）。
struct ZTCapability: Sendable {
    struct Custody: Sendable {
        let to: ZTAddress
        let from: ZTAddress
        let signature: Data
    }
    static let maxRules = 64
    static let maxCustodyChainLength = 7
    static let signatureSize = 96

    let networkID: UInt64
    let timestamp: UInt64
    let id: UInt32
    let rules: [ZTRule]
    let maxCustodyChainLength: UInt8
    let custody: [Custody]
    /// 原始线格式，发送凭据时原样转发（对齐 Go appendBinary 的 raw 优先）。
    let raw: Data

    var issuedTo: ZTAddress { custody.last?.to ?? ZTAddress(0) }

    static func parse(_ data: Data, offset: Int) throws -> (capability: ZTCapability, consumed: Int) {
        let b = [UInt8](data)
        guard offset >= 0, b.count - offset >= 23 else { throw ZTError.invalidPacket }
        let networkID = ZTBE.u64(b, offset)
        let timestamp = ZTBE.u64(b, offset + 8)
        let id = ZTBE.u32(b, offset + 16)
        let ruleCount = ZTBE.u16(b, offset + 20)
        guard ruleCount <= maxRules else { throw ZTError.invalidPacket }
        var pos = offset + 22
        var rules: [ZTRule] = []
        for _ in 0..<ruleCount {
            guard b.count - pos >= 2 else { throw ZTError.invalidPacket }
            let fieldLength = Int(b[pos + 1])
            guard b.count - pos - 2 >= fieldLength else { throw ZTError.invalidPacket }
            rules.append(ZTRule(type: b[pos], value: Data(b[(pos + 2)..<(pos + 2 + fieldLength)])))
            pos += 2 + fieldLength
        }
        guard b.count - pos >= 1 else { throw ZTError.invalidPacket }
        let maxCustody = b[pos]; pos += 1
        guard maxCustody >= 1, maxCustody <= maxCustodyChainLength else { throw ZTError.invalidPacket }
        var custody: [Custody] = []
        while true {
            guard b.count - pos >= 5 else { throw ZTError.invalidPacket }
            let to = ZTBE.address(b, pos); pos += 5
            if to.isZero { break }
            guard custody.count < Int(maxCustody), b.count - pos >= 5 + 3 + signatureSize else {
                throw ZTError.invalidPacket
            }
            let from = ZTBE.address(b, pos); pos += 5
            guard !from.isZero, b[pos] == 1, ZTBE.u16(b, pos + 1) == signatureSize else {
                throw ZTError.invalidPacket
            }
            pos += 3
            custody.append(Custody(to: to, from: from, signature: Data(b[pos..<(pos + signatureSize)])))
            pos += signatureSize
        }
        guard b.count - pos >= 2 else { throw ZTError.invalidPacket }
        let extLength = ZTBE.u16(b, pos); pos += 2
        guard b.count - pos >= extLength else { throw ZTError.invalidPacket }
        pos += extLength
        let cap = ZTCapability(networkID: networkID, timestamp: timestamp, id: id, rules: rules,
                               maxCustodyChainLength: maxCustody, custody: custody,
                               raw: Data(b[offset..<pos]))
        return (cap, pos - offset)
    }

    private func baseData() -> Data {
        var d = Data()
        ZTBE.appendU64(&d, networkID)
        ZTBE.appendU64(&d, timestamp)
        ZTBE.appendU32(&d, id)
        ZTBE.appendU16(&d, UInt16(rules.count))
        for r in rules {
            d.append(r.type); d.append(UInt8(r.value.count)); d.append(r.value)
        }
        d.append(maxCustodyChainLength)
        return d
    }

    func signedData() -> Data {
        var d = Data()
        ZTBE.appendU64(&d, ZTBE.signedMagic)
        d.append(baseData())
        ZTBE.appendU16(&d, 0)
        ZTBE.appendU64(&d, ZTBE.signedMagic)
        return d
    }

    /// 对齐 Go verify：首链 From 须为控制器，其后每链 From 须为上链 To；
    /// identityFor 缺失返回 (missing, false)，签名不符返回 (nil, false)。
    func verify(identityFor: (ZTAddress) -> ZTIdentity?) -> (missing: ZTAddress?, valid: Bool) {
        guard maxCustodyChainLength >= 1, maxCustodyChainLength <= Self.maxCustodyChainLength,
              !custody.isEmpty, custody.count <= Int(maxCustodyChainLength) else { return (nil, false) }
        let signed = signedData()
        for (i, link) in custody.enumerated() {
            if i == 0 {
                guard link.from == ZTAddress.controller(ofNetworkID: networkID) else { return (nil, false) }
            } else if link.from != custody[i - 1].to {
                return (nil, false)
            }
            guard let identity = identityFor(link.from) else { return (link.from, false) }
            guard identity.verify(signed, signature: link.signature) else { return (nil, false) }
        }
        return (nil, true)
    }
}

/// 标签（tag）：控制器签名的网络级整数属性（对齐 Go tag.go）。
struct ZTTag: Sendable {
    static let signatureSize = 96

    let networkID: UInt64
    let timestamp: UInt64
    let id: UInt32
    let value: UInt32
    let issuedTo: ZTAddress
    let signedBy: ZTAddress
    let signature: Data
    let raw: Data

    static func parse(_ data: Data, offset: Int) throws -> (tag: ZTTag, consumed: Int) {
        let b = [UInt8](data)
        let fixedSize = 8 + 8 + 4 + 4 + 5 + 5
        guard offset >= 0, b.count - offset >= fixedSize + 3 + signatureSize + 2 else {
            throw ZTError.invalidPacket
        }
        var pos = offset
        let networkID = ZTBE.u64(b, pos); pos += 8
        let timestamp = ZTBE.u64(b, pos); pos += 8
        let id = ZTBE.u32(b, pos); pos += 4
        let value = ZTBE.u32(b, pos); pos += 4
        let issuedTo = ZTBE.address(b, pos); pos += 5
        let signedBy = ZTBE.address(b, pos); pos += 5
        guard b[pos] == 1, ZTBE.u16(b, pos + 1) == signatureSize else { throw ZTError.invalidPacket }
        pos += 3
        let signature = Data(b[pos..<(pos + signatureSize)]); pos += signatureSize
        let extLength = ZTBE.u16(b, pos); pos += 2
        guard b.count - pos >= extLength else { throw ZTError.invalidPacket }
        pos += extLength
        let tag = ZTTag(networkID: networkID, timestamp: timestamp, id: id, value: value,
                        issuedTo: issuedTo, signedBy: signedBy, signature: signature,
                        raw: Data(b[offset..<pos]))
        return (tag, pos - offset)
    }

    func signedData() -> Data {
        var d = Data()
        ZTBE.appendU64(&d, ZTBE.signedMagic)
        ZTBE.appendU64(&d, networkID)
        ZTBE.appendU64(&d, timestamp)
        ZTBE.appendU32(&d, id)
        ZTBE.appendU32(&d, value)
        d.append(issuedTo.bytes)
        d.append(signedBy.bytes)
        ZTBE.appendU16(&d, 0)
        ZTBE.appendU64(&d, ZTBE.signedMagic)
        return d
    }

    func verify(controller: ZTIdentity) -> Bool {
        networkID != 0 && !issuedTo.isZero
            && signedBy == ZTAddress.controller(ofNetworkID: networkID)
            && controller.address == signedBy
            && controller.verify(signedData(), signature: signature)
    }
}

/// Ownership 证书（COO）：MAC/IP 归属声明（对齐 Go ownership.go），
/// 供 CHARACTERISTICS 匹配的 IPAuth/MACAuth 位求值。
struct ZTCertificateOfOwnership: Sendable {
    struct Thing: Sendable {
        let type: UInt8 // 1=MAC, 2=IPv4, 3=IPv6
        let value: Data // 16 字节定长槽（MAC 用前 6 字节，IPv4 用前 4 字节）
    }
    static let maxThings = 16
    static let signatureSize = 96

    let networkID: UInt64
    let timestamp: UInt64
    let flags: UInt64
    let id: UInt32
    let things: [Thing]
    let issuedTo: ZTAddress
    let signedBy: ZTAddress
    let signature: Data
    let raw: Data

    static func parse(_ data: Data, offset: Int) throws -> (cert: ZTCertificateOfOwnership, consumed: Int) {
        let b = [UInt8](data)
        guard offset >= 0, b.count - offset >= 30 else { throw ZTError.invalidPacket }
        var pos = offset
        let networkID = ZTBE.u64(b, pos); pos += 8
        let timestamp = ZTBE.u64(b, pos); pos += 8
        let flags = ZTBE.u64(b, pos); pos += 8
        let id = ZTBE.u32(b, pos); pos += 4
        let count = ZTBE.u16(b, pos); pos += 2
        guard count <= maxThings, b.count - pos >= count * 17 + 10 + 3 + signatureSize + 2 else {
            throw ZTError.invalidPacket
        }
        var things: [Thing] = []
        for _ in 0..<count {
            let type = b[pos]
            guard (1...3).contains(type) else { throw ZTError.invalidPacket }
            things.append(Thing(type: type, value: Data(b[(pos + 1)..<(pos + 17)])))
            pos += 17
        }
        let issuedTo = ZTBE.address(b, pos); pos += 5
        let signedBy = ZTBE.address(b, pos); pos += 5
        guard b[pos] == 1, ZTBE.u16(b, pos + 1) == signatureSize else { throw ZTError.invalidPacket }
        pos += 3
        let signature = Data(b[pos..<(pos + signatureSize)]); pos += signatureSize
        let extLength = ZTBE.u16(b, pos); pos += 2
        guard b.count - pos >= extLength else { throw ZTError.invalidPacket }
        pos += extLength
        let cert = ZTCertificateOfOwnership(networkID: networkID, timestamp: timestamp, flags: flags,
                                            id: id, things: things, issuedTo: issuedTo, signedBy: signedBy,
                                            signature: signature, raw: Data(b[offset..<pos]))
        return (cert, pos - offset)
    }

    func signedData() -> Data {
        var d = Data()
        ZTBE.appendU64(&d, ZTBE.signedMagic)
        ZTBE.appendU64(&d, networkID)
        ZTBE.appendU64(&d, timestamp)
        ZTBE.appendU64(&d, flags)
        ZTBE.appendU32(&d, id)
        ZTBE.appendU16(&d, UInt16(things.count))
        for t in things {
            d.append(t.type); d.append(t.value)
        }
        d.append(issuedTo.bytes)
        d.append(signedBy.bytes)
        ZTBE.appendU16(&d, 0)
        ZTBE.appendU64(&d, ZTBE.signedMagic)
        return d
    }

    func verify(controller: ZTIdentity) -> Bool {
        networkID != 0 && !issuedTo.isZero
            && signedBy == ZTAddress.controller(ofNetworkID: networkID)
            && controller.address == signedBy
            && controller.verify(signedData(), signature: signature)
    }

    private func owns(type: UInt8, value: [UInt8]) -> Bool {
        things.contains { thing in
            guard thing.type == type, value.count <= 16 else { return false }
            let v = [UInt8](thing.value)
            return zip(value, v).allSatisfy { $0 == $1 }
        }
    }

    func ownsMAC(_ mac: Data) -> Bool { owns(type: 1, value: [UInt8](mac)) }
    func ownsIPv4(_ addr: [UInt8]) -> Bool { owns(type: 2, value: addr) }
    func ownsIPv6(_ addr: [UInt8]) -> Bool { owns(type: 3, value: addr) }
}

/// 吊销（revocation）：使目标的 COM/cap/tag/COO 在阈值时间戳前失效（对齐 Go revocation.go）。
struct ZTRevocation: Sendable {
    static let signatureSize = 96

    let id: UInt32
    let networkID: UInt64
    let credentialID: UInt32
    let threshold: UInt64
    let revocationFlags: UInt64
    let target: ZTAddress
    let signedBy: ZTAddress
    /// 凭据类型：1=COM 2=Capability 3=Tag 4=Ownership。
    let credentialType: UInt8
    let signature: Data
    let raw: Data

    static func parse(_ data: Data, offset: Int) throws -> (revocation: ZTRevocation, consumed: Int) {
        let b = [UInt8](data)
        // 前 4 字节为类型字（读取时跳过，签名数据中以 0 填充，见 signedData）。
        guard offset >= 0, b.count - offset >= 51 + 3 + signatureSize + 2 else {
            throw ZTError.invalidPacket
        }
        var pos = offset + 4
        let id = ZTBE.u32(b, pos); pos += 4
        let networkID = ZTBE.u64(b, pos); pos += 8
        pos += 4 // 保留字
        let credentialID = ZTBE.u32(b, pos); pos += 4
        let threshold = ZTBE.u64(b, pos); pos += 8
        let revocationFlags = ZTBE.u64(b, pos); pos += 8
        let target = ZTBE.address(b, pos); pos += 5
        let signedBy = ZTBE.address(b, pos); pos += 5
        let credentialType = b[pos]; pos += 1
        guard (1...4).contains(credentialType), b[pos] == 1, ZTBE.u16(b, pos + 1) == signatureSize else {
            throw ZTError.invalidPacket
        }
        pos += 3
        let signature = Data(b[pos..<(pos + signatureSize)]); pos += signatureSize
        let extLength = ZTBE.u16(b, pos); pos += 2
        guard b.count - pos >= extLength else { throw ZTError.invalidPacket }
        pos += extLength
        let rev = ZTRevocation(id: id, networkID: networkID, credentialID: credentialID,
                               threshold: threshold, revocationFlags: revocationFlags,
                               target: target, signedBy: signedBy, credentialType: credentialType,
                               signature: signature, raw: Data(b[offset..<pos]))
        return (rev, pos - offset)
    }

    func signedData() -> Data {
        var d = Data()
        ZTBE.appendU64(&d, ZTBE.signedMagic)
        ZTBE.appendU32(&d, 0)
        ZTBE.appendU32(&d, id)
        ZTBE.appendU64(&d, networkID)
        ZTBE.appendU32(&d, 0)
        ZTBE.appendU32(&d, credentialID)
        ZTBE.appendU64(&d, threshold)
        ZTBE.appendU64(&d, revocationFlags)
        d.append(target.bytes)
        d.append(signedBy.bytes)
        d.append(credentialType)
        ZTBE.appendU16(&d, 0)
        ZTBE.appendU64(&d, ZTBE.signedMagic)
        return d
    }

    func verify(controller: ZTIdentity) -> Bool {
        networkID != 0 && !target.isZero
            && signedBy == ZTAddress.controller(ofNetworkID: networkID)
            && controller.address == signedBy
            && controller.verify(signedData(), signature: signature)
    }
}

// MARK: - 规则求值器（对齐 zerotier-go rules.go 的 filterFrame/evaluateRules/ruleMatches）
// Go 版较 C++ 版多两点：能力集 ACCEPT 时合并网络集与能力集的 TEE（additionalTee），
// 以及出站缺远端 tag 时的 skipDrop 兼容语义；此处按 Go 版逐行移植（远程 trace 日志除外）。

struct ZTRuleFrame: Sendable {
    let sourceMAC: Data
    let destinationMAC: Data
    let etherType: UInt16
    let payload: Data
}

struct ZTRuleContext {
    var inbound: Bool
    var sourceZT: ZTAddress
    var destinationZT: ZTAddress
    /// 入站为对端 COO；出站为本端配置 COO。
    var ownership: [ZTCertificateOfOwnership]
    /// 本节点标签（配置 TAG 段）。
    var localTags: [ZTTag]
    /// 对端标签（凭据包收到的，非本端配置）。
    var remoteTags: [ZTTag]
    /// 入站为对端能力集；出站为本端配置能力集。
    var capabilities: [ZTCapability]
    /// 求值中途置位：入站帧命中以本端为 TEE/WATCH/REDIRECT 目标的动作行。
    var superAccept: Bool = false
}

struct ZTRuleDecision {
    enum Result: Sendable { case noMatch, drop, accept }
    struct Tee: Sendable {
        let target: ZTAddress
        let length: Int
        let watch: Bool
    }
    var result: Result = .noMatch
    var superAccepted: Bool = false
    var tee: Tee? = nil
    var additionalTees: [Tee] = []
    var redirect: ZTAddress? = nil
    var qosBucket: UInt8 = 0
    var matchingCapabilityID: UInt32 = 0
    var matchingCapability: Bool = false
}

extension ZTNetworkConfig {
    /// 网络规则未决（NO_MATCH，如 BREAK 或无命中）时才依次试各能力集；
    /// 能力集 ACCEPT 合并 TEE 效果（网络集 TEE 为主、能力集 TEE 降为 additional）；
    /// 全部未决最终 DROP（对齐 Go filterFrame）。
    func filterFrame(_ frame: ZTRuleFrame, context: ZTRuleContext) -> ZTRuleDecision {
        var ctx = context
        let decision = evaluateRules(rules, frame: frame, context: &ctx)
        if decision.result != .noMatch { return decision }
        for capability in ctx.capabilities {
            if ctx.inbound && ztAbsDiff(capability.timestamp, timestamp) > credentialTimeMaxDelta { continue }
            // Go 按值传 context：superAccept 不跨规则集继承，每次求值从 false 起。
            var capContext = context
            capContext.superAccept = false
            var capDecision = evaluateRules(capability.rules, frame: frame, context: &capContext)
            if capDecision.result == .accept {
                capDecision.matchingCapabilityID = capability.id
                capDecision.matchingCapability = true
                if let netTee = decision.tee {
                    if let capTee = capDecision.tee {
                        capDecision.additionalTees.append(capTee)
                    }
                    capDecision.tee = netTee
                }
                capDecision.additionalTees = decision.additionalTees + capDecision.additionalTees
                return capDecision
            }
        }
        return ZTRuleDecision(result: .drop, superAccepted: decision.superAccepted)
    }

    private func evaluateRules(_ ruleList: [ZTRule], frame: ZTRuleFrame, context: inout ZTRuleContext) -> ZTRuleDecision {
        var setMatches = true
        var skipDrop = false
        var decision = ZTRuleDecision()
        let localAddress = context.inbound ? context.destinationZT : context.sourceZT
        for rule in ruleList {
            let code = rule.code
            if code <= ZTRule.Action.maxID {
                if !setMatches {
                    if context.inbound, let action = ZTRule.Action(rawValue: code),
                       action == .tee || action == .watch || action == .redirect,
                       let fwd = ZTRule.parseForward(rule.value), fwd.target == localAddress {
                        decision.superAccepted = true
                        context.superAccept = true
                    }
                    setMatches = true
                    continue
                }
                switch code {
                case ZTRule.Action.drop.rawValue:
                    if skipDrop {
                        skipDrop = false
                        continue
                    }
                    decision.result = .drop
                    return decision
                case ZTRule.Action.breakRule.rawValue:
                    decision.result = .noMatch
                    return decision
                case ZTRule.Action.accept.rawValue:
                    decision.result = .accept
                    return decision
                case ZTRule.Action.priority.rawValue:
                    // Go：值合法才记 bucket，但无论值是否合法都 ACCEPT 返回
                    //（C++ 非法值记默认 bucket 4 后同样 ACCEPT，效果一致）。
                    if rule.value.count == 1, let v = rule.value.first, v <= 8 {
                        decision.qosBucket = v
                    }
                    decision.result = .accept
                    return decision
                case ZTRule.Action.tee.rawValue, ZTRule.Action.watch.rawValue, ZTRule.Action.redirect.rawValue:
                    guard let fwd = ZTRule.parseForward(rule.value), fwd.target != context.sourceZT else { continue }
                    if fwd.target == localAddress {
                        if context.inbound {
                            decision.superAccepted = true
                            context.superAccept = true
                            decision.result = .accept
                            return decision
                        }
                        continue
                    }
                    if fwd.target == context.destinationZT { continue }
                    if code == ZTRule.Action.redirect.rawValue {
                        decision.redirect = fwd.target
                        decision.result = .accept
                        return decision
                    }
                    decision.tee = ZTRuleDecision.Tee(target: fwd.target, length: fwd.length,
                                                      watch: code == ZTRule.Action.watch.rawValue)
                    continue
                default:
                    continue
                }
            }
            if !setMatches && rule.type & ZTRule.flagOR == 0 { continue }
            var matched = ruleMatches(rule, frame: frame, context: context)
            if rule.type & ZTRule.flagNOT != 0 { matched = !matched }
            if rule.type & ZTRule.flagOR != 0 {
                setMatches = setMatches || matched
            } else {
                setMatches = setMatches && matched
            }
            if matched && ruleMatchSkipsDrop(rule, context: context) {
                skipDrop = true
            }
        }
        return decision
    }

    /// 出站兼容：远端 tag 缺失时部分标签匹配不直接导致 DROP（对齐 Go ruleMatchSkipsDrop）。
    private func ruleMatchSkipsDrop(_ rule: ZTRule, context: ZTRuleContext) -> Bool {
        let code = rule.code
        if context.superAccept {
            return code >= ZTRule.Match.tagsDifference.rawValue && code <= ZTRule.Match.tagReceiver.rawValue
        }
        let v = [UInt8](rule.value)
        guard v.count == 8 else { return false }
        let id = ZTBE.u32(v, 0)
        switch code {
        case ZTRule.Match.tagsDifference.rawValue, ZTRule.Match.tagsBitwiseAND.rawValue,
             ZTRule.Match.tagsBitwiseOR.rawValue, ZTRule.Match.tagsBitwiseXOR.rawValue,
             ZTRule.Match.tagsEqual.rawValue:
            let localOK = findTag(context.localTags, id: id, remote: false) != nil
            let remoteOK = findTag(context.remoteTags, id: id, remote: true) != nil
            return localOK && !remoteOK && !context.inbound
        case ZTRule.Match.tagReceiver.rawValue:
            let remoteOK = findTag(context.remoteTags, id: id, remote: true) != nil
            return !context.inbound && !remoteOK
        default:
            return false
        }
    }

    private func findTag(_ tags: [ZTTag], id: UInt32, remote: Bool) -> ZTTag? {
        for tag in tags where tag.id == id {
            if remote && ztAbsDiff(tag.timestamp, timestamp) > credentialTimeMaxDelta { return nil }
            return tag
        }
        return nil
    }

    private func ruleMatches(_ rule: ZTRule, frame: ZTRuleFrame, context: ZTRuleContext) -> Bool {
        let code = rule.code
        let not = rule.type & ZTRule.flagNOT != 0
        let notApplicable = not
        let v = [UInt8](rule.value)
        let payload = [UInt8](frame.payload)
        switch code {
        case ZTRule.Match.sourceZTAddress.rawValue, ZTRule.Match.destZTAddress.rawValue:
            guard v.count == 5, let address = ZTAddress(bytes: rule.value) else { return notApplicable }
            return code == ZTRule.Match.sourceZTAddress.rawValue ? address == context.sourceZT : address == context.destinationZT
        case ZTRule.Match.vlanID.rawValue:
            return v.count == 2 && ZTBE.u16(v, 0) == 0
        case ZTRule.Match.vlanPCP.rawValue, ZTRule.Match.vlanDEI.rawValue:
            return v.count == 1 && v[0] == 0
        case ZTRule.Match.macSource.rawValue, ZTRule.Match.macDest.rawValue:
            guard v.count == 6 else { return notApplicable }
            return code == ZTRule.Match.macSource.rawValue
                ? rule.value == frame.sourceMAC : rule.value == frame.destinationMAC
        case ZTRule.Match.ipv4Source.rawValue, ZTRule.Match.ipv4Dest.rawValue:
            guard v.count == 5, frame.etherType == 0x0800, payload.count >= 20, v[4] <= 32 else { return notApplicable }
            let pos = code == ZTRule.Match.ipv4Dest.rawValue ? 16 : 12
            let mask: UInt32 = v[4] == 0 ? 0 : (0xFFFF_FFFF << (32 - v[4]))
            let network = (UInt32(v[0]) << 24 | UInt32(v[1]) << 16 | UInt32(v[2]) << 8 | UInt32(v[3])) & mask
            let addr = (UInt32(payload[pos]) << 24 | UInt32(payload[pos + 1]) << 16 | UInt32(payload[pos + 2]) << 8 | UInt32(payload[pos + 3])) & mask
            return network == addr
        case ZTRule.Match.ipv6Source.rawValue, ZTRule.Match.ipv6Dest.rawValue:
            guard v.count == 17, frame.etherType == 0x86DD, payload.count >= 40, v[16] <= 128 else { return notApplicable }
            let pos = code == ZTRule.Match.ipv6Dest.rawValue ? 24 : 8
            let bits = Int(v[16])
            for i in 0..<16 {
                let byteBits = max(0, min(8, bits - i * 8))
                if byteBits == 0 { break }
                let mask: UInt8 = byteBits == 8 ? 0xFF : UInt8(0xFF << (8 - byteBits))
                if (v[i] & mask) != (payload[pos + i] & mask) { return false }
            }
            return true
        case ZTRule.Match.ipTOS.rawValue:
            guard v.count == 3 else { return notApplicable }
            let tos: UInt8
            if frame.etherType == 0x0800, payload.count >= 20 {
                tos = payload[1]
            } else if frame.etherType == 0x86DD, payload.count >= 40 {
                tos = (payload[0] << 4) | (payload[1] >> 4)
            } else {
                return notApplicable
            }
            let masked = tos & v[0]
            return masked >= v[1] && masked <= v[2]
        case ZTRule.Match.ipProtocol.rawValue:
            guard v.count == 1 else { return notApplicable }
            if frame.etherType == 0x0800 {
                return payload.count >= 20 && payload[9] == v[0]
            }
            let (_, proto, ok) = Self.ipPayload(frame.etherType, payload)
            return ok && proto == v[0]
        case ZTRule.Match.etherType.rawValue:
            return v.count == 2 && ZTBE.u16(v, 0) == frame.etherType
        case ZTRule.Match.icmp.rawValue:
            guard v.count == 3 else { return notApplicable }
            let (pos, proto, ok) = Self.ipPayload(frame.etherType, payload)
            guard ok, proto == 1 || proto == 58,
                  payload.count - pos >= 2, payload[pos] == v[0] else { return notApplicable }
            if v[2] & 1 == 0 {
                // Go/C++ hardYes：仅类型命中即为真；随后 evaluateRules 再按 NOT 取反一次，
                // 带 NOT 且仅类型命中时净结果为真，照 Go 原样。
                return !not
            }
            return payload[pos + 1] == v[1]
        case ZTRule.Match.ipSourcePortRange.rawValue, ZTRule.Match.ipDestPortRange.rawValue:
            guard v.count == 4 else { return notApplicable }
            let (base, proto, ok) = Self.ipPayload(frame.etherType, payload)
            guard ok, proto == 6 || proto == 17 || proto == 132 || proto == 136,
                  payload.count - base > 4 else { return notApplicable }
            let pos = code == ZTRule.Match.ipDestPortRange.rawValue ? base + 2 : base
            let port = ZTBE.u16(payload, pos)
            if frame.etherType == 0x86DD && port == 0 { return false }
            return port >= ZTBE.u16(v, 0) && port <= ZTBE.u16(v, 2)
        case ZTRule.Match.characteristics.rawValue:
            guard v.count == 8 else { return notApplicable }
            let requested = ZTBE.u64(v, 0)
            var characteristics: UInt64 = 0
            if context.inbound { characteristics |= 0x8000_0000_0000_0000 }
            let dst = [UInt8](frame.destinationMAC)
            if dst.count >= 1, dst[0] & 0x01 != 0 { characteristics |= 0x4000_0000_0000_0000 }
            if dst.count == 6, dst.allSatisfy({ $0 == 0xFF }) { characteristics |= 0x2000_0000_0000_0000 }
            let ipAuth: UInt64 = 0x1000_0000_0000_0000
            let macAuth: UInt64 = 0x0800_0000_0000_0000
            if requested & (ipAuth | macAuth) != 0 {
                if requested & ipAuth != 0, Self.ipv6NeighborSolicitation(frame) {
                    characteristics |= ipAuth
                }
                for cert in context.ownership {
                    if context.inbound && ztAbsDiff(cert.timestamp, timestamp) > credentialTimeMaxDelta { continue }
                    if characteristics & macAuth == 0, cert.ownsMAC(frame.sourceMAC) {
                        characteristics |= macAuth
                    }
                    if characteristics & ipAuth == 0,
                       let srcIP = Self.frameSourceIP(frame, payload: payload),
                       Self.certOwnsIP(cert, srcIP) {
                        characteristics |= ipAuth
                    }
                }
            }
            let (tcpPos, tcpProto, tcpOK) = Self.ipPayload(frame.etherType, payload)
            if tcpOK, tcpProto == 6, payload.count - tcpPos > 13 {
                let pos = tcpPos
                characteristics |= UInt64(payload[pos + 13])
                characteristics |= UInt64(payload[pos + 12] & 0x0F) << 8
            }
            return characteristics & requested != 0
        case ZTRule.Match.frameSizeRange.rawValue:
            return v.count == 4 && payload.count >= ZTBE.u16(v, 0) && payload.count <= ZTBE.u16(v, 2)
        case ZTRule.Match.random.rawValue:
            guard v.count == 4 else { return notApplicable }
            // Go 用 crypto/rand 均匀值 <= 阈值；Swift 等价实现（阈值语义一致，非伪随机序列复刻）。
            return UInt32.random(in: UInt32.min...UInt32.max) <= ZTBE.u32(v, 0)
        case ZTRule.Match.tagsDifference.rawValue, ZTRule.Match.tagsBitwiseAND.rawValue,
             ZTRule.Match.tagsBitwiseOR.rawValue, ZTRule.Match.tagsBitwiseXOR.rawValue,
             ZTRule.Match.tagsEqual.rawValue:
            guard v.count == 8 else { return notApplicable }
            let id = ZTBE.u32(v, 0)
            let expected = ZTBE.u32(v, 4)
            guard let localTag = findTag(context.localTags, id: id, remote: false) else { return notApplicable }
            guard let remoteTag = findTag(context.remoteTags, id: id, remote: true) else {
                if context.superAccept || !context.inbound { return !not }
                return notApplicable
            }
            switch code {
            case ZTRule.Match.tagsDifference.rawValue:
                return ztAbsDiff(UInt64(localTag.value), UInt64(remoteTag.value)) <= UInt64(expected)
            case ZTRule.Match.tagsBitwiseAND.rawValue:
                return localTag.value & remoteTag.value == expected
            case ZTRule.Match.tagsBitwiseOR.rawValue:
                return localTag.value | remoteTag.value == expected
            case ZTRule.Match.tagsBitwiseXOR.rawValue:
                return localTag.value ^ remoteTag.value == expected
            default:
                return localTag.value == expected && remoteTag.value == expected
            }
        case ZTRule.Match.tagSender.rawValue, ZTRule.Match.tagReceiver.rawValue:
            guard v.count == 8 else { return notApplicable }
            let id = ZTBE.u32(v, 0)
            let expected = ZTBE.u32(v, 4)
            if context.superAccept { return !not }
            let useRemote = (code == ZTRule.Match.tagSender.rawValue && context.inbound)
                || (code == ZTRule.Match.tagReceiver.rawValue && !context.inbound)
            if useRemote {
                guard let tag = findTag(context.remoteTags, id: id, remote: true) else {
                    if !context.inbound && code == ZTRule.Match.tagReceiver.rawValue { return !not }
                    return notApplicable
                }
                return tag.value == expected
            }
            guard let tag = findTag(context.localTags, id: id, remote: false) else { return false }
            return tag.value == expected
        case ZTRule.Match.integerRange.rawValue:
            return Self.matchIntegerRange(v, payload: payload)
        default:
            return flags & 0x08 != 0
        }
    }

    /// 定位 IPv4/IPv6 传输层载荷（对齐 Go ipPayload，含 IPv6 扩展头链）。
    static func ipPayload(_ etherType: UInt16, _ packet: [UInt8]) -> (pos: Int, proto: UInt8, ok: Bool) {
        if etherType == 0x0800 {
            guard packet.count >= 20 else { return (0, 0, false) }
            let pos = Int(packet[0] & 0x0F) * 4
            return (pos, packet[9], pos <= packet.count)
        }
        guard etherType == 0x86DD, packet.count >= 40 else { return (0, 0, false) }
        var pos = 40
        var proto = packet[6]
        while pos <= packet.count {
            switch proto {
            case 0, 43, 60, 135:
                guard packet.count - pos >= 8 else { return (0, 0, false) }
                proto = packet[pos]
                pos += Int(packet[pos + 1]) * 8 + 8
            default:
                return (pos, proto, pos <= packet.count)
            }
        }
        return (0, 0, false)
    }

    /// IPv6 邻居请求发现（供 CHARACTERISTICS 的 IPAuth 位），对齐 Go ipv6NeighborSolicitation。
    static func ipv6NeighborSolicitation(_ frame: ZTRuleFrame) -> Bool {
        let p = [UInt8](frame.payload)
        return frame.etherType == 0x86DD && p.count >= 64 && p[6] == 58 && p[40] == 135
    }

    private enum FrameSourceIP {
        case v4([UInt8])
        case v6([UInt8])
    }

    private static func frameSourceIP(_ frame: ZTRuleFrame, payload: [UInt8]) -> FrameSourceIP? {
        switch frame.etherType {
        case 0x0800:
            guard payload.count >= 20 else { return nil }
            return .v4(Array(payload[12..<16]))
        case 0x86DD:
            guard payload.count >= 40 else { return nil }
            if payload.count >= 64, payload[6] == 58, payload[40] == 136 {
                return .v6(Array(payload[48..<64]))
            }
            return .v6(Array(payload[8..<24]))
        case 0x0806:
            guard payload.count >= 28 else { return nil }
            return .v4(Array(payload[14..<18]))
        default:
            return nil
        }
    }

    private static func certOwnsIP(_ cert: ZTCertificateOfOwnership, _ ip: FrameSourceIP) -> Bool {
        switch ip {
        case .v4(let b): return cert.ownsIPv4(b)
        case .v6(let b): return cert.ownsIPv6(b)
        }
    }

    /// 对齐 Go matchIntegerRange：19 字节操作数 = [start BE64][endAbs BE64][idx BE16][format]，
    /// format 低 6 位为位宽-1，0x80 为小端（C++ serialize 写 start+end 差值的高 64 位形式，
    /// 此处与 Go 相同地以 uint32 差还原 end）。
    static func matchIntegerRange(_ value: [UInt8], payload: [UInt8]) -> Bool {
        guard value.count == 19 else { return false }
        let start = ZTBE.u64(value, 0)
        let end = start &+ UInt64(UInt32(truncatingIfNeeded: ZTBE.u64(value, 8) &- start))
        var index = ZTBE.u16(value, 16)
        let format = value[18]
        let bits = Int(format & 63) + 1
        let bytes = (bits + 7) / 8
        if format & 0x80 == 0 { index += 8 - bytes }
        var integer: UInt64 = 0
        if index >= 0, index <= payload.count, payload.count - index >= bytes {
            if format & 0x80 == 0 {
                for b in payload[index..<(index + bytes)] { integer = (integer << 8) | UInt64(b) }
            } else {
                for i in (0..<bytes).reversed() { integer = (integer << 8) | UInt64(payload[index + i]) }
            }
        }
        if bits < 64 {
            integer &= (UInt64(1) << UInt64(bits)) - 1
        }
        return integer >= start && integer <= end
    }
}
