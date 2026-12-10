import Foundation
import CommonCrypto
import CryptoKit

// MARK: - 错误

enum OVPNError: LocalizedError {
    case config(String)
    case protocolViolation(String)
    case crypto(String)
    case tls(String)
    case authentication(String)
    case serverTerminated(String)
    case timeout(String)
    case closed

    var errorDescription: String? {
        switch self {
        case .config(let s): return "OpenVPN 配置无效：\(s)"
        case .protocolViolation(let s): return "OpenVPN 协议错误：\(s)"
        case .crypto(let s): return "OpenVPN 加密失败：\(s)"
        case .tls(let s): return "OpenVPN TLS：\(s)"
        case .authentication(let s): return "OpenVPN 认证失败：\(s)"
        case .serverTerminated(let s): return "OpenVPN 服务端终止：\(s)"
        case .timeout(let s): return "OpenVPN 超时：\(s)"
        case .closed: return "OpenVPN 已关闭"
        }
    }
}

// MARK: - 常量

enum OVPN {
    static let keyIDMask: UInt8 = 0x07
    static let opcodeShift: UInt8 = 3
    static let sessionIDSize = 8
    static let reliableAckSize = 8
    /// 单包捎带 ACK 上限，与上游 RELIABLE_ACK_SIZE（reliable.h）一致；
    /// 无 tls-auth/tls-crypt 时的独立 ACK 包仍在 flushAcks 处按 SoftEther 兼容压到 4。
    static let controlSendAckMax = 8
    /// 可靠层初始重传超时（秒）：上游 --tls-timeout 默认 2s（options.c 的
    /// o->tls_timeout=2），init.c 把它灌进 packet_timeout，ssl.c 再以
    /// reliable_set_timeout 设给发送可靠层。本引擎没有 tls-timeout 配置项，
    /// 因此取与上游默认相同的 2s 作为初始值来源。
    static let reliableInitialTimeout: TimeInterval = 2
    /// 指数退避最大左移次数（上游 RELIABLE_MAX_TIMEOUT_SHIFT）：每包间隔
    /// 每次发送后翻倍，封顶 initial << 6 = 64×initial。
    static let reliableMaxTimeoutShift = 6
    static let reliableCapacity = 12
    static let maxTLSControlPayload = 1100
    static let dataTagSize = 16
    static let dataIVSize = 12
    static let cbcIVSize = 16
    static let replayWindow = 64
    static let peerIDUnset: UInt32 = 0xFFFFFF
    static let controlReplayWindow = 64
    static let staticKeySize = 256
    static let keySlotSize = 128
    /// 服务端默认的 lame-duck（旧密钥）过渡窗口
    static let transitionWindow: TimeInterval = 3600
    /// 无 peer 证据时把出向密钥切到新 epoch 的最长等待
    static let authDeferredExpire: TimeInterval = 60
    /// 数据通道 keepalive ping 的固定载荷（OpenVPN PING_STRING）
    static let pingPayload: [UInt8] = [
        0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb,
        0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
    ]

    static func opcodeByte(_ opcode: OVPNOpcode, keyID: UInt8) -> UInt8 {
        (opcode.rawValue << opcodeShift) | (keyID & keyIDMask)
    }

    static func parseOpcode(_ byte: UInt8) -> (opcode: OVPNOpcode?, keyID: UInt8) {
        (OVPNOpcode(rawValue: byte >> opcodeShift), byte & keyIDMask)
    }

    /// OpenVPN 的 key epoch 顺序：0 -> 1 -> ... -> 7 -> 1（0 只用于初始 epoch）
    static func nextKeyID(_ current: UInt8) -> UInt8 {
        let next = (current &+ 1) & keyIDMask
        return next == 0 ? 1 : next
    }
}

enum OVPNOpcode: UInt8 {
    case controlHardResetClientV1 = 1
    case controlHardResetServerV1 = 2
    case controlSoftResetV1 = 3
    case controlV1 = 4
    case ackV1 = 5
    case dataV1 = 6
    case controlHardResetClientV2 = 7
    case controlHardResetServerV2 = 8
    case dataV2 = 9
    case controlHardResetClientV3 = 10
    case controlWKCV1 = 11

    var isControl: Bool {
        switch self {
        case .dataV1, .dataV2: return false
        default: return true
        }
    }

    var hasMessageID: Bool { isControl && self != .ackV1 }

    var name: String {
        switch self {
        case .controlHardResetClientV1: return "P_CONTROL_HARD_RESET_CLIENT_V1"
        case .controlHardResetServerV1: return "P_CONTROL_HARD_RESET_SERVER_V1"
        case .controlSoftResetV1: return "P_CONTROL_SOFT_RESET_V1"
        case .controlV1: return "P_CONTROL_V1"
        case .ackV1: return "P_ACK_V1"
        case .dataV1: return "P_DATA_V1"
        case .dataV2: return "P_DATA_V2"
        case .controlHardResetClientV2: return "P_CONTROL_HARD_RESET_CLIENT_V2"
        case .controlHardResetServerV2: return "P_CONTROL_HARD_RESET_SERVER_V2"
        case .controlHardResetClientV3: return "P_CONTROL_HARD_RESET_CLIENT_V3"
        case .controlWKCV1: return "P_CONTROL_WKC_V1"
        }
    }
}

// MARK: - 字节读写

struct OVPNWriter {
    var bytes: [UInt8] = []

    mutating func u8(_ v: UInt8) { bytes.append(v) }
    mutating func u16(_ v: UInt16) { bytes.append(UInt8(v >> 8)); bytes.append(UInt8(v & 0xFF)) }
    mutating func u32(_ v: UInt32) {
        bytes.append(UInt8((v >> 24) & 0xFF))
        bytes.append(UInt8((v >> 16) & 0xFF))
        bytes.append(UInt8((v >> 8) & 0xFF))
        bytes.append(UInt8(v & 0xFF))
    }
    mutating func append(_ v: [UInt8]) { bytes.append(contentsOf: v) }
}

struct OVPNReader {
    let bytes: [UInt8]
    var offset: Int

    init(_ bytes: [UInt8], offset: Int = 0) {
        self.bytes = bytes
        self.offset = offset
    }

    var remaining: Int { bytes.count - offset }

    mutating func read(_ n: Int) throws -> [UInt8] {
        guard n >= 0, remaining >= n else {
            throw OVPNError.protocolViolation("报文被截断（需要 \(n) 字节，剩 \(remaining)）")
        }
        let out = Array(bytes[offset..<(offset + n)])
        offset += n
        return out
    }

    mutating func u8() throws -> UInt8 {
        guard remaining >= 1 else { throw OVPNError.protocolViolation("报文被截断") }
        let v = bytes[offset]
        offset += 1
        return v
    }

    mutating func u16() throws -> UInt16 {
        let v = try read(2)
        return UInt16(v[0]) << 8 | UInt16(v[1])
    }

    mutating func u32() throws -> UInt32 {
        let v = try read(4)
        return UInt32(v[0]) << 24 | UInt32(v[1]) << 16 | UInt32(v[2]) << 8 | UInt32(v[3])
    }
}

// MARK: - 数据通道算法

enum OVPNCipher: String, CaseIterable {
    case aes128gcm = "AES-128-GCM"
    case aes192gcm = "AES-192-GCM"
    case aes256gcm = "AES-256-GCM"
    case aes128cbc = "AES-128-CBC"
    case aes192cbc = "AES-192-CBC"
    case aes256cbc = "AES-256-CBC"
    case chacha20poly1305 = "CHACHA20-POLY1305"

    static func named(_ raw: String) -> OVPNCipher? {
        let s = raw.trimmingCharacters(in: .whitespaces).uppercased()
        if s == "AES-CBC" { return .aes128cbc }
        return OVPNCipher(rawValue: s)
    }

    var keyLength: Int {
        switch self {
        case .aes256gcm, .aes256cbc, .chacha20poly1305: return 32
        case .aes192gcm, .aes192cbc: return 24
        default: return 16
        }
    }

    var isAEAD: Bool {
        switch self {
        case .aes128gcm, .aes192gcm, .aes256gcm, .chacha20poly1305: return true
        default: return false
        }
    }
}

/// 数据面压缩模式。官方 OpenVPN 有三种互不兼容的压缩帧，不能混用：
/// - `comp-lzo no`：`0xFA` + 包体（无交换，任务里的 `stub`）；
/// - `compress stub` / `compress`：`0xFB` + 包体[1...] + 包体[0]
///   （官方实现带 `COMP_F_SWAP`，见 `stub_compress()`；2.6+ 服务端的
///   `--compress stub` 就是这种）；
/// - `comp-lzo yes|adaptive` / `compress lzo`：发送能压就发 `0x66`+LZO1X，
///   压不小/太短退回 `0xFA`+包体；接收两种都认。
///
/// 2.7 起官方服务端不再在发送侧压缩，但客户端仍必须解压旧服务端
/// （2.6 及更早）发来的 `0x66` 帧，所以 lzo 的收发两个方向都要实现。
enum OVPNCompression: String {
    case none
    /// `comp-lzo no`：`0xFA` 帧，不压缩。
    case stub
    /// `compress stub` / `compress`：交换式 `0xFB` 帧，不压缩。
    case stubSwap
    case lzo

    /// 是否给数据面明文加 1 字节压缩帧。
    var framing: Bool { self != .none }
    /// 发送时是否尝试 LZO 压缩。
    var compressesOutput: Bool { self == .lzo }
    /// 帧首字节是否与包体首字节交换（`compress stub` 的 `COMP_F_SWAP`）。
    var swapsFramingByte: Bool { self == .stubSwap }

    /// 解析配置 / PUSH_REPLY 里的值。返回 nil 表示这个值不认识。
    static func named(_ raw: String) -> OVPNCompression? {
        let fields = raw.trimmingCharacters(in: .whitespaces)
            .lowercased()
            .split(whereSeparator: { $0 == " " })
            .map(String.init)
        guard let first = fields.first else { return OVPNCompression.none }
        // 配置解析传「键 + 值」（`comp-lzo adaptive` / `compress stub`），
        // PUSH_REPLY 里的项也是同一种形式；裸值只在内部构造时出现。
        switch first {
        case "yes", "adaptive": return .lzo
        case "no": return .stub
        case "comp-lzo":
            if fields.count == 1 { return .lzo }
            switch fields[1] {
            case "yes", "adaptive": return .lzo
            case "no": return .stub
            default: return nil
            }
        case "compress":
            if fields.count == 1 { return .stubSwap }
            switch fields[1] {
            case "lzo": return .lzo
            case "stub": return .stubSwap
            default: return nil
            }
        default:
            return nil
        }
    }
}

enum OVPNAuth: String {
    case md5 = "MD5"
    case sha1 = "SHA1"
    case sha256 = "SHA256"
    case sha384 = "SHA384"
    case sha512 = "SHA512"

    static func named(_ raw: String) -> OVPNAuth? {
        var s = raw.trimmingCharacters(in: .whitespaces).uppercased()
        if s == "" { return .sha256 }
        if s == "SHA-1" { s = "SHA1" }
        return OVPNAuth(rawValue: s)
    }

    var tagSize: Int {
        switch self {
        case .md5: return 16
        case .sha1: return 20
        case .sha256: return 32
        case .sha384: return 48
        case .sha512: return 64
        }
    }

    var hmacAlgorithm: CCHmacAlgorithm {
        switch self {
        case .md5: return CCHmacAlgorithm(kCCHmacAlgMD5)
        case .sha1: return CCHmacAlgorithm(kCCHmacAlgSHA1)
        case .sha256: return CCHmacAlgorithm(kCCHmacAlgSHA256)
        case .sha384: return CCHmacAlgorithm(kCCHmacAlgSHA384)
        case .sha512: return CCHmacAlgorithm(kCCHmacAlgSHA512)
        }
    }
}

/// HMAC。OpenVPN 控制通道/数据通道的 MAC 都只用这一种构造。
func ovpnHMAC(_ auth: OVPNAuth, key: [UInt8], chunks: [[UInt8]]) -> [UInt8] {
    var ctx = CCHmacContext()
    key.withUnsafeBytes { raw in
        CCHmacInit(&ctx, auth.hmacAlgorithm, raw.baseAddress, key.count)
    }
    for chunk in chunks where !chunk.isEmpty {
        chunk.withUnsafeBytes { raw in
            CCHmacUpdate(&ctx, raw.baseAddress, chunk.count)
        }
    }
    var out = [UInt8](repeating: 0, count: auth.tagSize)
    out.withUnsafeMutableBytes { raw in
        CCHmacFinal(&ctx, raw.baseAddress)
    }
    return out
}

func ovpnConstantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count { diff |= a[i] ^ b[i] }
    return diff == 0
}

// MARK: - 控制通道保护（tls-auth / tls-crypt / tls-crypt-v2）

protocol OVPNControlCryptor: AnyObject {
    func wrap(header: [UInt8], packetID: UInt32, unixTime: UInt32, plaintext: [UInt8]) throws -> [UInt8]
    func unwrap(_ packet: [UInt8]) throws -> (header: [UInt8], packetID: UInt32, unixTime: UInt32, plaintext: [UInt8])
}

/// --tls-auth：HMAC 覆盖「packet-id + 时间戳 + 头 + 明文」，密钥取自
/// 静态密钥槽里 HMAC 半区的 digest-size 个字节。
final class OVPNTLSAuth: OVPNControlCryptor {
    private let auth: OVPNAuth
    private let encryptKey: [UInt8]
    private let decryptKey: [UInt8]

    init(staticKey: [UInt8], keyDirection: String, auth: OVPNAuth) throws {
        guard staticKey.count == OVPN.staticKeySize else {
            throw OVPNError.config("tls-auth 静态密钥必须是 256 字节，实际 \(staticKey.count)")
        }
        guard ["0", "1", ""].contains(keyDirection) else {
            throw OVPNError.config("key-direction 只能是 0 / 1 / 留空")
        }
        self.auth = auth
        let key0 = Array(staticKey[0..<OVPN.keySlotSize])
        let key1 = Array(staticKey[OVPN.keySlotSize..<OVPN.staticKeySize])
        let encrypt: [UInt8]
        let decrypt: [UInt8]
        switch keyDirection {
        case "1": encrypt = key1; decrypt = key0
        case "0": encrypt = key0; decrypt = key1
        default: encrypt = key0; decrypt = key0
        }
        let n = auth.tagSize
        self.encryptKey = Array(encrypt[64..<(64 + n)])
        self.decryptKey = Array(decrypt[64..<(64 + n)])
    }

    func wrap(header: [UInt8], packetID: UInt32, unixTime: UInt32, plaintext: [UInt8]) throws -> [UInt8] {
        guard header.count == OVPN.sessionIDSize + 1 else {
            throw OVPNError.protocolViolation("控制通道头长度错误")
        }
        var pid = [UInt8]()
        pid.append(contentsOf: ovpnBigEndian(packetID))
        pid.append(contentsOf: ovpnBigEndian(unixTime))
        let tag = ovpnHMAC(auth, key: encryptKey, chunks: [pid, header, plaintext])
        return header + tag + pid + plaintext
    }

    func unwrap(_ packet: [UInt8]) throws -> (header: [UInt8], packetID: UInt32, unixTime: UInt32, plaintext: [UInt8]) {
        let headerSize = OVPN.sessionIDSize + 1
        let minLen = headerSize + auth.tagSize + 8 + 1
        guard packet.count >= minLen else { throw OVPNError.protocolViolation("tls-auth 报文太短") }
        let header = Array(packet[0..<headerSize])
        let tag = Array(packet[headerSize..<(headerSize + auth.tagSize)])
        let pid = Array(packet[(headerSize + auth.tagSize)..<(headerSize + auth.tagSize + 8)])
        let plaintext = Array(packet[(headerSize + auth.tagSize + 8)...])
        let expect = ovpnHMAC(auth, key: decryptKey, chunks: [pid, header, plaintext])
        guard ovpnConstantTimeEqual(tag, expect) else {
            throw OVPNError.crypto("tls-auth 校验失败")
        }
        let packetID = ovpnReadUInt32(pid, 0)
        let unixTime = ovpnReadUInt32(pid, 4)
        return (header, packetID, unixTime, plaintext)
    }
}

/// --tls-crypt：HMAC-SHA256 做完整性，AES-256-CTR 用 HMAC tag 的前 16 字节加密。
final class OVPNTLSCrypt: OVPNControlCryptor {
    private let encryptCipherKey: [UInt8]
    private let encryptHMACKey: [UInt8]
    private let decryptCipherKey: [UInt8]
    private let decryptHMACKey: [UInt8]

    init(staticKey: [UInt8], client: Bool) throws {
        guard staticKey.count == OVPN.staticKeySize else {
            throw OVPNError.config("tls-crypt 静态密钥必须是 256 字节，实际 \(staticKey.count)")
        }
        let key0 = Array(staticKey[0..<OVPN.keySlotSize])
        let key1 = Array(staticKey[OVPN.keySlotSize..<OVPN.staticKeySize])
        let encrypt = client ? key1 : key0
        let decrypt = client ? key0 : key1
        self.encryptCipherKey = Array(encrypt[0..<32])
        self.encryptHMACKey = Array(encrypt[64..<96])
        self.decryptCipherKey = Array(decrypt[0..<32])
        self.decryptHMACKey = Array(decrypt[64..<96])
    }

    func wrap(header: [UInt8], packetID: UInt32, unixTime: UInt32, plaintext: [UInt8]) throws -> [UInt8] {
        guard header.count == OVPN.sessionIDSize + 1 else {
            throw OVPNError.protocolViolation("控制通道头长度错误")
        }
        var ad = header
        ad.append(contentsOf: ovpnBigEndian(packetID))
        ad.append(contentsOf: ovpnBigEndian(unixTime))
        let tag = ovpnHMAC(.sha256, key: encryptHMACKey, chunks: [ad, plaintext])
        let ciphertext = try ovpnAESCTR(key: encryptCipherKey, iv: Array(tag[0..<16]), data: plaintext)
        return ad + tag + ciphertext
    }

    func unwrap(_ packet: [UInt8]) throws -> (header: [UInt8], packetID: UInt32, unixTime: UInt32, plaintext: [UInt8]) {
        let headerSize = OVPN.sessionIDSize + 1
        let adEnd = headerSize + 8
        let tagEnd = adEnd + 32
        guard packet.count >= tagEnd else { throw OVPNError.protocolViolation("tls-crypt 报文太短") }
        let header = Array(packet[0..<headerSize])
        let ad = Array(packet[0..<adEnd])
        let tag = Array(packet[adEnd..<tagEnd])
        let ciphertext = Array(packet[tagEnd...])
        let plaintext = try ovpnAESCTR(key: decryptCipherKey, iv: Array(tag[0..<16]), data: ciphertext)
        let expect = ovpnHMAC(.sha256, key: decryptHMACKey, chunks: [ad, plaintext])
        guard ovpnConstantTimeEqual(tag, expect) else {
            throw OVPNError.crypto("tls-crypt 校验失败")
        }
        let packetID = ovpnReadUInt32(packet, headerSize)
        let unixTime = ovpnReadUInt32(packet, headerSize + 4)
        return (header, packetID, unixTime, plaintext)
    }
}

/// --tls-crypt-v2：控制通道加密与 tls-crypt v1 完全相同；差别是首次
/// hard reset（opcode V3）后面要附加 PEM 里的 wrapped client key。
final class OVPNTLSCryptV2: OVPNControlCryptor {
    let crypt: OVPNTLSCrypt
    let wrappedClientKey: [UInt8]

    init(keyMaterial: [UInt8], wrappedClientKey: [UInt8]) throws {
        guard keyMaterial.count == 256 else {
            throw OVPNError.config("tls-crypt-v2 客户端密钥材料必须是 256 字节")
        }
        guard !wrappedClientKey.isEmpty else {
            throw OVPNError.config("tls-crypt-v2 客户端 PEM 里没有 wrapped key")
        }
        self.crypt = try OVPNTLSCrypt(staticKey: keyMaterial, client: true)
        self.wrappedClientKey = wrappedClientKey
    }

    func wrap(header: [UInt8], packetID: UInt32, unixTime: UInt32, plaintext: [UInt8]) throws -> [UInt8] {
        try crypt.wrap(header: header, packetID: packetID, unixTime: unixTime, plaintext: plaintext)
    }

    func unwrap(_ packet: [UInt8]) throws -> (header: [UInt8], packetID: UInt32, unixTime: UInt32, plaintext: [UInt8]) {
        try crypt.unwrap(packet)
    }
}

// MARK: - 控制包编解码

struct OVPNControlPacket {
    var opcode: OVPNOpcode
    var keyID: UInt8
    var localSession: [UInt8]
    var ackIDs: [UInt32] = []
    var ackRemoteSession: [UInt8] = []
    /// 仅用于本地记录：软重置被接受的时间（不参与序列化）
    var receivedAt: Date?

    var messageID: UInt32 = 0
    var payload: [UInt8] = []

    func encodePlain() throws -> [UInt8] {
        guard opcode.isControl else {
            throw OVPNError.protocolViolation("\(opcode.name) 不是控制包")
        }
        guard ackIDs.count <= OVPN.reliableAckSize else {
            throw OVPNError.protocolViolation("ACK 数量超过 \(OVPN.reliableAckSize)")
        }
        var w = OVPNWriter()
        w.u8(UInt8(ackIDs.count))
        for id in ackIDs { w.u32(id) }
        if !ackIDs.isEmpty {
            var remote = ackRemoteSession
            if remote.count != OVPN.sessionIDSize { remote = [UInt8](repeating: 0, count: OVPN.sessionIDSize) }
            w.append(remote)
        }
        if opcode.hasMessageID {
            w.u32(messageID)
            w.append(payload)
        }
        return w.bytes
    }

    static func decodePlain(opcode: OVPNOpcode, body: [UInt8]) throws -> (ackIDs: [UInt32], ackRemote: [UInt8], messageID: UInt32, payload: [UInt8]) {
        var r = OVPNReader(body)
        let ackCount = Int(try r.u8())
        guard ackCount <= OVPN.reliableAckSize else {
            throw OVPNError.protocolViolation("ACK 数组超过 \(OVPN.reliableAckSize)")
        }
        var acks: [UInt32] = []
        acks.reserveCapacity(ackCount)
        for _ in 0..<ackCount { acks.append(try r.u32()) }
        var remote: [UInt8] = []
        if ackCount > 0 { remote = try r.read(OVPN.sessionIDSize) }
        var messageID: UInt32 = 0
        var payload: [UInt8] = []
        if opcode.hasMessageID {
            messageID = try r.u32()
            payload = r.remaining > 0 ? try r.read(r.remaining) : []
        } else if r.remaining != 0 {
            throw OVPNError.protocolViolation("ACK 包带有多余载荷")
        }
        return (acks, remote, messageID, payload)
    }

    func encode(cryptor: OVPNControlCryptor?, packetID: UInt32, unixTime: UInt32) throws -> [UInt8] {
        let plain = try encodePlain()
        let header = [OVPN.opcodeByte(opcode, keyID: keyID)] + localSession
        if let cryptor {
            return try cryptor.wrap(header: header, packetID: packetID, unixTime: unixTime, plaintext: plain)
        }
        return header + plain
    }

    static func decode(cryptor: OVPNControlCryptor?, packet: [UInt8]) throws -> (packet: OVPNControlPacket, packetID: UInt32, unixTime: UInt32) {
        let headerSize = OVPN.sessionIDSize + 1
        var header: [UInt8]
        var body: [UInt8]
        var packetID: UInt32 = 0
        var unixTime: UInt32 = 0
        if let cryptor {
            let result = try cryptor.unwrap(packet)
            header = result.header
            body = result.plaintext
            packetID = result.packetID
            unixTime = result.unixTime
        } else {
            guard packet.count > headerSize else { throw OVPNError.protocolViolation("控制包太短") }
            header = Array(packet[0..<headerSize])
            body = Array(packet[headerSize...])
        }
        guard header.count == headerSize else {
            throw OVPNError.protocolViolation("控制包头部长度错误")
        }
        let (opcode, keyID) = OVPN.parseOpcode(header[0])
        guard let opcode, opcode.isControl else {
            throw OVPNError.protocolViolation("不是控制 opcode")
        }
        let session = Array(header[1..<headerSize])
        let decoded = try decodePlain(opcode: opcode, body: body)
        let packet = OVPNControlPacket(opcode: opcode,
                                       keyID: keyID,
                                       localSession: session,
                                       ackIDs: decoded.ackIDs,
                                       ackRemoteSession: decoded.ackRemote,
                                       messageID: decoded.messageID,
                                       payload: decoded.payload)
        return (packet, packetID, unixTime)
    }
}

// MARK: - 密钥派生（key method 2）

struct OVPNKeySource {
    var premaster = [UInt8](repeating: 0, count: 48)
    var random1 = [UInt8](repeating: 0, count: 32)
    var random2 = [UInt8](repeating: 0, count: 32)

    static func random() throws -> OVPNKeySource {
        var s = OVPNKeySource()
        s.premaster = try ovpnRandomBytes(48)
        s.random1 = try ovpnRandomBytes(32)
        s.random2 = try ovpnRandomBytes(32)
        return s
    }
}

struct OVPNKeyMaterial {
    var sendCipherKey: [UInt8]
    var sendHMACKey: [UInt8]
    var recvCipherKey: [UInt8]
    var recvHMACKey: [UInt8]
}

/// TLS 明文里的 key-method-2 记录。
struct OVPNKeyMethod2Record {
    var client = OVPNKeySource()
    var server = OVPNKeySource()
    var options = ""
    var username = ""
    var password = ""
    var peerInfo = ""

    func marshalClient() -> [UInt8] {
        var w = OVPNWriter()
        w.u32(0)
        w.u8(2)                        // key method 2
        w.append(client.premaster)
        w.append(client.random1)
        w.append(client.random2)
        w.append(ovpnString(options))
        w.append(ovpnString(username))
        w.append(ovpnString(password))
        w.append(ovpnString(peerInfo))
        return w.bytes
    }
}

enum OVPNKeyMethodParse {
    case complete(OVPNKeyMethod2Record, consumed: Int)
    case incomplete
    case invalid(String)
}

func ovpnParseServerKeyMethod2(_ bytes: [UInt8]) -> OVPNKeyMethodParse {
    guard bytes.count >= 5 + 64 else { return .incomplete }
    if ovpnReadUInt32(bytes, 0) != 0 { return .invalid("key-method 2 前缀不是 0") }
    if bytes[4] & 0x0F != 2 { return .invalid("不支持的 key method \(bytes[4])") }
    var record = OVPNKeyMethod2Record()
    var offset = 5
    record.server.random1 = Array(bytes[offset..<(offset + 32)])
    offset += 32
    record.server.random2 = Array(bytes[offset..<(offset + 32)])
    offset += 32

    guard let (options, next) = ovpnReadString(bytes, at: offset) else {
        return .incomplete
    }
    record.options = options
    offset = next

    // OpenVPN 2.6 会写 username / password / peer-info 三个字符串（即使为空），
    // 但某些版本在 options 之后直接跟 PUSH_REPLY/AUTH_FAILED。后者说明记录已结束。
    for index in 0..<3 {
        if let (value, next) = ovpnReadString(bytes, at: offset) {
            switch index {
            case 0: record.username = value
            case 1: record.password = value
            default: record.peerInfo = value
            }
            offset = next
        } else if ovpnLooksLikeFollowingControl(Array(bytes[offset...])) {
            return .complete(record, consumed: offset)
        } else {
            return .incomplete
        }
    }
    return .complete(record, consumed: offset)
}

func ovpnKeyMethod2Complete(_ bytes: [UInt8]) -> Bool {
    if case .complete = ovpnParseServerKeyMethod2(bytes) { return true }
    return false
}

func ovpnLooksLikeFollowingControl(_ bytes: [UInt8]) -> Bool {
    var b = bytes
    while b.first == 0 { b.removeFirst() }
    guard !b.isEmpty else { return false }
    let prefixes = ["PUSH_REPLY", "AUTH_FAILED", "PUSH_REQUEST", "AUTH_PENDING",
                    "INFO_PRE", "INFO", "RESTART", "HALT", "EXIT", "CR_RESPONSE"]
    for prefix in prefixes {
        let p = Array(prefix.utf8)
        if b.count >= p.count && Array(b[0..<p.count]) == p { return true }
    }
    return false
}

func ovpnReadString(_ bytes: [UInt8], at offset: Int) -> (String, Int)? {
    guard offset + 2 <= bytes.count else { return nil }
    let size = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
    if size == 0 { return ("", offset + 2) }
    guard offset + 2 + size <= bytes.count else { return nil }
    var raw = Array(bytes[(offset + 2)..<(offset + 2 + size)])
    if raw.last == 0 { raw.removeLast() }
    return (String(decoding: raw, as: UTF8.self), offset + 2 + size)
}

func ovpnString(_ s: String) -> [UInt8] {
    guard !s.isEmpty else { return [0, 0] }
    let body = Array(s.utf8)
    let length = body.count + 1
    guard length <= 0xFFFF else { return [0, 0] }
    return [UInt8(length >> 8), UInt8(length & 0xFF)] + body + [0]
}

func ovpnDeriveClientKeyMaterial(sources: OVPNKeyMethod2Record,
                                 clientSession: [UInt8],
                                 serverSession: [UInt8]) throws -> OVPNKeyMaterial {
    guard clientSession.count == OVPN.sessionIDSize, serverSession.count == OVPN.sessionIDSize else {
        throw OVPNError.crypto("session id 长度错误")
    }
    let master = ovpnPRF(secret: sources.client.premaster,
                         label: "OpenVPN master secret",
                         clientSeed: sources.client.random1,
                         serverSeed: sources.server.random1,
                         clientSession: [],
                         serverSession: [],
                         outSize: 48)
    let keyBlock = ovpnPRF(secret: master,
                           label: "OpenVPN key expansion",
                           clientSeed: sources.client.random2,
                           serverSeed: sources.server.random2,
                           clientSession: clientSession,
                           serverSession: serverSession,
                           outSize: 256)
    let c2s = Array(keyBlock[0..<128])
    let s2c = Array(keyBlock[128..<256])
    return OVPNKeyMaterial(sendCipherKey: Array(c2s[0..<64]),
                           sendHMACKey: Array(c2s[64..<128]),
                           recvCipherKey: Array(s2c[0..<64]),
                           recvHMACKey: Array(s2c[64..<128]))
}

/// OpenVPN 的 TLS 1.0 PRF：MD5 与 SHA1 各算一份再异或。
func ovpnPRF(secret: [UInt8], label: String, clientSeed: [UInt8], serverSeed: [UInt8],
             clientSession: [UInt8], serverSession: [UInt8], outSize: Int) -> [UInt8] {
    var seed = Array(label.utf8)
    seed.append(contentsOf: clientSeed)
    seed.append(contentsOf: serverSeed)
    seed.append(contentsOf: clientSession)
    seed.append(contentsOf: serverSession)

    let split = (secret.count + 1) / 2
    let s1 = Array(secret[0..<split])
    let s2 = Array(secret[(secret.count - split)..<secret.count])

    let md5 = ovpnPHash(alg: CCHmacAlgorithm(kCCHmacAlgMD5), digestSize: 16, secret: s1, seed: seed, size: outSize)
    let sha1 = ovpnPHash(alg: CCHmacAlgorithm(kCCHmacAlgSHA1), digestSize: 20, secret: s2, seed: seed, size: outSize)
    return (0..<outSize).map { md5[$0] ^ sha1[$0] }
}

private func ovpnPHash(alg: CCHmacAlgorithm, digestSize: Int, secret: [UInt8], seed: [UInt8], size: Int) -> [UInt8] {
    func hmac(_ key: [UInt8], _ data: [UInt8]) -> [UInt8] {
        var ctx = CCHmacContext()
        key.withUnsafeBytes { CCHmacInit(&ctx, alg, $0.baseAddress, key.count) }
        data.withUnsafeBytes { CCHmacUpdate(&ctx, $0.baseAddress, data.count) }
        var out = [UInt8](repeating: 0, count: digestSize)
        out.withUnsafeMutableBytes { CCHmacFinal(&ctx, $0.baseAddress) }
        return out
    }
    var out: [UInt8] = []
    var a = hmac(secret, seed)
    while out.count < size {
        out.append(contentsOf: hmac(secret, a + seed))
        a = hmac(secret, a)
    }
    return Array(out.prefix(size))
}

// MARK: - 数据通道

final class OVPNDataChannel: @unchecked Sendable {
    let keyID: UInt8
    let cipher: OVPNCipher
    let compression: OVPNCompression
    private let peerID: UInt32
    private let header: [UInt8]
    private let auth: OVPNAuth

    private let aead: OVPNAEADBox?
    private let cbcSendKey: [UInt8]
    private let cbcRecvKey: [UInt8]
    private var cbcEncRef: CCCryptorRef?
    private var cbcDecRef: CCCryptorRef?
    private let cbcDecLock = NSLock()
    private let sendHMACKey: [UInt8]
    private let recvHMACKey: [UInt8]
    private let sendImplicitIV: [UInt8]
    private let recvImplicitIV: [UInt8]

    private let sendLock = NSLock()
    private var sendPacketID: UInt32 = 0

    private let recvLock = NSLock()
    private var recvEvidence = false
    private var recvHighest: UInt32 = 0
    private var recvWindow: UInt64 = 0
    private var recvSeen = false

    init(keys: OVPNKeyMaterial, cipher: OVPNCipher, auth: OVPNAuth, peerID: UInt32, keyID: UInt8,
         compression: OVPNCompression = .none) throws {
        self.keyID = keyID & OVPN.keyIDMask
        self.cipher = cipher
        self.peerID = peerID
        self.auth = auth
        self.compression = compression
        if peerID != OVPN.peerIDUnset {
            self.header = [OVPN.opcodeByte(.dataV2, keyID: keyID),
                           UInt8((peerID >> 16) & 0xFF),
                           UInt8((peerID >> 8) & 0xFF),
                           UInt8(peerID & 0xFF)]
        } else {
            self.header = [OVPN.opcodeByte(.dataV1, keyID: keyID)]
        }

        let sendCipher = Array(keys.sendCipherKey.prefix(cipher.keyLength))
        let recvCipher = Array(keys.recvCipherKey.prefix(cipher.keyLength))
        if cipher.isAEAD {
            self.aead = OVPNAEADBox(cipher: cipher, sendKey: sendCipher, recvKey: recvCipher)
            self.cbcSendKey = []
            self.cbcRecvKey = []
            self.cbcEncRef = nil
            self.cbcDecRef = nil
            self.sendHMACKey = []
            self.recvHMACKey = []
        } else {
            self.aead = nil
            self.cbcSendKey = sendCipher
            self.cbcRecvKey = recvCipher
            self.sendHMACKey = Array(keys.sendHMACKey.prefix(auth.tagSize))
            self.recvHMACKey = Array(keys.recvHMACKey.prefix(auth.tagSize))
            var eRef: CCCryptorRef?
            var dRef: CCCryptorRef?
            let eSt = sendCipher.withUnsafeBytes { kPtr in
                CCCryptorCreate(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
                                CCOptions(0), kPtr.baseAddress, sendCipher.count, nil, &eRef)
            }
            let dSt = recvCipher.withUnsafeBytes { kPtr in
                CCCryptorCreate(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES),
                                CCOptions(0), kPtr.baseAddress, recvCipher.count, nil, &dRef)
            }
            guard eSt == kCCSuccess, dSt == kCCSuccess, eRef != nil, dRef != nil else {
                if let e = eRef { CCCryptorRelease(e) }
                if let d = dRef { CCCryptorRelease(d) }
                throw OVPNError.crypto("AES-CBC CCCryptor 初始化失败")
            }
            self.cbcEncRef = eRef
            self.cbcDecRef = dRef
        }

        self.sendImplicitIV = [UInt8](repeating: 0, count: 4) + Array(keys.sendHMACKey.prefix(8))
        self.recvImplicitIV = [UInt8](repeating: 0, count: 4) + Array(keys.recvHMACKey.prefix(8))
    }

    deinit {
        if let e = cbcEncRef { CCCryptorRelease(e) }
        if let d = cbcDecRef { CCCryptorRelease(d) }
    }

    func markPeerActive() {
        recvLock.lock(); recvEvidence = true; recvLock.unlock()
    }

    var peerActive: Bool {
        recvLock.lock(); defer { recvLock.unlock() }
        return recvEvidence
    }

    func encrypt(_ packet: [UInt8]) throws -> [UInt8] {
        // 加密全程持锁：数据包来自 dispatcher 线程，keepalive ping 来自控制
        // 线程，两者并发时若只锁计数器会拿到重复的 packet id → nonce 重用。
        sendLock.lock()
        defer { sendLock.unlock() }
        let packetID = sendPacketID + 1
        guard packetID < 0xFF00_0000 else {
            throw OVPNError.crypto("数据通道 packet id 用尽，需要重新握手")
        }
        sendPacketID = packetID
        let payload = frameForSend(packet)
        if let aead {
            return try encryptAEAD(aead, packet: payload, packetID: packetID)
        }
        return try encryptCBC(packet: payload, packetID: packetID)
    }

    /// 零中间拷贝 Data 加密快路径：AEAD 与 CBC 均单次预分配输出缓冲，
    /// 复用持久化 CBC CCCryptorRef，消除 [UInt8](packet) 与每包重建 key schedule。
    func encryptData(_ packet: Data) throws -> Data {
        sendLock.lock()
        defer { sendLock.unlock() }
        let packetID = sendPacketID + 1
        guard packetID < 0xFF00_0000 else {
            throw OVPNError.crypto("数据通道 packet id 用尽，需要重新握手")
        }
        sendPacketID = packetID
        if let aead {
            if !compression.framing {
                return try encryptAEADData(aead, plaintext: packet, packetID: packetID)
            }
            let framed = frameForSend([UInt8](packet))
            return try encryptAEADData(aead, plaintext: framed, packetID: packetID)
        }
        if !compression.framing {
            return try encryptCBCData(plaintext: packet, packetID: packetID)
        }
        let payload = frameForSend([UInt8](packet))
        return try encryptCBCData(plaintext: Data(payload), packetID: packetID)
    }

    /// 明文包 → 压缩帧。keepalive ping 也走这条路径（与 OpenVPN 一致：
    /// ping 就是一条普通数据通道包），因此解压后仍然能比对 PING_STRING。
    private func frameForSend(_ packet: [UInt8]) -> [UInt8] {
        guard compression.framing else { return packet }
        if compression.compressesOutput {
            return OVPNLZO.compressFrame(packet)
        }
        if compression.swapsFramingByte {
            return OVPNLZO.swapStubFrame(packet)
        }
        return [OVPNLZO.noCompressByte] + packet
    }

    /// 压缩帧 → 明文包。帧格式损坏时抛错（由 OVPNActiveChannels 丢弃该包）。
    private func unframe(_ payload: [UInt8]) throws -> [UInt8] {
        guard compression.framing else { return payload }
        if compression.swapsFramingByte {
            return try OVPNLZO.unswapStubFrame(payload)
        }
        return try OVPNLZO.decompressFrame(payload)
    }

    private func encryptAEAD(_ box: OVPNAEADBox, packet: [UInt8], packetID: UInt32) throws -> [UInt8] {
        let pidBytes = ovpnBigEndian(packetID)
        let nonce = ovpnNonce(implicit: sendImplicitIV, packetID: packetID)
        let ad = header.count == 4 ? header + pidBytes : pidBytes
        let sealed = try box.seal(packet, nonce: nonce, aad: ad)
        return header + pidBytes + sealed.tag + sealed.ciphertext
    }

    private func encryptAEADData<P: DataProtocol>(_ box: OVPNAEADBox, plaintext: P, packetID: UInt32) throws -> Data {
        let p0 = UInt8((packetID >> 24) & 0xFF)
        let p1 = UInt8((packetID >> 16) & 0xFF)
        let p2 = UInt8((packetID >> 8) & 0xFF)
        let p3 = UInt8(packetID & 0xFF)
        var out = Data(capacity: header.count + 4 + OVPN.dataTagSize + plaintext.count)
        out.append(contentsOf: header)
        var pidTuple: (UInt8, UInt8, UInt8, UInt8) = (p0, p1, p2, p3)
        withUnsafeBytes(of: &pidTuple) { out.append(contentsOf: $0) }
        try Self.withOVPNNonce(implicit: sendImplicitIV, packetID: packetID) { noncePtr in
            if header.count == 4 {
                var ad8: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                    header[0], header[1], header[2], header[3], p0, p1, p2, p3
                )
                try withUnsafeBytes(of: &ad8) { adPtr in
                    try box.seal(plaintext, nonce: noncePtr, aad: adPtr, into: &out)
                }
            } else {
                var ad4: (UInt8, UInt8, UInt8, UInt8) = (p0, p1, p2, p3)
                try withUnsafeBytes(of: &ad4) { adPtr in
                    try box.seal(plaintext, nonce: noncePtr, aad: adPtr, into: &out)
                }
            }
        }
        return out
    }

    private func encryptCBC(packet: [UInt8], packetID: UInt32) throws -> [UInt8] {
        return [UInt8](try encryptCBCData(plaintext: Data(packet), packetID: packetID))
    }

    /// 单次分配 + 持久化 `cbcEncRef` 的 CBC 加密路径：`[header][HMAC(iv||ct)][iv(16)][ct]`。
    private func encryptCBCData(plaintext: Data, packetID: UInt32) throws -> Data {
        guard let ref = cbcEncRef else { throw OVPNError.crypto("AES-CBC 句柄未初始化") }
        let plainCoreLen = 4 + plaintext.count
        let pad = OVPN.cbcIVSize - (plainCoreLen % OVPN.cbcIVSize)
        let padding = pad == 0 ? OVPN.cbcIVSize : pad
        let paddedLen = plainCoreLen + padding
        let hdrLen = header.count
        let tagLen = auth.tagSize
        let ivOffset = hdrLen + tagLen
        let ctOffset = ivOffset + OVPN.cbcIVSize
        let totalLen = ctOffset + paddedLen

        var out = Data(count: totalLen)
        try out.withUnsafeMutableBytes { outRaw in
            let dst = outRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            for i in 0..<hdrLen { dst[i] = header[i] }
            let ivPtr = dst.advanced(by: ivOffset)
            arc4random_buf(ivPtr, OVPN.cbcIVSize)

            // 直接在输出密文区构造 [pid(4) || plaintext || pkcs7]，再原地 AES-CBC 加密。
            let ctPtr = dst.advanced(by: ctOffset)
            ctPtr[0] = UInt8((packetID >> 24) & 0xFF)
            ctPtr[1] = UInt8((packetID >> 16) & 0xFF)
            ctPtr[2] = UInt8((packetID >> 8) & 0xFF)
            ctPtr[3] = UInt8(packetID & 0xFF)
            if !plaintext.isEmpty {
                plaintext.withUnsafeBytes { pRaw in
                    if let pBase = pRaw.baseAddress {
                        _ = memcpy(ctPtr.advanced(by: 4), pBase, plaintext.count)
                    }
                }
            }
            _ = memset(ctPtr.advanced(by: plainCoreLen), Int32(padding), padding)

            let rst = CCCryptorReset(ref, ivPtr)
            guard rst == kCCSuccess else { throw OVPNError.crypto("AES-CBC reset 失败 \(rst)") }
            var moved = 0
            let rc = CCCryptorUpdate(ref, ctPtr, paddedLen, ctPtr, paddedLen, &moved)
            guard rc == kCCSuccess && moved == paddedLen else {
                throw OVPNError.crypto("AES-CBC 加密失败 \(rc)")
            }

            // HMAC(iv || ciphertext) 直接写入 dst[hdrLen..<(hdrLen + tagLen)]
            var ctx = CCHmacContext()
            sendHMACKey.withUnsafeBytes { kRaw in
                CCHmacInit(&ctx, auth.hmacAlgorithm, kRaw.baseAddress, sendHMACKey.count)
            }
            CCHmacUpdate(&ctx, ivPtr, OVPN.cbcIVSize + paddedLen)
            CCHmacFinal(&ctx, dst.advanced(by: hdrLen))
        }
        return out
    }

    /// 返回明文 IP 包；失败时抛错。
    func decrypt(_ packet: [UInt8]) throws -> [UInt8] {
        guard !packet.isEmpty else { throw OVPNError.protocolViolation("空的数据包") }
        let (opcode, _) = OVPN.parseOpcode(packet[0])
        let headerSize: Int
        switch opcode {
        case .dataV1: headerSize = 1
        case .dataV2:
            guard packet.count >= 4 else { throw OVPNError.protocolViolation("P_DATA_V2 缺少 peer id") }
            headerSize = 4
        default:
            throw OVPNError.protocolViolation("不是数据包：\(opcode?.name ?? "?")")
        }

        if let aead {
            guard packet.count >= headerSize + 4 + OVPN.dataTagSize + 1 else {
                throw OVPNError.protocolViolation("数据包太短")
            }
            let pidBytes = Array(packet[headerSize..<(headerSize + 4)])
            let packetID = ovpnReadUInt32(packet, headerSize)
            let tag = Array(packet[(headerSize + 4)..<(headerSize + 4 + OVPN.dataTagSize)])
            let ciphertext = Array(packet[(headerSize + 4 + OVPN.dataTagSize)...])
            let ad = headerSize == 4 ? Array(packet[0..<4]) + pidBytes : pidBytes
            let nonce = ovpnNonce(implicit: recvImplicitIV, packetID: packetID)
            let plain = try aead.open(ciphertext: ciphertext, tag: tag, nonce: nonce, aad: ad)
            try acceptPacketID(packetID)
            return try unframe(plain)
        }
        return [UInt8](try decryptCBCData(Data(packet), headerSize: headerSize))
    }

    /// 零中间拷贝 Data 解密快路径：AEAD 与 CBC 均直接对 Data 切片原地验签并解密。
    func decryptData(_ packet: Data) throws -> Data {
        guard !packet.isEmpty else { throw OVPNError.protocolViolation("空的数据包") }
        let base = packet.startIndex
        let (opcode, _) = OVPN.parseOpcode(packet[base])
        let headerSize: Int
        switch opcode {
        case .dataV1: headerSize = 1
        case .dataV2:
            guard packet.count >= 4 else { throw OVPNError.protocolViolation("P_DATA_V2 缺少 peer id") }
            headerSize = 4
        default:
            throw OVPNError.protocolViolation("不是数据包：\(opcode?.name ?? "?")")
        }
        guard let aead else {
            return try decryptCBCData(packet, headerSize: headerSize)
        }
        let minLen = headerSize + 4 + OVPN.dataTagSize + 1
        guard packet.count >= minLen else {
            throw OVPNError.protocolViolation("数据包太短")
        }
        let pidStart = base + headerSize
        let packetID = (UInt32(packet[pidStart]) << 24)
            | (UInt32(packet[pidStart + 1]) << 16)
            | (UInt32(packet[pidStart + 2]) << 8)
            | UInt32(packet[pidStart + 3])
        let adSlice = headerSize == 4
            ? packet[base..<(base + 8)]
            : packet[pidStart..<(pidStart + 4)]
        let tagStart = pidStart + 4
        let ctStart = tagStart + OVPN.dataTagSize
        let tagSlice = packet[tagStart..<ctStart]
        let ctSlice = packet[ctStart..<packet.endIndex]
        let plain: Data = try Self.withOVPNNonce(implicit: recvImplicitIV, packetID: packetID) { noncePtr in
            try aead.openData(ciphertext: ctSlice, tag: tagSlice, nonce: noncePtr, aad: adSlice)
        }
        try acceptPacketID(packetID)
        if !compression.framing { return plain }
        return Data(try unframe([UInt8](plain)))
    }

    private func decryptCBCData(_ packet: Data, headerSize: Int) throws -> Data {
        let tagLen = auth.tagSize
        let minLen = headerSize + tagLen + OVPN.cbcIVSize + OVPN.cbcIVSize
        guard packet.count >= minLen else {
            throw OVPNError.protocolViolation("CBC 数据包太短")
        }
        let authLen = packet.count - headerSize - tagLen
        let ctLen = authLen - OVPN.cbcIVSize
        guard ctLen > 0, ctLen % OVPN.cbcIVSize == 0 else {
            throw OVPNError.protocolViolation("CBC 密文长度不合法")
        }

        // 1. 栈上计算 HMAC 并常量时间校验，避免复制 authenticated 数组。
        var hmacOK = false
        packet.withUnsafeBytes { pRaw in
            let base = pRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            let tagPtr = base.advanced(by: headerSize)
            let ivPtr = tagPtr.advanced(by: tagLen)
            withUnsafeTemporaryAllocation(of: UInt8.self, capacity: tagLen) { expectBuf in
                var ctx = CCHmacContext()
                recvHMACKey.withUnsafeBytes { kRaw in
                    CCHmacInit(&ctx, auth.hmacAlgorithm, kRaw.baseAddress, recvHMACKey.count)
                }
                CCHmacUpdate(&ctx, ivPtr, authLen)
                CCHmacFinal(&ctx, expectBuf.baseAddress!)
                var diff: UInt8 = 0
                let ePtr = expectBuf.baseAddress!
                for i in 0..<tagLen { diff |= tagPtr[i] ^ ePtr[i] }
                hmacOK = (diff == 0)
            }
        }
        guard hmacOK else {
            throw OVPNError.crypto("CBC 数据包 HMAC 校验失败")
        }

        // 2. 持久化 cbcDecRef 解密到单次分配缓冲并原地校验剥离 PKCS#7。
        var decrypted = Data(count: ctLen)
        try packet.withUnsafeBytes { pRaw in
            let base = pRaw.baseAddress!.assumingMemoryBound(to: UInt8.self)
            let ivPtr = base.advanced(by: headerSize + tagLen)
            let ctPtr = ivPtr.advanced(by: OVPN.cbcIVSize)
            try decrypted.withUnsafeMutableBytes { outRaw in
                cbcDecLock.lock()
                defer { cbcDecLock.unlock() }
                guard let ref = cbcDecRef else { throw OVPNError.crypto("AES-CBC 解密句柄未初始化") }
                let rst = CCCryptorReset(ref, ivPtr)
                guard rst == kCCSuccess else { throw OVPNError.crypto("AES-CBC reset 失败 \(rst)") }
                var moved = 0
                let rc = CCCryptorUpdate(ref, ctPtr, ctLen, outRaw.baseAddress!, ctLen, &moved)
                guard rc == kCCSuccess && moved == ctLen else {
                    throw OVPNError.crypto("AES-CBC 解密失败 \(rc)")
                }
            }
        }
        let padding = Int(decrypted[ctLen - 1])
        guard padding > 0, padding <= OVPN.cbcIVSize, padding <= ctLen else {
            throw OVPNError.protocolViolation("CBC padding 长度不合法")
        }
        for i in (ctLen - padding)..<ctLen where Int(decrypted[i]) != padding {
            throw OVPNError.protocolViolation("CBC padding 内容不合法")
        }
        let plainLen = ctLen - padding
        guard plainLen >= 4 else { throw OVPNError.protocolViolation("CBC 明文缺少 packet id") }
        let packetID = (UInt32(decrypted[0]) << 24) | (UInt32(decrypted[1]) << 16)
            | (UInt32(decrypted[2]) << 8) | UInt32(decrypted[3])
        try acceptPacketID(packetID)
        let payloadSlice = decrypted[4..<plainLen]
        if !compression.framing {
            return Data(payloadSlice)
        }
        return Data(try unframe([UInt8](payloadSlice)))
    }

    private func acceptPacketID(_ packetID: UInt32) throws {
        recvLock.lock(); defer { recvLock.unlock() }
        if !recvSeen {
            recvHighest = packetID
            recvWindow = 1
            recvSeen = true
            return
        }
        if packetID > recvHighest {
            let shift = packetID &- recvHighest
            if shift >= UInt32(OVPN.replayWindow) {
                recvWindow = 1
            } else {
                recvWindow = (recvWindow << UInt64(shift)) | 1
            }
            recvHighest = packetID
            return
        }
        let diff = recvHighest &- packetID
        guard diff < UInt32(OVPN.replayWindow) else {
            throw OVPNError.crypto("重放的数据包 id \(packetID)")
        }
        let mask: UInt64 = 1 << UInt64(diff)
        guard recvWindow & mask == 0 else {
            throw OVPNError.crypto("重放的数据包 id \(packetID)")
        }
        recvWindow |= mask
    }

    private func ovpnNonce(implicit: [UInt8], packetID: UInt32) -> [UInt8] {
        var nonce = implicit
        let pid = ovpnBigEndian(packetID)
        for i in 0..<4 { nonce[i] ^= pid[i] }
        return nonce
    }

    @inline(__always)
    private static func withOVPNNonce<R>(implicit: [UInt8], packetID: UInt32,
                                         _ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        var nonce: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            implicit[0] ^ UInt8((packetID >> 24) & 0xFF),
            implicit[1] ^ UInt8((packetID >> 16) & 0xFF),
            implicit[2] ^ UInt8((packetID >> 8) & 0xFF),
            implicit[3] ^ UInt8(packetID & 0xFF),
            implicit[4], implicit[5], implicit[6], implicit[7],
            implicit[8], implicit[9], implicit[10], implicit[11]
        )
        return try withUnsafeBytes(of: &nonce) { try body($0) }
    }
}

/// CryptoKit 的 AEAD 封装（AES-GCM / ChaCha20-Poly1305）。
private enum OVPNAEADBox {
    case aesGCM(send: SymmetricKey, recv: SymmetricKey)
    case chacha(send: SymmetricKey, recv: SymmetricKey)

    init?(cipher: OVPNCipher, sendKey: [UInt8], recvKey: [UInt8]) {
        let s = SymmetricKey(data: Data(sendKey))
        let r = SymmetricKey(data: Data(recvKey))
        switch cipher {
        case .aes128gcm, .aes192gcm, .aes256gcm: self = .aesGCM(send: s, recv: r)
        case .chacha20poly1305: self = .chacha(send: s, recv: r)
        default: return nil
        }
    }

    func seal(_ plaintext: [UInt8], nonce: [UInt8], aad: [UInt8]) throws -> (ciphertext: [UInt8], tag: [UInt8]) {
        switch self {
        case .aesGCM(let send, _):
            let box = try AES.GCM.seal(plaintext, using: send,
                                       nonce: try AES.GCM.Nonce(data: nonce),
                                       authenticating: aad)
            return (Array(box.ciphertext), Array(box.tag))
        case .chacha(let send, _):
            let box = try ChaChaPoly.seal(plaintext, using: send,
                                          nonce: try ChaChaPoly.Nonce(data: nonce),
                                          authenticating: aad)
            return (Array(box.ciphertext), Array(box.tag))
        }
    }

    func seal<P: DataProtocol, N: DataProtocol, A: DataProtocol>(
        _ plaintext: P, nonce: N, aad: A, into out: inout Data
    ) throws {
        switch self {
        case .aesGCM(let send, _):
            let box = try AES.GCM.seal(plaintext, using: send,
                                       nonce: try AES.GCM.Nonce(data: nonce),
                                       authenticating: aad)
            out.append(box.tag)
            out.append(box.ciphertext)
        case .chacha(let send, _):
            let box = try ChaChaPoly.seal(plaintext, using: send,
                                          nonce: try ChaChaPoly.Nonce(data: nonce),
                                          authenticating: aad)
            out.append(box.tag)
            out.append(box.ciphertext)
        }
    }

    func open(ciphertext: [UInt8], tag: [UInt8], nonce: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        switch self {
        case .aesGCM(_, let recv):
            let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: nonce),
                                            ciphertext: ciphertext, tag: tag)
            return Array(try AES.GCM.open(box, using: recv, authenticating: aad))
        case .chacha(_, let recv):
            let box = try ChaChaPoly.SealedBox(nonce: try ChaChaPoly.Nonce(data: nonce),
                                               ciphertext: ciphertext, tag: tag)
            return Array(try ChaChaPoly.open(box, using: recv, authenticating: aad))
        }
    }

    func openData<C: DataProtocol, T: DataProtocol, N: DataProtocol, A: DataProtocol>(
        ciphertext: C, tag: T, nonce: N, aad: A
    ) throws -> Data {
        switch self {
        case .aesGCM(_, let recv):
            let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: nonce),
                                            ciphertext: ciphertext, tag: tag)
            return try AES.GCM.open(box, using: recv, authenticating: aad)
        case .chacha(_, let recv):
            let box = try ChaChaPoly.SealedBox(nonce: try ChaChaPoly.Nonce(data: nonce),
                                               ciphertext: ciphertext, tag: tag)
            return try ChaChaPoly.open(box, using: recv, authenticating: aad)
        }
    }
}

// MARK: - PUSH_REPLY

struct OVPNPushReply {
    var raw = ""
    var localIP: String?
    var localPrefix: Int?
    var remoteIP: String?
    var routes: [String] = []
    var dns: [String] = []
    var peerID: UInt32 = OVPN.peerIDUnset
    var redirect = false
    var dataCiphers: [String] = []
    var cipher: String?
    var authToken: String?
    var authTokenUser: String?
    var pushContinuation = 0
    var ping: Int?
    var pingRestart: Int?
    var tunMTU: Int?
    var gateway: String?
    /// 压缩协商：PUSH_REPLY 可能带 `comp-lzo [mode]` / `compress <alg>`。
    var compression: OVPNCompression = .none
    /// 服务端是否显式推送了压缩设置（推送优先于本地配置）。
    var pushedCompression = false
    // IPv6（`ifconfig-ipv6` / `route-ipv6` / `tun-ipv6`）
    var ipv6Local: String?
    var ipv6Prefix: Int?
    var ipv6Remote: String?
    var ipv6Routes: [String] = []
    var tunIPv6 = false

    var hasPushReply: Bool { !raw.isEmpty }
}

func ovpnParsePushReply(_ message: String) throws -> OVPNPushReply {
    var text = message
    while text.hasSuffix("\u{0}") { text.removeLast() }
    guard text.hasPrefix("PUSH_REPLY") else {
        throw OVPNError.protocolViolation("不是 PUSH_REPLY：\(text.prefix(32))")
    }
    var reply = OVPNPushReply(raw: text)
    var options = text.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
    if !options.isEmpty, options[0] == "PUSH_REPLY" { options.removeFirst() }

    for option in options {
        let fields = option.split(whereSeparator: { $0 == " " }).map(String.init)
        guard let first = fields.first else { continue }
        switch first {
        case "ifconfig":
            guard fields.count >= 3 else { continue }
            reply.localIP = fields[1]
            if let mask = ovpnIPv4MaskPrefix(fields[2]) {
                reply.localPrefix = mask
            } else {
                // p2p / net30：第二个地址是对端
                reply.localPrefix = 32
                reply.remoteIP = fields[2]
            }
        case "route":
            guard fields.count >= 3, let prefix = ovpnIPv4MaskPrefix(fields[2]) else { continue }
            reply.routes.append("\(fields[1])/\(prefix)")
        case "route-gateway":
            if fields.count >= 2 { reply.gateway = fields[1] }
        case "ifconfig-ipv6":
            guard fields.count >= 2 else { continue }
            let parts = fields[1].split(separator: "/", maxSplits: 1)
            guard let host = parts.first, ovpnIsIPv6(String(host)) else { continue }
            reply.ipv6Local = String(host)
            reply.ipv6Prefix = parts.count > 1 ? Int(parts[1]) ?? 64 : 64
            if fields.count >= 3, ovpnIsIPv6(fields[2]) { reply.ipv6Remote = fields[2] }
            reply.tunIPv6 = true
        case "route-ipv6":
            guard fields.count >= 2 else { continue }
            // 可能是 `route-ipv6 2001:db8::/48` 或 `route-ipv6 2001:db8:: 48`
            let cidr: String
            if fields[1].contains("/") {
                cidr = fields[1]
            } else if fields.count >= 3, let bits = Int(fields[2]) {
                cidr = "\(fields[1])/\(bits)"
            } else {
                cidr = "\(fields[1])/128"
            }
            if ovpnIsIPv6(cidr.split(separator: "/").first.map(String.init) ?? "") {
                reply.ipv6Routes.append(cidr)
            }
            reply.tunIPv6 = true
        case "tun-ipv6":
            reply.tunIPv6 = true
        case "comp-lzo", "compress":
            let value = fields.joined(separator: " ")
            if let compression = OVPNCompression.named(value) {
                reply.compression = compression
            } else {
                // 不认识的压缩算法（lz4 / stub-v2）会让数据面格式完全对不上，
                // 必须在这里明确失败，不能静默按无压缩处理。
                throw OVPNError.config("服务端推送了不支持的压缩设置「\(value)」")
            }
            reply.pushedCompression = true
        case "dhcp-option":
            if fields.count >= 3, fields[1].uppercased() == "DNS" {
                reply.dns.append(fields[2])
            }
        case "peer-id":
            if fields.count >= 2, let id = UInt32(fields[1]), id <= OVPN.peerIDUnset {
                reply.peerID = id
            }
        case "redirect-gateway":
            reply.redirect = true
        case "data-ciphers", "ncp-ciphers":
            if fields.count >= 2 {
                reply.dataCiphers.append(contentsOf: fields[1].split(separator: ":").map(String.init))
            }
        case "cipher":
            if fields.count >= 2 { reply.cipher = fields[1] }
        case "auth-token":
            if fields.count >= 2 { reply.authToken = fields[1] }
        case "auth-token-user":
            if fields.count >= 2 {
                var raw = fields[1]
                let rem = raw.count % 4
                if rem != 0 { raw += String(repeating: "=", count: 4 - rem) }
                if let data = Data(base64Encoded: raw) {
                    reply.authTokenUser = String(decoding: data, as: UTF8.self)
                }
            }
        case "push-continuation":
            if fields.count >= 2 { reply.pushContinuation = Int(fields[1]) ?? 0 }
        case "ping":
            if fields.count >= 2 { reply.ping = Int(fields[1]) }
        case "ping-restart":
            if fields.count >= 2 { reply.pingRestart = Int(fields[1]) }
        case "tun-mtu", "mtu":
            if fields.count >= 2 { reply.tunMTU = Int(fields[1]) }
        default:
            continue
        }
    }
    return reply
}

func ovpnMergePushReply(_ prev: OVPNPushReply?, _ next: OVPNPushReply) -> OVPNPushReply {
    guard var p = prev else { return next }
    if p.localIP == nil { p.localIP = next.localIP }
    if p.localPrefix == nil { p.localPrefix = next.localPrefix }
    if p.remoteIP == nil { p.remoteIP = next.remoteIP }
    if p.gateway == nil { p.gateway = next.gateway }
    for r in next.routes where !p.routes.contains(r) { p.routes.append(r) }
    for d in next.dns where !p.dns.contains(d) { p.dns.append(d) }
    for c in next.dataCiphers where !p.dataCiphers.contains(c) { p.dataCiphers.append(c) }
    if p.peerID == OVPN.peerIDUnset { p.peerID = next.peerID }
    if p.cipher == nil { p.cipher = next.cipher }
    if next.redirect { p.redirect = true }
    if let t = next.authToken { p.authToken = t }
    if let u = next.authTokenUser { p.authTokenUser = u }
    if next.ping != nil { p.ping = next.ping }
    if next.pingRestart != nil { p.pingRestart = next.pingRestart }
    if next.tunMTU != nil { p.tunMTU = next.tunMTU }
    if next.pushedCompression {
        p.compression = next.compression
        p.pushedCompression = true
    }
    if p.ipv6Local == nil { p.ipv6Local = next.ipv6Local }
    if p.ipv6Prefix == nil { p.ipv6Prefix = next.ipv6Prefix }
    if p.ipv6Remote == nil { p.ipv6Remote = next.ipv6Remote }
    for r in next.ipv6Routes where !p.ipv6Routes.contains(r) { p.ipv6Routes.append(r) }
    if next.tunIPv6 { p.tunIPv6 = true }
    if !next.hasPushReply { p.pushContinuation = next.pushContinuation }
    if next.hasPushReply {
        p.raw = next.raw
        p.pushContinuation = next.pushContinuation
    }
    return p
}

/// 把掩码（点分）转前缀长度；不是连续掩码时返回 nil。
func ovpnIPv4MaskPrefix(_ mask: String) -> Int? {
    var addr = in_addr()
    guard mask.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
    let bytes = withUnsafeBytes(of: addr.s_addr) { Array($0) }
    var ones = 0
    var sawZero = false
    for b in bytes {
        var bit = 7
        while bit >= 0 {
            if (b >> UInt8(bit)) & 1 == 1 {
                if sawZero { return nil }
                ones += 1
            } else {
                sawZero = true
            }
            bit -= 1
        }
    }
    return ones
}

func ovpnIsIPv6(_ s: String) -> Bool {
    var addr = in6_addr()
    return s.withCString { inet_pton(AF_INET6, $0, &addr) } == 1
}

func ovpnIPv4(_ s: String) -> in_addr? {
    var addr = in_addr()
    guard s.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
    return addr
}

// MARK: - 小工具

func ovpnBigEndian(_ v: UInt32) -> [UInt8] {
    [UInt8((v >> 24) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
}

func ovpnReadUInt32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
    UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16 |
    UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
}

func ovpnRandomBytes(_ count: Int) throws -> [UInt8] {
    var out = [UInt8](repeating: 0, count: count)
    let status = out.withUnsafeMutableBytes { raw -> Int32 in
        SecRandomCopyBytes(kSecRandomDefault, count, raw.baseAddress!)
    }
    guard status == errSecSuccess else { throw OVPNError.crypto("系统随机数失败 \(status)") }
    return out
}

func ovpnAESCTR(key: [UInt8], iv: [UInt8], data: [UInt8]) throws -> [UInt8] {
    guard iv.count == 16 else { throw OVPNError.crypto("AES-CTR IV 必须是 16 字节") }
    var ref: CCCryptorRef?
    let status = key.withUnsafeBytes { keyRaw in
        iv.withUnsafeBytes { ivRaw in
            CCCryptorCreateWithMode(CCOperation(kCCEncrypt), CCMode(kCCModeCTR),
                                    CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding),
                                    ivRaw.baseAddress, keyRaw.baseAddress, key.count,
                                    nil, 0, 0, CCModeOptions(kCCModeOptionCTR_BE), &ref)
        }
    }
    guard status == kCCSuccess, let ref else { throw OVPNError.crypto("AES-CTR 初始化失败 \(status)") }
    defer { CCCryptorRelease(ref) }
    var out = [UInt8](repeating: 0, count: data.count + 16)
    var moved = 0
    let capacity = out.count
    let rc = data.withUnsafeBytes { inRaw in
        out.withUnsafeMutableBytes { outRaw in
            CCCryptorUpdate(ref, inRaw.baseAddress, data.count, outRaw.baseAddress, capacity, &moved)
        }
    }
    guard rc == kCCSuccess else { throw OVPNError.crypto("AES-CTR 运算失败 \(rc)") }
    return Array(out.prefix(moved))
}

func ovpnAESCBC(key: [UInt8], iv: [UInt8], data: [UInt8], encrypt: Bool) throws -> [UInt8] {
    guard iv.count == 16 else { throw OVPNError.crypto("AES-CBC IV 必须是 16 字节") }
    guard data.count % OVPN.cbcIVSize == 0 else {
        throw OVPNError.crypto("AES-CBC 输入不是分组对齐的")
    }
    var out = [UInt8](repeating: 0, count: data.count + 16)
    var moved = 0
    let capacity = out.count
    let op = encrypt ? CCOperation(kCCEncrypt) : CCOperation(kCCDecrypt)
    // 不能用 kCCOptionPKCS7Padding：OpenVPN 的 padding 是我们自己按 PKCS#7
    // 写进明文的，CommonCrypto 再加一层会多出一整块。
    let status = key.withUnsafeBytes { keyRaw in
        iv.withUnsafeBytes { ivRaw in
            data.withUnsafeBytes { inRaw in
                out.withUnsafeMutableBytes { outRaw in
                    CCCrypt(op, CCAlgorithm(kCCAlgorithmAES), CCOptions(0),
                            keyRaw.baseAddress, key.count, ivRaw.baseAddress,
                            inRaw.baseAddress, data.count,
                            outRaw.baseAddress, capacity, &moved)
                }
            }
        }
    }
    guard status == kCCSuccess else { throw OVPNError.crypto("AES-CBC 运算失败 \(status)") }
    return Array(out.prefix(moved))
}

/// 校验并去掉 OpenVPN CBC 的 PKCS#7 padding。
func ovpnStripPKCS7(_ padded: [UInt8]) throws -> [UInt8] {
    guard !padded.isEmpty, padded.count % OVPN.cbcIVSize == 0 else {
        throw OVPNError.protocolViolation("CBC 明文长度不合法")
    }
    let padding = Int(padded[padded.count - 1])
    guard padding > 0, padding <= OVPN.cbcIVSize, padding <= padded.count else {
        throw OVPNError.protocolViolation("CBC padding 长度不合法")
    }
    for byte in padded[(padded.count - padding)...] where Int(byte) != padding {
        throw OVPNError.protocolViolation("CBC padding 内容不合法")
    }
    return Array(padded[0..<(padded.count - padding)])
}

/// 从 PEM 文本里取指定类型的 DER/内容（用于 tls-crypt-v2 与证书）。
func ovpnPEMBody(_ text: String, type: String) -> [UInt8]? {
    let begin = "-----BEGIN \(type)-----"
    let end = "-----END \(type)-----"
    guard let start = text.range(of: begin), let finish = text.range(of: end, range: start.upperBound..<text.endIndex) else {
        return nil
    }
    let body = text[start.upperBound..<finish.lowerBound]
        .components(separatedBy: .whitespacesAndNewlines)
        .joined()
    guard let data = Data(base64Encoded: body) else { return nil }
    return Array(data)
}

/// 解析 tls-crypt-v2 客户端 PEM：前 256 字节是密钥材料，其余是 wrapped key。
func ovpnDecodeTLSCryptV2ClientKey(_ text: String) -> (keyMaterial: [UInt8], wrappedKey: [UInt8])? {
    guard let body = ovpnPEMBody(text, type: "OpenVPN tls-crypt-v2 client key"), body.count > 256 else {
        return nil
    }
    return (Array(body[0..<256]), Array(body[256...]))
}

/// 解析静态密钥（tls-auth / tls-crypt）：忽略头尾行、注释，十六进制拼接。
func ovpnDecodeStaticKey(_ text: String) throws -> [UInt8] {
    var hex = ""
    for line in text.split(separator: "\n") {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
        if trimmed.hasPrefix("-----BEGIN") || trimmed.hasPrefix("-----END") { continue }
        hex += trimmed
    }
    guard let data = Data(hexString: hex) else {
        throw OVPNError.config("静态密钥不是合法十六进制")
    }
    guard data.count == OVPN.staticKeySize else {
        throw OVPNError.config("静态密钥必须是 256 字节，实际 \(data.count)")
    }
    return Array(data)
}

extension Data {
    init?(hexString: String) {
        let s = hexString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.count % 2 == 0 else { return nil }
        var out = [UInt8]()
        out.reserveCapacity(s.count / 2)
        var index = s.startIndex
        while index < s.endIndex {
            let next = s.index(index, offsetBy: 2)
            guard let byte = UInt8(s[index..<next], radix: 16) else { return nil }
            out.append(byte)
            index = next
        }
        self = Data(out)
    }
}

// MARK: - key method 2 的 options / peer-info 文本

/// 客户端在 key-method-2 里声明的 options。
///
/// 这个字符串不是「随便写写」：服务端会把它和自己算出来的 options 逐项比较，
/// 不一致会拒绝握手。格式与 OpenVPN 的 `--tls-client` 客户端一致
/// （link-mtu 含协议开销，keysize 随 cipher 变化）。
func ovpnInstallScriptOptionsString(proto: String, cipher: OVPNCipher, auth: OVPNAuth,
                                    compression: OVPNCompression,
                                    tunMTU: Int = 1500) -> String {
    let protoName = proto == "tcp" ? "TCPv4_CLIENT" : "UDPv4"
    let keysize = "\(cipher.keyLength * 8)"
    let mtu = max(576, tunMTU)
    let linkMTU = ovpnLinkMTU(cipher: cipher, auth: auth, compression: compression, tunMTU: mtu)
    let comp = compression.framing ? "comp-lzo," : ""
    // AEAD 下 --auth 不参与数据通道，官方客户端在 OCC 里写的是 [null-digest]。
    // 照抄可以避免服务端每 10 秒刷一条 "auth is used inconsistently"。
    let authName = cipher.isAEAD ? "[null-digest]" : auth.rawValue
    return "V4,dev-type tun,link-mtu \(linkMTU),tun-mtu \(mtu),proto \(protoName),"
        + "\(comp)cipher \(cipher.rawValue),auth \(authName),keysize \(keysize),"
        + "key-method 2,tls-client"
}

/// OCC 里 options string 的 `link-mtu`。
///
/// 它是 OpenVPN 的「协议开销」标称值，数值与官方客户端一致才能避免
/// "link-mtu is used inconsistently" 告警。算法取自官方 mtu.c：
/// opcode + packet-id + AEAD tag + 隐式 IV + 块大小（AEAD 才加 IV/块），
/// 压缩帧再 +1。OpenVPN 2.7 的客户端在 AES-256-GCM 下是 1549 / 带压缩 1550。
func ovpnLinkMTU(cipher: OVPNCipher, auth: OVPNAuth, compression: OVPNCompression,
                 tunMTU: Int = 1500) -> Int {
    var overhead = 1                       // opcode
    if cipher.isAEAD {
        overhead += 4                      // packet id
        overhead += 16                     // AEAD tag
        overhead += 12                     // 隐式 IV（GCM / ChaCha20-Poly1305）
        overhead += cipher == .chacha20poly1305 ? 1 : 16   // 加密块大小
    } else {
        overhead += 4                      // packet id（CBC 在明文里）
        overhead += 16                     // IV
        overhead += auth.tagSize           // HMAC
        overhead += 16                     // AES 块大小
    }
    if compression.framing { overhead += 1 }
    return max(576, tunMTU) + overhead
}

/// 客户端在 key-method-2 里声明的对端能力（IV_* 变量）。
func ovpnInstallScriptPeerInfo(cipher: OVPNCipher, dataCiphers: [OVPNCipher],
                               compression: OVPNCompression, extra: [String: String],
                               version: String = "2.6.0") -> String {
    // peer-info 里允许覆盖 IV_VER（mihomo 同样支持）；IV_PROTO / IV_CIPHERS /
    // 压缩相关的 IV_* 是本实现的协议能力，不能被配置覆盖。
    let versionValue = extra["IV_VER"].flatMap { $0.isEmpty ? nil : $0 } ?? version
    var info = "IV_VER=\(versionValue)\n"
    // DATA_V2(1<<1) + REQUEST_PUSH(1<<2) + AUTH_PENDING(1<<4)
    info += "IV_PROTO=22\n"
    switch compression {
    case .lzo, .stub:
        // 官方客户端对 comp-lzo（含 no）宣布 IV_LZO=1。
        info += "IV_LZO=1\n"
    case .stubSwap:
        // `compress stub` 的官方客户端带 COMP_F_ADVERTISE_STUBS_ONLY：
        // 只宣布 stub 能力，不宣布 LZO。
        info += "IV_LZO_STUB=1\n"
    case .none:
        break
    }
    if compression.framing { info += "IV_COMP_STUB=1\n" }
    let ciphers = dataCiphers.isEmpty ? [cipher] : dataCiphers
    info += "IV_CIPHERS=" + ciphers.map(\.rawValue).joined(separator: ":") + "\n"
    // 用户自定义项（IV_HWADDR / UV_* 等）按 key 排序，保证输出确定
    let reserved = ["IV_VER", "IV_PROTO", "IV_CIPHERS", "IV_LZO", "IV_LZO_STUB", "IV_COMP_STUB"]
    for key in extra.keys.sorted() where !reserved.contains(key) && !extra[key]!.isEmpty {
        info += "\(key)=\(extra[key]!)\n"
    }
    return info
}
