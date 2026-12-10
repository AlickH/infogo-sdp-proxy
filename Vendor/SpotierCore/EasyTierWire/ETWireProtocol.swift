import CryptoKit
import Darwin
import Foundation

/// EasyTier v2.6.x 线协议的 Swift 实现（与官方 `easytier-core` 2.6.4 互通）。
///
/// 与 `Vendor/SpotierCore` 原有协议无关：这里逐字节对齐官方 Rust 实现，
/// 包括：
///   - TCP 隧道帧：4 字节小端长度 + 16 字节 `PeerManagerHeader` + payload
///   - 握手：`HandshakeRequest` protobuf，magic `0xd1e1a5e1`，version 1
///   - 网络密钥：Rust `DefaultHasher`（SipHash-1-3，key=0）派生的 32 字节
///     network secret digest 与 16 字节 AES-GCM 密钥
///   - 数据面：AES-128-GCM 就地加密，`ciphertext || tag || nonce(12)`，
///     nonce = 随机 12 字节（官方 `PeerManager` 层，与 Noise 会话无关）
///   - 控制面：`RpcPacket` + `RpcRequest/RpcResponse`，用于 OSPF 路由同步
///
/// 官方在默认配置（未开启 secure mode）下走"legacy handshake + 网络级
/// AES-GCM"，也就是上面这一套；secure mode（Noise_XX）尚未实现。

// MARK: - 错误

enum ETWireError: Error, Equatable, LocalizedError {
    case connectionClosed
    case timeout
    case malformedPacket(String)
    case handshakeRejected(String)
    case socketFailure(String)
    case notRunning

    var errorDescription: String? {
        switch self {
        case .connectionClosed: return "EasyTier 连接已关闭"
        case .timeout: return "EasyTier 连接超时"
        case .malformedPacket(let detail): return "EasyTier 报文格式错误：\(detail)"
        case .handshakeRejected(let detail): return "EasyTier 握手被拒绝：\(detail)"
        case .socketFailure(let detail): return "EasyTier socket 错误：\(detail)"
        case .notRunning: return "EasyTier 引擎未运行"
        }
    }
}

// MARK: - 小端二进制

extension Data {
    mutating func etAppendLE16(_ value: UInt16) {
        append(UInt8(value & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
    }

    mutating func etAppendLE32(_ value: UInt32) {
        append(UInt8(value & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 24) & 0xFF))
    }

    mutating func etAppendLE64(_ value: UInt64) {
        for shift in stride(from: 0, through: 56, by: 8) {
            append(UInt8((value >> UInt64(shift)) & 0xFF))
        }
    }

    func etReadLE32(at offset: Int) -> UInt32 {
        let index = startIndex + offset
        return UInt32(self[index])
            | (UInt32(self[index + 1]) << 8)
            | (UInt32(self[index + 2]) << 16)
            | (UInt32(self[index + 3]) << 24)
    }

    func etReadUInt32BE(at offset: Int) -> UInt32 {
        let index = startIndex + offset
        return (UInt32(self[index]) << 24)
            | (UInt32(self[index + 1]) << 16)
            | (UInt32(self[index + 2]) << 8)
            | UInt32(self[index + 3])
    }
}

// MARK: - SipHash-1-3（与 Rust std DefaultHasher 一致）

/// Rust `std::collections::hash_map::DefaultHasher` 是 SipHash-1-3、
/// 密钥全 0。EasyTier 用它派生 network secret digest 与数据面密钥，
/// 所以必须逐位一致。
struct ETSipHash13 {
    private var v0: UInt64 = 0x736f6d6570736575
    private var v1: UInt64 = 0x646f72616e646f6d
    private var v2: UInt64 = 0x6c7967656e657261
    private var v3: UInt64 = 0x7465646279746573
    private var tail: [UInt8] = []
    private var length: UInt64 = 0

    private static func rotl(_ x: UInt64, _ b: UInt64) -> UInt64 {
        (x << b) | (x >> (64 - b))
    }

    private static func round(_ state: inout (UInt64, UInt64, UInt64, UInt64)) {
        state.0 = state.0 &+ state.1
        state.1 = rotl(state.1, 13)
        state.1 ^= state.0
        state.0 = rotl(state.0, 32)
        state.2 = state.2 &+ state.3
        state.3 = rotl(state.3, 16)
        state.3 ^= state.2
        state.0 = state.0 &+ state.3
        state.3 = rotl(state.3, 21)
        state.3 ^= state.0
        state.2 = state.2 &+ state.1
        state.1 = rotl(state.1, 17)
        state.1 ^= state.2
        state.2 = rotl(state.2, 32)
    }

    private static func littleEndianUInt64(_ bytes: ArraySlice<UInt8>) -> UInt64 {
        var value: UInt64 = 0
        for (index, byte) in bytes.enumerated() {
            value |= UInt64(byte) << (8 * UInt64(index))
        }
        return value
    }

    mutating func write(_ data: Data) {
        write(Array(data))
    }

    mutating func write(_ bytes: [UInt8]) {
        length &+= UInt64(bytes.count)
        tail.append(contentsOf: bytes)
        var offset = 0
        while tail.count - offset >= 8 {
            let m = Self.littleEndianUInt64(tail[offset..<(offset + 8)])
            v3 ^= m
            var state = (v0, v1, v2, v3)
            Self.round(&state)
            (v0, v1, v2, v3) = state
            v0 ^= m
            offset += 8
        }
        if offset > 0 {
            tail.removeFirst(offset)
        }
    }

    /// Rust 的 `finish(&self)` 不改变状态；后续 `write` 从原状态继续。
    func finish() -> UInt64 {
        var state = (v0, v1, v2, v3)
        var block: UInt64 = length << 56
        for (index, byte) in tail.enumerated() {
            block |= UInt64(byte) << (8 * UInt64(index))
        }
        state.3 ^= block
        Self.round(&state)
        state.0 ^= block
        state.2 ^= 0xFF
        Self.round(&state)
        Self.round(&state)
        Self.round(&state)
        return state.0 ^ state.1 ^ state.2 ^ state.3
    }
}

private func be64(_ value: UInt64) -> Data {
    var data = Data()
    data.append(UInt8((value >> 56) & 0xFF))
    data.append(UInt8((value >> 48) & 0xFF))
    data.append(UInt8((value >> 40) & 0xFF))
    data.append(UInt8((value >> 32) & 0xFF))
    data.append(UInt8((value >> 24) & 0xFF))
    data.append(UInt8((value >> 16) & 0xFF))
    data.append(UInt8((value >> 8) & 0xFF))
    data.append(UInt8(value & 0xFF))
    return data
}

enum ETNetworkSecrets {
    /// 官方 `generate_digest_from_str`：name/secret 依次写入同一个
    /// DefaultHasher，每 8 字节一拍，且把已生成的前缀再喂回去。
    static func digest(networkName: String, networkSecret: String) -> Data {
        var hasher = ETSipHash13()
        hasher.write(Data(networkName.utf8))
        hasher.write(Data(networkSecret.utf8))
        var output = Data()
        for _ in 0..<4 {
            output.append(be64(hasher.finish()))
            hasher.write(output)
        }
        return output
    }

    /// 官方 `GlobalCtx::get_128_key`：只用 network secret。
    static func key128(networkSecret: String) -> Data {
        var hasher = ETSipHash13()
        hasher.write(Data(networkSecret.utf8))
        var key = be64(hasher.finish())
        hasher.write(key)
        key.append(be64(hasher.finish()))
        hasher.write(key)
        return key
    }

    /// 官方 `GlobalCtx::get_256_key`：加盐 `"easytier-256bit-key"` 派生 32 字节密钥。
    static func key256(networkSecret: String) -> Data {
        var hasher = ETSipHash13()
        hasher.write(Data(networkSecret.utf8))
        hasher.write(Data("easytier-256bit-key".utf8))
        var key = Data()
        key.reserveCapacity(32)
        for i in 0..<4 {
            if !key.isEmpty {
                hasher.write(key)
            }
            hasher.write([UInt8(i)])
            key.append(be64(hasher.finish()))
        }
        return key
    }
}

// MARK: - 网络级数据面加密（AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305 / None）

enum ETEncryptionAlgorithm: Equatable, Sendable {
    case aesGcm
    case aes256Gcm
    case chacha20
    case none

    static func parse(_ raw: String, disableEncryption: Bool = false) -> ETEncryptionAlgorithm {
        if disableEncryption { return .none }
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "", "aes-gcm", "aes-128-gcm", "aes128":
            return .aesGcm
        case "aes-256-gcm", "aes256":
            return .aes256Gcm
        case "chacha20", "chacha20-poly1305":
            return .chacha20
        case "none", "null", "off", "disabled":
            return .none
        default:
            return .aesGcm
        }
    }

    var canonicalName: String {
        switch self {
        case .aesGcm: return "aes-gcm"
        case .aes256Gcm: return "aes-256-gcm"
        case .chacha20: return "chacha20"
        case .none: return "none"
        }
    }
}

/// 官方 `PeerManager` 层的数据面加密（`--disable-encryption` / `--encryption-algorithm`）。
final class ETNetworkCrypto {
    let algorithm: ETEncryptionAlgorithm
    var isEnabled: Bool { algorithm != .none }
    private let key: SymmetricKey

    init(networkSecret: String, algorithm: ETEncryptionAlgorithm = .aesGcm) {
        self.algorithm = algorithm
        switch algorithm {
        case .aesGcm:
            self.key = SymmetricKey(data: ETNetworkSecrets.key128(networkSecret: networkSecret))
        case .aes256Gcm, .chacha20:
            self.key = SymmetricKey(data: ETNetworkSecrets.key256(networkSecret: networkSecret))
        case .none:
            self.key = SymmetricKey(size: .bits128)
        }
    }

    /// `ciphertext || tag(16) || nonce(12)`，与官方 `StandardAeadTail` 一致。
    func encrypt(_ plaintext: Data) -> Data {
        guard algorithm != .none else { return plaintext }
        let nonceBytes = Data((0..<12).map { _ in UInt8.random(in: 0...255) })
        switch algorithm {
        case .aesGcm, .aes256Gcm:
            guard let nonce = try? AES.GCM.Nonce(data: nonceBytes),
                  let sealed = try? AES.GCM.seal(plaintext, using: key, nonce: nonce) else {
                return plaintext
            }
            var output = Data(capacity: plaintext.count + 28)
            output.append(sealed.ciphertext)
            output.append(sealed.tag)
            output.append(nonceBytes)
            return output
        case .chacha20:
            guard let nonce = try? ChaChaPoly.Nonce(data: nonceBytes),
                  let sealed = try? ChaChaPoly.seal(plaintext, using: key, nonce: nonce) else {
                return plaintext
            }
            var output = Data(capacity: plaintext.count + 28)
            output.append(sealed.ciphertext)
            output.append(sealed.tag)
            output.append(nonceBytes)
            return output
        case .none:
            return plaintext
        }
    }

    func decrypt(_ ciphertext: Data) throws -> Data {
        guard algorithm != .none else { return ciphertext }
        guard ciphertext.count >= 28 else {
            throw ETWireError.malformedPacket("AEAD 载荷过短")
        }
        let base = ciphertext.startIndex
        let textEnd = ciphertext.count - 12
        let tagStart = textEnd - 16
        let cipher = ciphertext[base..<(base + tagStart)]
        let tag = ciphertext[(base + tagStart)..<(base + textEnd)]
        let nonceBytes = ciphertext[(base + textEnd)..<(base + ciphertext.count)]
        do {
            switch algorithm {
            case .aesGcm, .aes256Gcm:
                let nonce = try AES.GCM.Nonce(data: nonceBytes)
                let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: cipher, tag: tag)
                return try AES.GCM.open(box, using: key)
            case .chacha20:
                let nonce = try ChaChaPoly.Nonce(data: nonceBytes)
                let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: cipher, tag: tag)
                return try ChaChaPoly.open(box, using: key)
            case .none:
                return ciphertext
            }
        } catch {
            throw ETWireError.malformedPacket("AEAD 解密失败")
        }
    }
}

// MARK: - PeerManagerHeader

enum ETPacketType: UInt8 {
    case data = 1
    case handshake = 2
    case ping = 4
    case pong = 5
    case rpcRequest = 8
    case rpcResponse = 9
    /// foreign 网络中继封装（官方 `ForeignNetworkPacket=10`）：外层包 payload 为
    /// `ForeignNetworkPacketHeader` + 内层完整 ZC 包（官方 `new_for_foreign_network`）。
    case foreignNetworkPacket = 10
    /// KCP 代理：源节点 → 目的节点的 KCP 段（官方 `KcpSrc=11`）。
    case kcpSrc = 11
    /// KCP 代理：目的节点 → 源节点的 KCP 段（官方 `KcpDst=12`）。
    case kcpDst = 12
    /// secure mode（Noise_XX）握手包，不参与网络级/session 加密。
    case noiseHandshake1 = 13
    case noiseHandshake2 = 14
    case noiseHandshake3 = 15
    /// secure mode 的端到端 relay 握手（Noise_IK），不加密。
    case relayHandshake = 20
    case relayHandshakeAck = 21
}

struct ETPeerHeader: Equatable {
    static let size = 16
    static let encryptedFlag: UInt8 = 0b0000_0001
    /// 官方 `PeerManagerHeaderFlags::COMPRESSED`。
    static let compressedFlag: UInt8 = 0b0001_0000

    var from: UInt32
    var to: UInt32
    var type: UInt8
    var flags: UInt8
    var forwardCounter: UInt8
    var reserved: UInt8
    var length: UInt32

    var isEncrypted: Bool { flags & Self.encryptedFlag != 0 }
    var isCompressed: Bool { flags & Self.compressedFlag != 0 }

    init(
        from: UInt32,
        to: UInt32,
        type: UInt8,
        flags: UInt8 = 0,
        forwardCounter: UInt8 = 0,
        reserved: UInt8 = 0,
        length: UInt32 = 0
    ) {
        self.from = from
        self.to = to
        self.type = type
        self.flags = flags
        self.forwardCounter = forwardCounter
        self.reserved = reserved
        self.length = length
    }

    func encode() -> Data {
        var data = Data()
        data.reserveCapacity(Self.size)
        data.etAppendLE32(from)
        data.etAppendLE32(to)
        data.append(type)
        data.append(flags)
        data.append(forwardCounter)
        data.append(reserved)
        data.etAppendLE32(length)
        return data
    }

    static func decode(_ data: Data) throws -> ETPeerHeader {
        guard data.count >= size else {
            throw ETWireError.malformedPacket("PeerManagerHeader 截断")
        }
        return ETPeerHeader(
            from: data.etReadLE32(at: 0),
            to: data.etReadLE32(at: 4),
            type: data[data.startIndex + 8],
            flags: data[data.startIndex + 9],
            forwardCounter: data[data.startIndex + 10],
            reserved: data[data.startIndex + 11],
            length: data.etReadLE32(at: 12)
        )
    }
}

struct ETPacket {
    var header: ETPeerHeader
    var payload: Data

    func encode() -> Data {
        var output = header.encode()
        output.append(payload)
        return output
    }

    /// 以 **TCP 帧长度** 为准取 payload。
    ///
    /// 官方 `PeerManagerHeader.len` 是加密前的长度：AES-GCM 会在 payload
    /// 尾部追加 tag+nonce（28 字节）但不更新该字段，所以按 `header.length`
    /// 截取会把 AEAD 尾截掉，导致解密失败。
    static func decode(_ data: Data) throws -> ETPacket {
        let header = try ETPeerHeader.decode(data)
        guard data.count >= ETPeerHeader.size else {
            throw ETWireError.malformedPacket("payload 截断")
        }
        let start = data.startIndex + ETPeerHeader.size
        let payload = data.subdata(in: start..<data.endIndex)
        return ETPacket(header: header, payload: payload)
    }
}

/// 官方 `ForeignNetworkPacketHeader`（`tunnel/packet_def.rs`，小端固定 10 字节 + 网络名）：
/// `header_len u16 | dst_peer_id u32 | network_name_offset u16 | network_name_len u16 | name`，
/// 其后紧跟内层完整包（16 字节 PeerManagerHeader + payload）。
enum ETForeignPacket {
    static let fixedHeaderSize = 10

    static func header(dstPeerID: UInt32, networkName: String) -> Data {
        let name = Data(networkName.utf8)
        var data = Data()
        data.reserveCapacity(fixedHeaderSize + name.count)
        data.etAppendLE16(UInt16(fixedHeaderSize + name.count))
        data.etAppendLE32(dstPeerID)
        data.etAppendLE16(UInt16(fixedHeaderSize))
        data.etAppendLE16(UInt16(name.count))
        data.append(name)
        return data
    }

    static func parse(_ payload: Data) -> (dstPeerID: UInt32, networkName: String, inner: Data)? {
        guard payload.count >= fixedHeaderSize else { return nil }
        let headerLength = Int(payload.etReadLE16(at: 0))
        let dstPeerID = payload.etReadLE32(at: 2)
        let nameOffset = Int(payload.etReadLE16(at: 6))
        let nameLength = Int(payload.etReadLE16(at: 8))
        guard headerLength >= fixedHeaderSize, headerLength <= payload.count,
              nameOffset >= fixedHeaderSize, nameOffset + nameLength <= headerLength else {
            return nil
        }
        let base = payload.startIndex
        let nameBytes = payload[(base + nameOffset)..<(base + nameOffset + nameLength)]
        guard let networkName = String(data: Data(nameBytes), encoding: .utf8) else { return nil }
        let inner = Data(payload[(base + headerLength)..<payload.endIndex])
        return (dstPeerID: dstPeerID, networkName: networkName, inner: inner)
    }
}

/// 数据面压缩收包侧（官方 `common/compressor.rs` 的 `decompress` 语义）：
/// COMPRESSED 载荷尾部 1 字节 `CompressorTail.algo`，其余为压缩数据，
/// 解压后长度须与 header.len 一致。发送侧仍不压缩。
enum ETCompressor {
    static let tailSize = 1
    /// 官方 `CompressorAlgo::ZstdDefault`。
    static let zstdAlgo: UInt8 = 1

    /// 非压缩原样返回成功；压缩但算法未知/帧损坏/解码器不可用返回失败原因（调用方丢弃并记日志）。
    static func decompressIfNeeded(
        isCompressed: Bool,
        headerLength: UInt32,
        payload: Data
    ) -> Result<Data, ETWireError> {
        guard isCompressed else { return .success(payload) }
        guard payload.count > tailSize, let algo = payload.last else {
            return .failure(.malformedPacket("COMPRESSED 载荷缺 CompressorTail"))
        }
        guard algo == zstdAlgo else {
            return .failure(.malformedPacket("未知 CompressorAlgo=\(algo)"))
        }
        let compressed = payload.dropLast()
        // zstd 帧 magic 0xFD2FB528（小端序）；非 zstd 帧直接判损坏。
        guard compressed.count >= 4,
              compressed[compressed.startIndex] == 0x28,
              compressed[compressed.startIndex + 1] == 0xB5,
              compressed[compressed.startIndex + 2] == 0x2F,
              compressed[compressed.startIndex + 3] == 0xFD else {
            return .failure(.malformedPacket("zstd 帧头 magic 不符"))
        }
        // 官方包长上限 2000（`max_packet_size`）：headerLength 是压缩前长度，
        // 超过上限必为损坏头，先挡住避免按不可信长度分配/解压。
        guard headerLength > 0, headerLength <= 2000 else {
            return .failure(.malformedPacket("COMPRESSED headerLength=\(headerLength) 非法"))
        }
        var destination = [UInt8](repeating: 0, count: Int(headerLength))
        let result: CLong = compressed.withUnsafeBytes { source in
            destination.withUnsafeMutableBytes { target in
                et_zstd_decompress(
                    target.baseAddress, target.count,
                    source.baseAddress, source.count)
            }
        }
        guard result >= 0 else {
            return .failure(.malformedPacket("zstd 解压失败（帧损坏或解码器不可用）"))
        }
        guard result == CLong(headerLength) else {
            return .failure(.malformedPacket(
                "zstd 解压长度 \(result) 与 headerLength=\(headerLength) 不一致"))
        }
        return .success(Data(destination.prefix(Int(result))))
    }
}

// MARK: - protobuf

enum PBValue: Equatable {
    case varint(UInt64)
    case bytes(Data)
}

struct PBField: Equatable {
    var number: Int
    var value: PBValue
}

struct PBWriter {
    private(set) var data = Data()

    mutating func varint(_ value: UInt64) {
        var v = value
        while true {
            let byte = UInt8(v & 0x7F)
            v >>= 7
            if v == 0 {
                data.append(byte)
                return
            }
            data.append(byte | 0x80)
        }
    }

    mutating func field(_ number: Int, varint value: UInt64) {
        varint(UInt64(number) << 3)
        varint(value)
    }

    mutating func field(_ number: Int, bytes: Data) {
        varint((UInt64(number) << 3) | 2)
        varint(UInt64(bytes.count))
        data.append(bytes)
    }

    mutating func field(_ number: Int, string: String) {
        field(number, bytes: Data(string.utf8))
    }

    mutating func message(_ number: Int, _ body: (inout PBWriter) -> Void) {
        var nested = PBWriter()
        body(&nested)
        field(number, bytes: nested.data)
    }
}

enum PBReader {
    static func parse(_ data: Data) throws -> [PBField] {
        var fields: [PBField] = []
        var index = data.startIndex
        let end = data.endIndex
        while index < end {
            let (key, next) = try readVarint(data, index)
            index = next
            let number = Int(key >> 3)
            let wireType = key & 0x7
            switch wireType {
            case 0:
                let (value, after) = try readVarint(data, index)
                index = after
                fields.append(PBField(number: number, value: .varint(value)))
            case 2:
                let (length, afterLength) = try readVarint(data, index)
                index = afterLength
                guard UInt64(end - index) >= length else {
                    throw ETWireError.malformedPacket("protobuf 长度字段越界")
                }
                let payload = data.subdata(in: index..<(index + Int(length)))
                index += Int(length)
                fields.append(PBField(number: number, value: .bytes(payload)))
            case 5:
                guard end - index >= 4 else {
                    throw ETWireError.malformedPacket("protobuf fixed32 越界")
                }
                var value: UInt64 = 0
                for offset in 0..<4 {
                    value |= UInt64(data[index + offset]) << (8 * UInt64(offset))
                }
                index += 4
                fields.append(PBField(number: number, value: .varint(value)))
            case 1:
                guard end - index >= 8 else {
                    throw ETWireError.malformedPacket("protobuf fixed64 越界")
                }
                var value: UInt64 = 0
                for offset in 0..<8 {
                    value |= UInt64(data[index + offset]) << (8 * UInt64(offset))
                }
                index += 8
                fields.append(PBField(number: number, value: .varint(value)))
            default:
                throw ETWireError.malformedPacket("protobuf 不支持的 wire type \(wireType)")
            }
        }
        return fields
    }

    static func value(_ fields: [PBField], _ number: Int) -> PBValue? {
        fields.last { $0.number == number }?.value
    }

    static func varint(_ fields: [PBField], _ number: Int) -> UInt64? {
        if case .varint(let value)? = value(fields, number) { return value }
        return nil
    }

    static func bytes(_ fields: [PBField], _ number: Int) -> Data? {
        if case .bytes(let value)? = value(fields, number) { return value }
        return nil
    }

    static func string(_ fields: [PBField], _ number: Int) -> String? {
        bytes(fields, number).map { String(decoding: $0, as: UTF8.self) }
    }

    static func all(_ fields: [PBField], _ number: Int) -> [Data] {
        fields.compactMap { field -> Data? in
            guard field.number == number, case .bytes(let value) = field.value else { return nil }
            return value
        }
    }

    private static func readVarint(_ data: Data, _ index: Data.Index) throws -> (UInt64, Data.Index) {
        var value: UInt64 = 0
        var shift: UInt64 = 0
        var cursor = index
        while cursor < data.endIndex {
            let byte = data[cursor]
            value |= UInt64(byte & 0x7F) << shift
            cursor += 1
            if byte & 0x80 == 0 {
                return (value, cursor)
            }
            shift += 7
            if shift >= 64 {
                throw ETWireError.malformedPacket("protobuf varint 溢出")
            }
        }
        throw ETWireError.malformedPacket("protobuf varint 截断")
    }
}

// MARK: - IPv6 工具

enum ETIPv6 {
    static func bytes(_ address: String) -> [UInt8]? {
        var storage = in6_addr()
        guard inet_pton(AF_INET6, address, &storage) == 1 else { return nil }
        return withUnsafeBytes(of: storage) { Array($0) }
    }

    static func string(bytes: [UInt8]) -> String? {
        guard bytes.count == 16 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        var value = in6_addr()
        withUnsafeMutableBytes(of: &value) { raw in
            raw.copyMemory(from: UnsafeRawBufferPointer(start: bytes, count: 16))
        }
        guard inet_ntop(AF_INET6, &value, &buffer, socklen_t(buffer.count)) != nil else {
            return nil
        }
        return String(cString: buffer)
    }

    /// 规范化地址字符串（`inet_pton`+`inet_ntop` 往返）；非法地址返回 nil。
    static func canonical(_ address: String) -> String? {
        bytes(address).flatMap { string(bytes: $0) }
    }

    /// 官方 `common.Ipv6Addr` 的四个 u32 分段（每段为 4 字节的大端值）。
    static func parts(_ address: String) -> [UInt32]? {
        guard let raw = bytes(address) else { return nil }
        var result: [UInt32] = []
        result.reserveCapacity(4)
        for index in 0..<4 {
            let b0 = UInt32(raw[index * 4])
            let b1 = UInt32(raw[index * 4 + 1])
            let b2 = UInt32(raw[index * 4 + 2])
            let b3 = UInt32(raw[index * 4 + 3])
            result.append((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
        }
        return result
    }

    static func string(parts: [UInt32]) -> String? {
        guard parts.count == 4 else { return nil }
        var raw: [UInt8] = []
        for part in parts {
            raw.append(contentsOf: withUnsafeBytes(of: part.bigEndian) { Array($0) })
        }
        return string(bytes: raw)
    }

    /// IPv6 前缀包含判断（按位比较前 `prefixLength` 位）。
    static func cidr(_ cidr: String, contains address: String) -> Bool {
        let pieces = cidr.split(separator: "/", maxSplits: 1).map(String.init)
        guard let network = pieces.first.flatMap(bytes),
              let target = bytes(address) else { return false }
        let length = pieces.count == 2 ? Int(pieces[1]) ?? 128 : 128
        guard (0...128).contains(length) else { return false }
        for index in 0..<16 {
            let bitPosition = index * 8
            if bitPosition + 8 <= length {
                if network[index] != target[index] { return false }
            } else if bitPosition < length {
                let remaining = length - bitPosition
                let mask = UInt8(0xFF) << (8 - remaining)
                if (network[index] & mask) != (target[index] & mask) { return false }
            } else {
                break
            }
        }
        return true
    }
}

// MARK: - IPv4 工具

enum ETIPv4 {
    static func value(_ address: String) -> UInt32? {
        let parts = address.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard let number = UInt32(part), number <= 255 else { return nil }
            value = (value << 8) | number
        }
        return value
    }

    static func string(_ value: UInt32) -> String {
        "\((value >> 24) & 0xFF).\((value >> 16) & 0xFF).\((value >> 8) & 0xFF).\(value & 0xFF)"
    }
}

// MARK: - 官方消息

enum ETProto {
    static let magic: UInt32 = 0xD1E1A5E1
    static let protocolVersion: UInt32 = 1

    struct HandshakeRequest: Equatable {
        var myPeerID: UInt32
        var networkName: String
        var networkSecretDigest: Data
        var version: UInt32 = ETProto.protocolVersion

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(ETProto.magic))
            writer.field(2, varint: UInt64(myPeerID))
            writer.field(3, varint: UInt64(version))
            writer.field(5, string: networkName)
            writer.field(6, bytes: networkSecretDigest)
            return writer.data
        }

        static func decode(_ data: Data) throws -> HandshakeRequest {
            let fields = try PBReader.parse(data)
            guard let magic = PBReader.varint(fields, 1), magic == UInt64(ETProto.magic) else {
                throw ETWireError.handshakeRejected("magic 不匹配")
            }
            guard let peerID = PBReader.varint(fields, 2), peerID <= UInt64(UInt32.max) else {
                throw ETWireError.handshakeRejected("缺少 peer id")
            }
            guard let name = PBReader.string(fields, 5) else {
                throw ETWireError.handshakeRejected("缺少 network name")
            }
            return HandshakeRequest(
                myPeerID: UInt32(peerID),
                networkName: name,
                networkSecretDigest: PBReader.bytes(fields, 6) ?? Data(),
                version: UInt32(PBReader.varint(fields, 3) ?? 1)
            )
        }
    }

    struct IPv4Inet {
        var address: String
        var networkLength: Int

        /// `RoutePeerInfo.ipv4_addr` 是 `common.Ipv4Addr`（只有 addr 字段），
        /// 网络前缀长度在 `RoutePeerInfo.network_length`，不是嵌套的 Ipv4Inet。
        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(ETIPv4.value(address) ?? 0))
            return writer.data
        }

        static func decode(_ data: Data) throws -> IPv4Inet? {
            let fields = try PBReader.parse(data)
            guard let value = PBReader.varint(fields, 1) else { return nil }
            return IPv4Inet(
                address: ETIPv4.string(UInt32(truncatingIfNeeded: value)),
                networkLength: 24
            )
        }
    }

    /// 官方 `common.Ipv6Inet`：`address`（Ipv6Addr 四段 u32）+ `network_length`。
    struct IPv6Inet: Equatable {
        var address: String
        var networkLength: Int

        func encode() -> Data {
            var writer = PBWriter()
            writer.message(1) { address in
                let parts = ETIPv6.parts(self.address) ?? [0, 0, 0, 0]
                for (index, part) in parts.enumerated() {
                    address.field(index + 1, varint: UInt64(part))
                }
            }
            writer.field(2, varint: UInt64(networkLength))
            return writer.data
        }

        static func decode(_ data: Data) throws -> IPv6Inet? {
            let fields = try PBReader.parse(data)
            guard let raw = PBReader.bytes(fields, 1),
                  let inner = try? PBReader.parse(raw) else { return nil }
            let parts = (1...4).map { UInt32(truncatingIfNeeded: PBReader.varint(inner, $0) ?? 0) }
            guard let address = ETIPv6.string(parts: parts) else { return nil }
            let length = PBReader.varint(fields, 2).map { Int($0) } ?? 128
            return IPv6Inet(address: address, networkLength: length)
        }
    }

    /// 官方 `common.PeerFeatureFlag`。
    ///
    /// 源节点在截获 TCP SYN 前查目的 peer 的 `kcp_input`，以及下一跳的
    /// `no_relay_kcp`；任一不支持就走普通 TCP（回退路径）。
    /// `is_public_server` / `avoid_relay_data` 用于公共中继识别与选路惩罚。
    struct PeerFeatureFlag: Equatable {
        var isPublicServer = false
        var avoidRelayData = false
        var kcpInput = false
        var noRelayKCP = false

        func encode() -> Data {
            var writer = PBWriter()
            if isPublicServer { writer.field(1, varint: 1) }
            if avoidRelayData { writer.field(2, varint: 1) }
            if kcpInput { writer.field(3, varint: 1) }
            if noRelayKCP { writer.field(4, varint: 1) }
            return writer.data
        }

        static func decode(_ data: Data) -> PeerFeatureFlag {
            var flag = PeerFeatureFlag()
            guard let fields = try? PBReader.parse(data) else { return flag }
            flag.isPublicServer = (PBReader.varint(fields, 1) ?? 0) != 0
            flag.avoidRelayData = (PBReader.varint(fields, 2) ?? 0) != 0
            flag.kcpInput = (PBReader.varint(fields, 3) ?? 0) != 0
            flag.noRelayKCP = (PBReader.varint(fields, 4) ?? 0) != 0
            return flag
        }
    }

    struct RoutePeerInfo {
        var peerID: UInt32
        var instanceID: UUIDParts
        var cost: UInt32
        var ipv4: IPv4Inet?
        var proxyCIDRs: [String]
        var hostname: String
        var udpNATType: UInt32
        var version: UInt32
        var easytierVersion: String
        var featureFlag: PeerFeatureFlag
        var peerRouteID: UInt64
        var networkLength: UInt32
        /// 官方 `RoutePeerInfo.ipv6_addr`（field 15）：虚拟 IPv6 地址。
        var ipv6: IPv6Inet? = nil
        /// secure mode 的 Noise 静态公钥（官方 `RoutePeerInfo.noise_static_pubkey`，
        /// field 18）。直连与 relay 的 Noise_IK 都靠它拿到对端静态公钥。
        var noiseStaticPublicKey: Data = Data()

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(peerID))
            writer.field(2, bytes: instanceID.encode())
            writer.field(3, varint: UInt64(cost))
            if let ipv4 {
                writer.field(4, bytes: ipv4.encode())
            }
            for cidr in proxyCIDRs {
                writer.field(5, string: cidr)
            }
            writer.field(6, string: hostname)
            writer.field(7, varint: UInt64(udpNATType))
            writer.message(8) { timestamp in
                let now = UInt64(Date().timeIntervalSince1970)
                timestamp.field(1, varint: now)
            }
            writer.field(9, varint: UInt64(version))
            writer.field(10, string: easytierVersion)
            let flagBytes = featureFlag.encode()
            if !flagBytes.isEmpty {
                writer.field(11, bytes: flagBytes)
            }
            writer.field(12, varint: peerRouteID)
            writer.field(13, varint: UInt64(networkLength))
            if let ipv6 {
                writer.field(15, bytes: ipv6.encode())
            }
            if !noiseStaticPublicKey.isEmpty {
                writer.field(18, bytes: noiseStaticPublicKey)
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> RoutePeerInfo {
            let fields = try PBReader.parse(data)
            let peerID = UInt32(truncatingIfNeeded: PBReader.varint(fields, 1) ?? 0)
            let instanceID = PBReader.bytes(fields, 2).flatMap(UUIDParts.init(data:)) ?? UUIDParts.zero
            let cost = UInt32(truncatingIfNeeded: PBReader.varint(fields, 3) ?? 0)
            var ipv4 = try PBReader.bytes(fields, 4).flatMap { try IPv4Inet.decode($0) }
            if var parsed = ipv4,
               let length = PBReader.varint(fields, 13) {
                parsed.networkLength = Int(length)
                ipv4 = parsed
            }
            let proxies = PBReader.all(fields, 5).map { String(decoding: $0, as: UTF8.self) }
            let hostname = PBReader.string(fields, 6) ?? ""
            let udpNAT = UInt32(truncatingIfNeeded: PBReader.varint(fields, 7) ?? 0)
            let version = UInt32(truncatingIfNeeded: PBReader.varint(fields, 9) ?? 0)
            let agentVersion = PBReader.string(fields, 10) ?? ""
            var featureFlag = PeerFeatureFlag()
            if let raw = PBReader.bytes(fields, 11) {
                featureFlag = PeerFeatureFlag.decode(raw)
            }
            let routeID = PBReader.varint(fields, 12) ?? 0
            let networkLength = UInt32(truncatingIfNeeded: PBReader.varint(fields, 13) ?? 24)
            let ipv6 = PBReader.bytes(fields, 15).flatMap { try? IPv6Inet.decode($0) } ?? nil
            let noiseStaticPublicKey = PBReader.bytes(fields, 18) ?? Data()
            return RoutePeerInfo(
                peerID: peerID,
                instanceID: instanceID,
                cost: cost,
                ipv4: ipv4,
                proxyCIDRs: proxies,
                hostname: hostname,
                udpNATType: udpNAT,
                version: version,
                easytierVersion: agentVersion,
                featureFlag: featureFlag,
                peerRouteID: routeID,
                networkLength: networkLength,
                ipv6: ipv6,
                noiseStaticPublicKey: noiseStaticPublicKey
            )
        }
    }

    struct UUIDParts: Equatable {
        var part1: UInt32
        var part2: UInt32
        var part3: UInt32
        var part4: UInt32

        static let zero = UUIDParts(part1: 0, part2: 0, part3: 0, part4: 0)

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(part1))
            writer.field(2, varint: UInt64(part2))
            writer.field(3, varint: UInt64(part3))
            writer.field(4, varint: UInt64(part4))
            return writer.data
        }

        init(part1: UInt32, part2: UInt32, part3: UInt32, part4: UInt32) {
            self.part1 = part1
            self.part2 = part2
            self.part3 = part3
            self.part4 = part4
        }

        init?(data: Data) {
            guard let fields = try? PBReader.parse(data) else { return nil }
            self.init(
                part1: UInt32(truncatingIfNeeded: PBReader.varint(fields, 1) ?? 0),
                part2: UInt32(truncatingIfNeeded: PBReader.varint(fields, 2) ?? 0),
                part3: UInt32(truncatingIfNeeded: PBReader.varint(fields, 3) ?? 0),
                part4: UInt32(truncatingIfNeeded: PBReader.varint(fields, 4) ?? 0)
            )
        }
    }

    struct ConnBitmap {
        struct Entry {
            var peerID: UInt32
            var version: UInt32
        }

        var entries: [Entry]
        var bitmap: Data

        func encode() -> Data {
            var writer = PBWriter()
            for entry in entries {
                writer.message(1) { item in
                    item.field(1, varint: UInt64(entry.peerID))
                    item.field(2, varint: UInt64(entry.version))
                }
            }
            writer.field(2, bytes: bitmap)
            return writer.data
        }
    }

    struct SyncRouteRequest {
        var myPeerID: UInt32
        var mySessionID: UInt64
        var isInitiator: Bool
        var peerInfos: [RoutePeerInfo]
        var connections: ConnBitmap?

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(myPeerID))
            writer.field(2, varint: mySessionID)
            writer.field(3, varint: isInitiator ? 1 : 0)
            if !peerInfos.isEmpty {
                writer.message(4) { infos in
                    for info in peerInfos {
                        infos.field(1, bytes: info.encode())
                    }
                }
            }
            if let connections {
                writer.field(5, bytes: connections.encode())
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> SyncRouteRequest {
            let fields = try PBReader.parse(data)
            var infos: [RoutePeerInfo] = []
            if let raw = PBReader.bytes(fields, 4) {
                let inner = try PBReader.parse(raw)
                for item in PBReader.all(inner, 1) {
                    infos.append(try RoutePeerInfo.decode(item))
                }
            }
            var connections: ConnBitmap?
            if let raw = PBReader.bytes(fields, 5) {
                let inner = try PBReader.parse(raw)
                var entries: [ConnBitmap.Entry] = []
                for item in PBReader.all(inner, 1) {
                    if let sub = try? PBReader.parse(item) {
                        entries.append(ConnBitmap.Entry(
                            peerID: UInt32(truncatingIfNeeded: PBReader.varint(sub, 1) ?? 0),
                            version: UInt32(truncatingIfNeeded: PBReader.varint(sub, 2) ?? 0)
                        ))
                    }
                }
                connections = ConnBitmap(entries: entries, bitmap: PBReader.bytes(inner, 2) ?? Data())
            }
            return SyncRouteRequest(
                myPeerID: UInt32(truncatingIfNeeded: PBReader.varint(fields, 1) ?? 0),
                mySessionID: PBReader.varint(fields, 2) ?? 0,
                isInitiator: (PBReader.varint(fields, 3) ?? 0) != 0,
                peerInfos: infos,
                connections: connections
            )
        }
    }

    struct SyncRouteResponse {
        var isInitiator: Bool
        var sessionID: UInt64

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: isInitiator ? 1 : 0)
            writer.field(2, varint: sessionID)
            return writer.data
        }

        static func decode(_ data: Data) throws -> SyncRouteResponse {
            let fields = try PBReader.parse(data)
            return SyncRouteResponse(
                isInitiator: (PBReader.varint(fields, 1) ?? 0) != 0,
                sessionID: PBReader.varint(fields, 2) ?? 0
            )
        }
    }

    struct RpcDescriptor {
        var domain: String
        var protoName: String
        var serviceName: String
        var methodIndex: UInt32

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, string: domain)
            writer.field(2, string: protoName)
            writer.field(3, string: serviceName)
            writer.field(4, varint: UInt64(methodIndex))
            return writer.data
        }

        static func decode(_ data: Data) throws -> RpcDescriptor {
            let fields = try PBReader.parse(data)
            return RpcDescriptor(
                domain: PBReader.string(fields, 1) ?? "",
                protoName: PBReader.string(fields, 2) ?? "",
                serviceName: PBReader.string(fields, 3) ?? "",
                methodIndex: UInt32(truncatingIfNeeded: PBReader.varint(fields, 4) ?? 0)
            )
        }
    }

    struct RpcPacket {
        var from: UInt32
        var to: UInt32
        var transactionID: Int64
        var descriptor: RpcDescriptor?
        var body: Data
        var isRequest: Bool
        var totalPieces: UInt32
        var pieceIndex: UInt32
        var compressionAlgo: UInt32
        var acceptedCompression: UInt32

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(from))
            writer.field(2, varint: UInt64(to))
            writer.field(3, varint: UInt64(bitPattern: transactionID))
            if let descriptor {
                writer.field(4, bytes: descriptor.encode())
            }
            writer.field(5, bytes: body)
            writer.field(6, varint: isRequest ? 1 : 0)
            if totalPieces != 0 || pieceIndex != 0 {
                writer.field(7, varint: UInt64(totalPieces))
                writer.field(8, varint: UInt64(pieceIndex))
            }
            if compressionAlgo != 0 || acceptedCompression != 0 {
                writer.message(10) { info in
                    info.field(1, varint: UInt64(compressionAlgo))
                    info.field(2, varint: UInt64(acceptedCompression))
                }
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> RpcPacket {
            let fields = try PBReader.parse(data)
            let descriptor = try PBReader.bytes(fields, 4).map { try RpcDescriptor.decode($0) }
            var algo: UInt32 = 0
            var accepted: UInt32 = 0
            if let raw = PBReader.bytes(fields, 10), let inner = try? PBReader.parse(raw) {
                algo = UInt32(truncatingIfNeeded: PBReader.varint(inner, 1) ?? 0)
                accepted = UInt32(truncatingIfNeeded: PBReader.varint(inner, 2) ?? 0)
            }
            return RpcPacket(
                from: UInt32(truncatingIfNeeded: PBReader.varint(fields, 1) ?? 0),
                to: UInt32(truncatingIfNeeded: PBReader.varint(fields, 2) ?? 0),
                transactionID: Int64(bitPattern: PBReader.varint(fields, 3) ?? 0),
                descriptor: descriptor,
                body: PBReader.bytes(fields, 5) ?? Data(),
                isRequest: (PBReader.varint(fields, 6) ?? 1) != 0,
                totalPieces: UInt32(truncatingIfNeeded: PBReader.varint(fields, 7) ?? 0),
                pieceIndex: UInt32(truncatingIfNeeded: PBReader.varint(fields, 8) ?? 0),
                compressionAlgo: algo,
                acceptedCompression: accepted
            )
        }
    }

    struct RpcRequest {
        var request: Data
        var timeoutMilliseconds: Int32

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(2, bytes: request)
            writer.field(3, varint: UInt64(bitPattern: Int64(timeoutMilliseconds)))
            return writer.data
        }

        static func decode(_ data: Data) throws -> RpcRequest {
            let fields = try PBReader.parse(data)
            return RpcRequest(
                request: PBReader.bytes(fields, 2) ?? Data(),
                timeoutMilliseconds: Int32(truncatingIfNeeded: PBReader.varint(fields, 3) ?? 3000)
            )
        }
    }

    struct RpcResponse {
        var response: Data
        var error: Data?

        init(response: Data, error: Data? = nil) {
            self.response = response
            self.error = error
        }

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, bytes: response)
            if let error {
                writer.field(2, bytes: error)
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> RpcResponse {
            let fields = try PBReader.parse(data)
            let error = PBReader.bytes(fields, 2)
            return RpcResponse(response: PBReader.bytes(fields, 1) ?? Data(), error: error)
        }

        var errorDescription: String? {
            guard let error, let fields = try? PBReader.parse(error) else { return nil }
            let kindNames = [
                1: "other", 2: "invalid-method", 3: "invalid-service",
                4: "prost-decode", 5: "prost-encode", 6: "execute",
                7: "malformat", 8: "timeout",
            ]
            for field in fields {
                if case .bytes(let inner) = field.value,
                   let sub = try? PBReader.parse(inner) {
                    let detail = PBReader.string(sub, 1) ?? ""
                    let name = kindNames[field.number] ?? "kind-\(field.number)"
                    return detail.isEmpty ? name : "\(name): \(detail)"
                }
            }
            return "unknown"
        }
    }

    /// 官方 `OspfRouteRpc` 的 descriptor 常量：domain 是 network name，
    /// `proto_name` 与 `service_name` 都是 `OspfRouteRpc`（不是包名）。
    static func ospfDescriptor(networkName: String) -> RpcDescriptor {
        RpcDescriptor(
            domain: networkName,
            protoName: "OspfRouteRpc",
            serviceName: "OspfRouteRpc",
            methodIndex: 1
        )

    }

    /// 官方 `common.SocketAddr`：`oneof ip { Ipv4Addr ipv4 = 1; Ipv6Addr ipv6 = 2; }`
    /// 加 `uint32 port = 3`。只实现 IPv4（与官方 IPv4 打洞路径一致）。
    struct SocketAddr: Equatable {
        var host: String
        var port: UInt16

        var endpoint: TransportEndpoint {
            TransportEndpoint(scheme: "udp", host: host, port: port)
        }

        init(endpoint: TransportEndpoint) {
            host = endpoint.host
            port = endpoint.port
        }

        init(host: String, port: UInt16) {
            self.host = host
            self.port = port
        }

        func encode() -> Data {
            var writer = PBWriter()
            if let parts = ETIPv6.parts(host) {
                writer.message(2) { address in
                    for (index, part) in parts.enumerated() {
                        address.field(index + 1, varint: UInt64(part))
                    }
                }
            } else {
                writer.message(1) { address in
                    address.field(1, varint: UInt64(ETIPv4.value(host) ?? 0))
                }
            }
            writer.field(3, varint: UInt64(port))
            return writer.data
        }

        static func decode(_ data: Data) throws -> SocketAddr? {
            let fields = try PBReader.parse(data)
            guard let port = PBReader.varint(fields, 3) else { return nil }
            if let raw = PBReader.bytes(fields, 1),
               let inner = try? PBReader.parse(raw),
               let value = PBReader.varint(inner, 1) {
                return SocketAddr(
                    host: ETIPv4.string(UInt32(truncatingIfNeeded: value)),
                    port: UInt16(truncatingIfNeeded: port)
                )
            }
            if let raw = PBReader.bytes(fields, 2),
               let inner = try? PBReader.parse(raw) {
                let parts = (1...4).map { UInt32(truncatingIfNeeded: PBReader.varint(inner, $0) ?? 0) }
                let host = ETIPv6.string(parts: parts) ?? "::"
                return SocketAddr(host: host, port: UInt16(truncatingIfNeeded: port))
            }
            return nil
        }
    }

    struct GetIpListResponse {
        var publicIPv4: UInt32?
        var interfaceIPv4s: [UInt32]
        /// 官方 field 3/4：`public_ipv6` / `interface_ipv6s`（Ipv6Addr 四段）。
        var publicIPv6: String? = nil
        var interfaceIPv6s: [String] = []
        var listeners: [String]

        private static func ipv6Message(_ address: String) -> Data {
            var writer = PBWriter()
            let parts = ETIPv6.parts(address) ?? [0, 0, 0, 0]
            for (index, part) in parts.enumerated() {
                writer.field(index + 1, varint: UInt64(part))
            }
            return writer.data
        }

        private static func ipv6String(fromMessage data: Data) -> String? {
            guard let inner = try? PBReader.parse(data) else { return nil }
            let parts = (1...4).map { UInt32(truncatingIfNeeded: PBReader.varint(inner, $0) ?? 0) }
            return ETIPv6.string(parts: parts)
        }

        func encode() -> Data {
            var writer = PBWriter()
            if let publicIPv4 {
                writer.message(1) { address in
                    address.field(1, varint: UInt64(publicIPv4))
                }
            }
            for address in interfaceIPv4s {
                writer.message(2) { item in
                    item.field(1, varint: UInt64(address))
                }
            }
            if let publicIPv6 {
                writer.field(3, bytes: Self.ipv6Message(publicIPv6))
            }
            for address in interfaceIPv6s {
                writer.field(4, bytes: Self.ipv6Message(address))
            }
            for listener in listeners {
                writer.message(5) { url in
                    url.field(1, string: listener)
                }
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> GetIpListResponse {
            let fields = try PBReader.parse(data)
            var publicIPv4: UInt32?
            if let raw = PBReader.bytes(fields, 1),
               let inner = try? PBReader.parse(raw),
               let value = PBReader.varint(inner, 1) {
                publicIPv4 = UInt32(truncatingIfNeeded: value)
            }
            let interfaces = PBReader.all(fields, 2).compactMap { raw -> UInt32? in
                guard let inner = try? PBReader.parse(raw) else { return nil }
                return UInt32(truncatingIfNeeded: PBReader.varint(inner, 1) ?? 0)
            }
            let publicIPv6 = PBReader.bytes(fields, 3).flatMap { ipv6String(fromMessage: $0) }
            let interfaceIPv6s = PBReader.all(fields, 4).compactMap { ipv6String(fromMessage: $0) }
            let listeners = PBReader.all(fields, 5).compactMap { raw -> String? in
                guard let inner = try? PBReader.parse(raw) else { return nil }
                return PBReader.string(inner, 1)
            }
            return GetIpListResponse(
                publicIPv4: publicIPv4,
                interfaceIPv4s: interfaces,
                publicIPv6: publicIPv6,
                interfaceIPv6s: interfaceIPv6s,
                listeners: listeners
            )
        }
    }

    struct SendUdpHolePunchPacketRequest {
        var connectorAddr: SocketAddr
        var listenerPort: UInt32

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, bytes: connectorAddr.encode())
            writer.field(2, varint: UInt64(listenerPort))
            return writer.data
        }

        static func decode(_ data: Data) throws -> SendUdpHolePunchPacketRequest? {
            let fields = try PBReader.parse(data)
            guard let raw = PBReader.bytes(fields, 1),
                  let connectorAddr = try SocketAddr.decode(raw) else { return nil }
            return SendUdpHolePunchPacketRequest(
                connectorAddr: connectorAddr,
                listenerPort: UInt32(truncatingIfNeeded: PBReader.varint(fields, 2) ?? 0)
            )
        }
    }

    struct SelectPunchListenerRequest {
        var forceNew: Bool
        var preferPortMapping: Bool

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: forceNew ? 1 : 0)
            writer.field(2, varint: preferPortMapping ? 1 : 0)
            return writer.data
        }

        static func decode(_ data: Data) throws -> SelectPunchListenerRequest {
            let fields = try PBReader.parse(data)
            return SelectPunchListenerRequest(
                forceNew: (PBReader.varint(fields, 1) ?? 0) != 0,
                preferPortMapping: (PBReader.varint(fields, 2) ?? 0) != 0
            )
        }
    }

    struct SelectPunchListenerResponse {
        var listenerMappedAddr: SocketAddr?

        func encode() -> Data {
            var writer = PBWriter()
            if let listenerMappedAddr {
                writer.field(1, bytes: listenerMappedAddr.encode())
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> SelectPunchListenerResponse {
            let fields = try PBReader.parse(data)
            let address = try PBReader.bytes(fields, 1).flatMap { try SocketAddr.decode($0) }
            return SelectPunchListenerResponse(listenerMappedAddr: address)
        }
    }

    struct SendPunchPacketConeRequest {
        var listenerMappedAddr: SocketAddr?
        var destAddr: SocketAddr?
        var transactionID: UInt32
        var packetCountPerBatch: UInt32
        var packetBatchCount: UInt32
        var packetIntervalMs: UInt32

        func encode() -> Data {
            var writer = PBWriter()
            if let listenerMappedAddr {
                writer.field(1, bytes: listenerMappedAddr.encode())
            }
            if let destAddr {
                writer.field(2, bytes: destAddr.encode())
            }
            writer.field(3, varint: UInt64(transactionID))
            writer.field(4, varint: UInt64(packetCountPerBatch))
            writer.field(5, varint: UInt64(packetBatchCount))
            writer.field(6, varint: UInt64(packetIntervalMs))
            return writer.data
        }

        static func decode(_ data: Data) throws -> SendPunchPacketConeRequest {
            let fields = try PBReader.parse(data)
            let listener = try PBReader.bytes(fields, 1).flatMap { try SocketAddr.decode($0) }
            let dest = try PBReader.bytes(fields, 2).flatMap { try SocketAddr.decode($0) }
            return SendPunchPacketConeRequest(
                listenerMappedAddr: listener,
                destAddr: dest,
                transactionID: UInt32(truncatingIfNeeded: PBReader.varint(fields, 3) ?? 0),
                packetCountPerBatch: UInt32(truncatingIfNeeded: PBReader.varint(fields, 4) ?? 0),
                packetBatchCount: UInt32(truncatingIfNeeded: PBReader.varint(fields, 5) ?? 0),
                packetIntervalMs: UInt32(truncatingIfNeeded: PBReader.varint(fields, 6) ?? 0)
            )
        }
    }

    struct SendPunchPacketHardSymRequest {
        var listenerMappedAddr: SocketAddr?
        var publicIPs: [UInt32]
        var transactionID: UInt32
        var portIndex: UInt32
        var round: UInt32

        func encode() -> Data {
            var writer = PBWriter()
            if let listenerMappedAddr {
                writer.field(1, bytes: listenerMappedAddr.encode())
            }
            for address in publicIPs {
                writer.message(2) { item in
                    item.field(1, varint: UInt64(address))
                }
            }
            writer.field(3, varint: UInt64(transactionID))
            writer.field(4, varint: UInt64(portIndex))
            writer.field(5, varint: UInt64(round))
            return writer.data
        }

        static func decode(_ data: Data) throws -> SendPunchPacketHardSymRequest {
            let fields = try PBReader.parse(data)
            let listener = try PBReader.bytes(fields, 1).flatMap { try SocketAddr.decode($0) }
            let addresses = PBReader.all(fields, 2).compactMap { raw -> UInt32? in
                guard let inner = try? PBReader.parse(raw) else { return nil }
                return UInt32(truncatingIfNeeded: PBReader.varint(inner, 1) ?? 0)
            }
            return SendPunchPacketHardSymRequest(
                listenerMappedAddr: listener,
                publicIPs: addresses,
                transactionID: UInt32(truncatingIfNeeded: PBReader.varint(fields, 3) ?? 0),
                portIndex: UInt32(truncatingIfNeeded: PBReader.varint(fields, 4) ?? 0),
                round: UInt32(truncatingIfNeeded: PBReader.varint(fields, 5) ?? 0)
            )
        }
    }

    struct SendPunchPacketHardSymResponse {
        var nextPortIndex: UInt32

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(nextPortIndex))
            return writer.data
        }

        static func decode(_ data: Data) throws -> SendPunchPacketHardSymResponse {
            let fields = try PBReader.parse(data)
            return SendPunchPacketHardSymResponse(
                nextPortIndex: UInt32(truncatingIfNeeded: PBReader.varint(fields, 1) ?? 0)
            )
        }
    }

    struct SendPunchPacketEasySymRequest {
        var listenerMappedAddr: SocketAddr?
        var publicIPs: [UInt32]
        var transactionID: UInt32
        var basePortNum: UInt32
        var maxPortNum: UInt32
        var isIncremental: Bool

        func encode() -> Data {
            var writer = PBWriter()
            if let listenerMappedAddr {
                writer.field(1, bytes: listenerMappedAddr.encode())
            }
            for address in publicIPs {
                writer.message(2) { item in
                    item.field(1, varint: UInt64(address))
                }
            }
            writer.field(3, varint: UInt64(transactionID))
            writer.field(4, varint: UInt64(basePortNum))
            writer.field(5, varint: UInt64(maxPortNum))
            writer.field(6, varint: isIncremental ? 1 : 0)
            return writer.data
        }

        static func decode(_ data: Data) throws -> SendPunchPacketEasySymRequest {
            let fields = try PBReader.parse(data)
            let listener = try PBReader.bytes(fields, 1).flatMap { try SocketAddr.decode($0) }
            let addresses = PBReader.all(fields, 2).compactMap { raw -> UInt32? in
                guard let inner = try? PBReader.parse(raw) else { return nil }
                return UInt32(truncatingIfNeeded: PBReader.varint(inner, 1) ?? 0)
            }
            return SendPunchPacketEasySymRequest(
                listenerMappedAddr: listener,
                publicIPs: addresses,
                transactionID: UInt32(truncatingIfNeeded: PBReader.varint(fields, 3) ?? 0),
                basePortNum: UInt32(truncatingIfNeeded: PBReader.varint(fields, 4) ?? 0),
                maxPortNum: UInt32(truncatingIfNeeded: PBReader.varint(fields, 5) ?? 0),
                isIncremental: (PBReader.varint(fields, 6) ?? 0) != 0
            )
        }
    }

    struct SendPunchPacketBothEasySymRequest {
        var socketCount: UInt32
        var publicIP: UInt32?
        var transactionID: UInt32
        var dstPortNum: UInt32
        var waitTimeMs: UInt32

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(socketCount))
            if let publicIP {
                writer.message(2) { item in
                    item.field(1, varint: UInt64(publicIP))
                }
            }
            writer.field(3, varint: UInt64(transactionID))
            writer.field(4, varint: UInt64(dstPortNum))
            writer.field(5, varint: UInt64(waitTimeMs))
            return writer.data
        }

        static func decode(_ data: Data) throws -> SendPunchPacketBothEasySymRequest {
            let fields = try PBReader.parse(data)
            var publicIP: UInt32?
            if let raw = PBReader.bytes(fields, 2),
               let inner = try? PBReader.parse(raw),
               let value = PBReader.varint(inner, 1) {
                publicIP = UInt32(truncatingIfNeeded: value)
            }
            return SendPunchPacketBothEasySymRequest(
                socketCount: UInt32(truncatingIfNeeded: PBReader.varint(fields, 1) ?? 0),
                publicIP: publicIP,
                transactionID: UInt32(truncatingIfNeeded: PBReader.varint(fields, 3) ?? 0),
                dstPortNum: UInt32(truncatingIfNeeded: PBReader.varint(fields, 4) ?? 0),
                waitTimeMs: UInt32(truncatingIfNeeded: PBReader.varint(fields, 5) ?? 0)
            )
        }
    }

    struct SendPunchPacketBothEasySymResponse {
        var isBusy: Bool
        var baseMappedAddr: SocketAddr?

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: isBusy ? 1 : 0)
            if let baseMappedAddr {
                writer.field(2, bytes: baseMappedAddr.encode())
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> SendPunchPacketBothEasySymResponse {
            let fields = try PBReader.parse(data)
            let address = try PBReader.bytes(fields, 2).flatMap { try SocketAddr.decode($0) }
            return SendPunchPacketBothEasySymResponse(
                isBusy: (PBReader.varint(fields, 1) ?? 0) != 0,
                baseMappedAddr: address
            )
        }
    }

    /// `PeerInfoForGlobalMap` 的 map 编码：`map<uint32, DirectConnectedPeerInfo>`
    /// 在 protobuf 里是 repeated message，每个 entry 是 `{ key = 1, value = 2 }`。
    struct DirectPeerLatency {
        var peerID: UInt32
        var latencyMs: Int32
    }

    struct PeerInfoForGlobalMap {
        var directPeers: [DirectPeerLatency]

        func encode() -> Data {
            var writer = PBWriter()
            for peer in directPeers {
                writer.message(1) { entry in
                    entry.field(1, varint: UInt64(peer.peerID))
                    entry.message(2) { info in
                        info.field(1, varint: UInt64(bitPattern: Int64(peer.latencyMs)))
                    }
                }
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> PeerInfoForGlobalMap {
            let fields = try PBReader.parse(data)
            var peers: [DirectPeerLatency] = []
            for raw in PBReader.all(fields, 1) {
                guard let entry = try? PBReader.parse(raw),
                      let peerID = PBReader.varint(entry, 1) else { continue }
                var latency: Int32 = 0
                if let valueRaw = PBReader.bytes(entry, 2),
                   let value = try? PBReader.parse(valueRaw),
                   let rawLatency = PBReader.varint(value, 1) {
                    latency = Int32(truncatingIfNeeded: rawLatency)
                }
                peers.append(DirectPeerLatency(
                    peerID: UInt32(truncatingIfNeeded: peerID),
                    latencyMs: latency
                ))
            }
            return PeerInfoForGlobalMap(directPeers: peers)
        }
    }

    struct ReportPeersRequest {
        var myPeerID: UInt32
        var peerInfos: PeerInfoForGlobalMap

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(myPeerID))
            writer.field(2, bytes: peerInfos.encode())
            return writer.data
        }

        static func decode(_ data: Data) throws -> ReportPeersRequest {
            let fields = try PBReader.parse(data)
            let infos = try PBReader.bytes(fields, 2).map { try PeerInfoForGlobalMap.decode($0) }
            return ReportPeersRequest(
                myPeerID: UInt32(truncatingIfNeeded: PBReader.varint(fields, 1) ?? 0),
                peerInfos: infos ?? PeerInfoForGlobalMap(directPeers: [])
            )
        }
    }

    struct GetGlobalPeerMapRequest {
        var digest: UInt64

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: digest)
            return writer.data
        }

        static func decode(_ data: Data) throws -> GetGlobalPeerMapRequest {
            let fields = try PBReader.parse(data)
            return GetGlobalPeerMapRequest(digest: PBReader.varint(fields, 1) ?? 0)
        }
    }

    struct GlobalPeerMapEntry {
        var peerID: UInt32
        var info: PeerInfoForGlobalMap
    }

    struct GetGlobalPeerMapResponse {
        var entries: [GlobalPeerMapEntry]
        var digest: UInt64?

        func encode() -> Data {
            var writer = PBWriter()
            for entry in entries {
                writer.message(1) { item in
                    item.field(1, varint: UInt64(entry.peerID))
                    item.field(2, bytes: entry.info.encode())
                }
            }
            if let digest {
                writer.field(2, varint: digest)
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> GetGlobalPeerMapResponse {
            let fields = try PBReader.parse(data)
            var entries: [GlobalPeerMapEntry] = []
            for raw in PBReader.all(fields, 1) {
                guard let item = try? PBReader.parse(raw),
                      let peerID = PBReader.varint(item, 1) else { continue }
                let info = try PBReader.bytes(item, 2).map { try PeerInfoForGlobalMap.decode($0) }
                    ?? PeerInfoForGlobalMap(directPeers: [])
                entries.append(GlobalPeerMapEntry(
                    peerID: UInt32(truncatingIfNeeded: peerID),
                    info: info
                ))
            }
            return GetGlobalPeerMapResponse(
                entries: entries,
                digest: PBReader.varint(fields, 2)
            )
        }
    }

    /// 官方 `error.Error`：oneof 的每个分支都是一个 message，`invalid_service`
    /// 的分支号是 3，内部 `service_name` 字段号 1。
    enum RPCError {
        case invalidService(String)
        case execute(String)
        case other(String)

        func encode() -> Data {
            var writer = PBWriter()
            switch self {
            case .invalidService(let name):
                writer.message(3) { item in
                    item.field(1, string: name)
                }
            case .execute(let detail):
                writer.message(6) { item in
                    item.field(1, string: detail)
                }
            case .other(let detail):
                writer.message(1) { item in
                    item.field(1, string: detail)
                }
            }
            return writer.data
        }
    }

    static func directConnectorDescriptor(networkName: String, method: UInt32) -> RpcDescriptor {
        RpcDescriptor(
            domain: networkName,
            protoName: "DirectConnectorRpc",
            serviceName: "DirectConnectorRpc",
            methodIndex: method
        )
    }

    static func udpPunchDescriptor(networkName: String, method: UInt32) -> RpcDescriptor {
        RpcDescriptor(
            domain: networkName,
            protoName: "UdpHolePunchRpc",
            serviceName: "UdpHolePunchRpc",
            methodIndex: method
        )
    }

    struct TcpHolePunchRequest: Equatable {
        var connectorMappedAddr: SocketAddr?

        func encode() -> Data {
            var writer = PBWriter()
            if let connectorMappedAddr {
                writer.field(1, bytes: connectorMappedAddr.encode())
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> TcpHolePunchRequest {
            let fields = try PBReader.parse(data)
            let address = try PBReader.bytes(fields, 1).flatMap { try SocketAddr.decode($0) }
            return TcpHolePunchRequest(connectorMappedAddr: address)
        }
    }

    struct TcpHolePunchResponse: Equatable {
        var listenerMappedAddr: SocketAddr?

        func encode() -> Data {
            var writer = PBWriter()
            if let listenerMappedAddr {
                writer.field(1, bytes: listenerMappedAddr.encode())
            }
            return writer.data
        }

        static func decode(_ data: Data) throws -> TcpHolePunchResponse {
            let fields = try PBReader.parse(data)
            let address = try PBReader.bytes(fields, 1).flatMap { try SocketAddr.decode($0) }
            return TcpHolePunchResponse(listenerMappedAddr: address)
        }
    }

    static func tcpPunchDescriptor(networkName: String, method: UInt32 = 1) -> RpcDescriptor {
        RpcDescriptor(
            domain: networkName,
            protoName: "TcpHolePunchRpc",
            serviceName: "TcpHolePunchRpc",
            methodIndex: method
        )
    }

    static func peerCenterDescriptor(networkName: String, method: UInt32) -> RpcDescriptor {
        RpcDescriptor(
            domain: networkName,
            protoName: "PeerCenterRpc",
            serviceName: "PeerCenterRpc",
            methodIndex: method
        )
    }

    static let compressionNone: UInt32 = 1
}
