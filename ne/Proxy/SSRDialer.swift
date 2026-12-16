import CommonCrypto
import CryptoKit
import Foundation
import Network

/// ShadowsocksR（SSR）客户端。
///
/// ── 分层 ─────────────────────────────────────────────────────────────────
///
/// SSR 在 Shadowsocks 的「IV + 流加密」之外又加了两层，顺序是：
///
///     明文 → protocol（本文件 SSROrigin / SSRAuthSHA1V4）→ 流加密
///          → obfs（SSRPlainObfs）→ TCP
///
/// 收方向反过来：TCP → obfs 解码 → 流解密 → protocol 解码 → 明文。
/// 也就是说 protocol 处理**加密前**的字节，obfs 处理**加密后**的字节。
///
/// 已实现：
///   - cipher：aes-128/192/256-cfb（CFB128，与 OpenSSL EVP 一致）
///   - protocol：origin、auth_sha1_v4、auth_aes128_md5/sha1、
///     auth_chain_a/b/c/d
///   - obfs：plain、tls1.2_ticket_auth、http_simple、http_post、random_head
///     （后四者含 _compatible 别名）
/// auth_chain_e/f 及其它组合由 `supports()` 拒绝，节点注册失败——不静默降级。
///
/// ── 线上格式（origin + plain）────────────────────────────────────────────
///
///     TCP 连接
///     客户端：16 字节随机 IV + CFB 加密(目标地址 + 数据)
///     服务端：16 字节随机 IV + CFB 加密(数据)
///     地址是 SOCKS5 的 ATYP+ADDR+PORT
///
/// auth_sha1_v4 在这之上把明文切成一帧帧（每帧 2+2+随机长度+数据+4 校验），
/// 第一帧前 12 字节是 timestamp/clientID/connectionID，并用
/// HMAC-SHA1(写 IV + key) 认证。
///
/// 密钥派生与 OpenSSL 的 EVP_BytesToKey 一致（MD5 迭代）。
final class SSRDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["ssr", "shadowsocksr"] }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let cipher: String
    private let keyLength: Int
    private let protocolName: String
    private let protocolParam: String
    private let obfsName: String
    private let obfsParam: String
    private let config: [String: String]
    private let net: NetOptions
    private let netConfigError: String?

    /// SSR 的 auth_* 协议要求同一客户端在多条连接间复用 clientID，
    /// connectionID 单调递增（服务端按它做重放保护）。按拨号器共享。
    private let authLock = NSLock()
    private var authClientID = Data((0..<4).map { _ in UInt8.random(in: 0...255) })
    private var authConnectionID: UInt32 = UInt32.random(in: 0...0xFF_FFFF)

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.password = config["password"] ?? ""
        self.cipher = (config["cipher"] ?? "").lowercased()
        self.keyLength = Self.keyLength(for: cipher)
        let proto = (config["protocol"] ?? "origin").lowercased()
        self.protocolName = proto.isEmpty ? "origin" : proto
        self.protocolParam = config["protocol-param"] ?? config["protocol_param"] ?? ""
        let obfs = (config["obfs"] ?? "plain").lowercased()
        self.obfsName = obfs.isEmpty ? "plain" : obfs
        self.obfsParam = config["obfs-param"] ?? config["obfs_param"] ?? ""
        let netParsed = NetOptions.parse(config: config)
        self.net = netParsed.options
        self.netConfigError = netParsed.error
    }

    static func keyLength(for cipher: String) -> Int {
        switch cipher.lowercased() {
        case "aes-128-cfb": return 16
        case "aes-192-cfb": return 24
        case "aes-256-cfb": return 32
        default: return 0
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        if NetOptions.parse(config: config).error != nil { return false }
        guard !(config["server"] ?? "").isEmpty,
              let port = UInt16(config["port"] ?? ""), port > 0,
              !(config["password"] ?? "").isEmpty,
              keyLength(for: config["cipher"] ?? "") > 0 else {
            return false
        }
        let proto = (config["protocol"] ?? "origin").lowercased()
        let obfs = (config["obfs"] ?? "plain").lowercased()
        guard SSRProtocolKind.named(proto) != nil,
              SSRObfsKind.named(obfs) != nil else { return false }
        return true
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let netConfigError {
            completion(.failure(DialerError.badConfig("ssr 网络选项无效：\(netConfigError)")))
            return
        }
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("ssr 需要 server 与 port")))
            return
        }
        guard keyLength > 0 else {
            completion(.failure(DialerError.badConfig("ssr 暂不支持 cipher=\(cipher)")))
            return
        }
        guard !password.isEmpty else {
            completion(.failure(DialerError.badConfig("ssr 需要 password")))
            return
        }
        guard let protocolKind = SSRProtocolKind.named(protocolName) else {
            completion(.failure(DialerError.badConfig(
                "ssr 暂不支持 protocol=\(protocolName)")))
            return
        }
        guard let obfsKind = SSRObfsKind.named(obfsName) else {
            completion(.failure(DialerError.badConfig(
                "ssr 暂不支持 obfs=\(obfsName)")))
            return
        }
        guard let address = SOCKS5Address.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        let key = SSRKey.derive(password: password, length: keyLength)
        let auth = nextAuth()
        let config = SSRStreamConfig(
            key: key,
            target: Data(address),
            protocolKind: protocolKind,
            protocolParam: protocolParam,
            obfsKind: obfsKind,
            obfsParam: obfsParam,
            obfsHost: server,
            obfsPort: port,
            auth: auth)
        ProxyTransport.connect(server: server, port: port, tls: nil, net: net, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                let stream = SSRStream(conn: conn, config: config, queue: queue)
                stream.start(completion: completion)
            }
        }
    }

    /// 取一份 (clientID, connectionID)：connectionID 每次 +1。
    private func nextAuth() -> SSRAuthIdentity {
        authLock.lock()
        defer { authLock.unlock() }
        if authConnectionID >= 0xFF00_0000 {
            authClientID = Data((0..<4).map { _ in UInt8.random(in: 0...255) })
            authConnectionID = UInt32.random(in: 0...0xFF_FFFF)
        }
        authConnectionID &+= 1
        return SSRAuthIdentity(clientID: authClientID,
                               connectionID: authConnectionID)
    }

    /// SSR 的 UDP 通道。
    ///
    /// 每个数据报独立处理：随机 IV + 流加密(SOCKS5 地址 + payload)，protocol
    /// 层再按协议加封装/校验。obfs 不作用于 UDP（上游也是这么接的），所以
    /// 这里不需要 obfs 状态机，也就不受 obfs 组合限制。
    ///
    /// 返回 nil 表示该配置没有 UDP 实现；TCP 侧 `supports()` 覆盖的 cipher /
    /// protocol 组合这里全部覆盖，不存在“注册成功但 UDP 悄悄降级”的情况。
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard !server.isEmpty, self.port > 0, !password.isEmpty,
              keyLength > 0,
              let protocolKind = SSRProtocolKind.named(protocolName) else {
            return nil
        }
        let key = SSRKey.derive(password: password, length: keyLength)
        return SSRUDPTransport(server: server, port: self.port, key: key,
                               codec: SSRUDPCodec(kind: protocolKind, key: key,
                                                  param: protocolParam),
                               queue: queue)
    }
}

/// 一条 SSR 连接的 protocol/obfs 组合与密钥。
struct SSRStreamConfig {
    let key: Data
    let target: Data
    let protocolKind: SSRProtocolKind
    let protocolParam: String
    let obfsKind: SSRObfsKind
    let obfsParam: String
    let obfsHost: String
    let obfsPort: UInt16
    let auth: SSRAuthIdentity
}

struct SSRAuthIdentity {
    let clientID: Data
    let connectionID: UInt32
}

/// EVP_BytesToKey（MD5，无 salt，一次迭代），和 OpenSSL 一致。
enum SSRKey {
    static func derive(password: String, length: Int) -> Data {
        derive(password: Data(password.utf8), length: length)
    }

    static func derive(password: Data, length: Int) -> Data {
        let pw = password
        var out = Data()
        var previous = Data()
        while out.count < length {
            var md5 = Insecure.MD5()
            md5.update(data: previous)
            md5.update(data: pw)
            previous = Data(md5.finalize())
            out.append(previous)
        }
        return out.prefix(length)
    }
}

// MARK: - protocol 层（明文 ↔ 协议帧）

enum SSRProtocolKind: Equatable {
    case origin
    case authSHA1V4
    case authAES128MD5
    case authAES128SHA1
    case authChain(SSRAuthChainVariant)

    static func named(_ name: String) -> SSRProtocolKind? {
        switch name {
        case "", "origin": return .origin
        case "auth_sha1_v4": return .authSHA1V4
        case "auth_aes128_md5": return .authAES128MD5
        case "auth_aes128_sha1": return .authAES128SHA1
        // auth_chain_a..d 的帧格式相同，只有随机填充规则 / 填充长度表不同。
        // auth_chain_e/f 尚未实现，named() 返回 nil，由 supports() 明确拒绝。
        case "auth_chain_a": return .authChain(.a)
        case "auth_chain_b": return .authChain(.b)
        case "auth_chain_c": return .authChain(.c)
        case "auth_chain_d": return .authChain(.d)
        default: return nil
        }
    }

    func make(key: Data, iv: Data, auth: SSRAuthIdentity,
              param: String, obfsOverhead: Int = 0) -> SSRProtocolClient {
        switch self {
        case .origin:
            return SSROriginProtocol()
        case .authSHA1V4:
            return SSRAuthSHA1V4(key: key, iv: iv, auth: auth)
        case .authAES128MD5:
            return SSRAuthAES128(key: key, iv: iv, auth: auth, param: param,
                                 hash: .md5)
        case .authAES128SHA1:
            return SSRAuthAES128(key: key, iv: iv, auth: auth, param: param,
                                 hash: .sha1)
        case .authChain(let variant):
            return SSRAuthChain(key: key, iv: iv, auth: auth, param: param,
                                variant: variant, obfsOverhead: obfsOverhead)
        }
    }
}

protocol SSRProtocolClient: AnyObject {
    /// 明文 → 协议帧（之后交给加密层）。
    func preEncrypt(_ data: Data) -> Data
    /// 解密后的字节 → 明文。协议错误必须抛出，不能静默放行。
    func postDecrypt(_ data: Data) throws -> Data
}

enum SSRProtocolError: LocalizedError {
    case invalidLength(Int)
    case crcMismatch
    case checksumMismatch

    var errorDescription: String? {
        switch self {
        case .invalidLength(let n): return "SSR 协议帧长度非法：\(n)"
        case .crcMismatch: return "SSR 协议帧 CRC32 不匹配"
        case .checksumMismatch: return "SSR 协议帧 adler32 不匹配"
        }
    }
}

/// origin：protocol 层不存在，直接透传。
final class SSROriginProtocol: SSRProtocolClient {
    func preEncrypt(_ data: Data) -> Data { data }
    func postDecrypt(_ data: Data) throws -> Data { data }
}

/// auth_sha1_v4。
///
/// 数据帧（双向）：
///
///     2B BE 帧长 | 2B LE crc32(帧长两字节)&0xffff | 随机长度字段 | 数据 | 4B LE adler32
///
/// 随机长度字段：<128 用 1 字节 (len+1)；否则 0xFF + 2B BE (len+3)。
///
/// 客户端第一帧换成 auth 头：在同样结构里放 12 字节
/// timestamp(LE) + clientID + connectionID(LE)，校验和从 CRC32 换成
/// CRC32(packedLen + "auth_sha1_v4" + key)，末尾加
/// HMAC-SHA1(写IV + key, 帧去掉末尾10字节)[:10]。
final class SSRAuthSHA1V4: SSRProtocolClient {
    private static let unitLength = 8100
    private static let salt = Data("auth_sha1_v4".utf8)

    private let key: Data
    private let iv: Data
    private let auth: SSRAuthIdentity
    private var buffer = Data()
    private var bufferOffset = 0
    private var sentHeader = false

    init(key: Data, iv: Data, auth: SSRAuthIdentity) {
        self.key = key
        self.iv = iv
        self.auth = auth
    }

    func preEncrypt(_ data: Data) -> Data {
        let total = data.count
        guard total > 0 else { return Data() }
        let base = data.startIndex
        var offset = 0
        var out = Data()
        out.reserveCapacity(total + (total / Self.unitLength + 2) * 32)
        if !sentHeader {
            let headSize = SSRWire.headSize(data, defaultValue: 30)
            let dataLength = min(total, headSize + Int.random(in: 0...31))
            out.append(packAuthData(Data(data[base..<(base + dataLength)])))
            offset = dataLength
            sentHeader = true
        }
        while total - offset > Self.unitLength {
            let start = base + offset
            out.append(packData(data[start..<(start + Self.unitLength)]))
            offset += Self.unitLength
        }
        if offset < total {
            out.append(packData(data[(base + offset)..<(base + total)]))
        }
        return out
    }

    func postDecrypt(_ data: Data) throws -> Data {
        if bufferOffset == buffer.count {
            buffer = data
            bufferOffset = 0
        } else {
            buffer.append(data)
        }
        var out = Data()
        out.reserveCapacity(data.count)
        var pos = buffer.startIndex + bufferOffset
        let end = buffer.endIndex
        while end - pos > 4 {
            let length = Int(SSRWire.be16(buffer, pos))
            if length >= 8192 || length < 7 {
                throw SSRProtocolError.invalidLength(length)
            }
            if end - pos < length { break }
            let crc = UInt16(truncatingIfNeeded:
                SSRWire.crc32IEEE(buffer[pos..<(pos + 2)]))
            let expectedCRC = UInt16(buffer[pos + 2]) | UInt16(buffer[pos + 3]) << 8
            if crc != expectedCRC { throw SSRProtocolError.crcMismatch }
            let bodyStart = pos
            let bodyEnd = pos + length - 4
            if SSRWire.adler32(buffer[bodyStart..<bodyEnd])
                != SSRWire.le32(buffer, bodyEnd) {
                throw SSRProtocolError.checksumMismatch
            }
            let head = Int(buffer[pos + 4])
            let payloadStart = head < 255 ? head + 4
                : Int(SSRWire.be16(buffer, pos + 5)) + 4
            if payloadStart > length - 4 { throw SSRProtocolError.invalidLength(length) }
            out.append(buffer[(pos + payloadStart)..<bodyEnd])
            pos += length
        }
        bufferOffset = pos - buffer.startIndex
        if bufferOffset == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            bufferOffset = 0
        } else if bufferOffset >= 65536 && bufferOffset * 2 >= buffer.count {
            buffer.removeFirst(bufferOffset)
            bufferOffset = 0
        }
        return out
    }

    private func packData<P: DataProtocol>(_ payload: P) -> Data {
        let rnd = SSRWire.randomField(payload.count)
        let dataLength = rnd.count + payload.count + 8
        let lengthBytes = SSRWire.be16(UInt16(dataLength))
        let crc = UInt16(truncatingIfNeeded: SSRWire.crc32IEEE(lengthBytes))
        var out = Data(capacity: dataLength)
        out.append(lengthBytes)
        out.append(UInt8(crc & 0xFF))
        out.append(UInt8(crc >> 8))
        out.append(rnd)
        out.append(contentsOf: payload)
        out.append(SSRWire.le32(SSRWire.adler32(out)))
        return out
    }

    private func packAuthData(_ first: Data) -> Data {
        let authData = first.count + 12
        let randLength = SSRWire.randomFieldLength(authData)
        let prefixLength = randLength < 128 ? 1 : 3
        let packedLength = 2 + 4 + prefixLength + randLength + authData + 10
        var crcInput = SSRWire.be16(UInt16(packedLength))
        crcInput.append(Self.salt)
        crcInput.append(key)
        let crc = SSRWire.crc32IEEE(crcInput)

        var frame = Data()
        frame.append(SSRWire.be16(UInt16(packedLength)))
        frame.append(SSRWire.le32(crc))
        frame.append(SSRWire.randomFieldBytes(randLength))
        let timestamp = UInt32(truncatingIfNeeded:
            Int(Date().timeIntervalSince1970))
        frame.append(SSRWire.le32(timestamp))
        frame.append(auth.clientID)
        frame.append(SSRWire.le32(auth.connectionID))
        frame.append(first)
        let mac = HMAC<Insecure.SHA1>.authenticationCode(
            for: frame, using: SymmetricKey(data: iv + key))
        frame.append(contentsOf: mac.prefix(10))
        return frame
    }
}

/// auth_aes128_md5 / auth_aes128_sha1 用到的哈希（帧 MAC 与用户密钥）。
enum SSRHash {
    case md5
    case sha1

    var salt: Data {
        switch self {
        case .md5: return Data("auth_aes128_md5".utf8)
        case .sha1: return Data("auth_aes128_sha1".utf8)
        }
    }

    func digest(_ data: Data) -> Data {
        switch self {
        case .md5: return Data(Insecure.MD5.hash(data: data))
        case .sha1: return Data(Insecure.SHA1.hash(data: data))
        }
    }

    func hmac(_ key: Data, _ data: Data) -> Data {
        switch self {
        case .md5:
            return Data(HMAC<Insecure.MD5>.authenticationCode(
                for: data, using: SymmetricKey(data: key)))
        case .sha1:
            return Data(HMAC<Insecure.SHA1>.authenticationCode(
                for: data, using: SymmetricKey(data: key)))
        }
    }
}

/// AES-128-CBC 单块（无 padding），auth_aes128 的 16 字节头部加密。
enum SSRAES128CBC {
    static func process(_ data: Data, key: Data, iv: Data = Data(count: 16),
                        encrypt: Bool) -> Data? {
        guard key.count == 16, iv.count == 16, data.count % 16 == 0 else {
            return nil
        }
        let operation = encrypt ? CCOperation(kCCEncrypt) : CCOperation(kCCDecrypt)
        var reference: CCCryptorRef?
        let status = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                CCCryptorCreateWithMode(operation, CCMode(kCCModeCBC),
                                        CCAlgorithm(kCCAlgorithmAES),
                                        CCPadding(ccNoPadding),
                                        ivBytes.baseAddress, keyBytes.baseAddress,
                                        key.count, nil, 0, 0, 0, &reference)
            }
        }
        guard status == kCCSuccess, let reference else { return nil }
        defer { CCCryptorRelease(reference) }
        var out = Data(count: data.count)
        let capacity = out.count
        var moved = 0
        let result = out.withUnsafeMutableBytes { outBytes in
            data.withUnsafeBytes { inBytes in
                CCCryptorUpdate(reference, inBytes.baseAddress, data.count,
                                outBytes.baseAddress, capacity, &moved)
            }
        }
        guard result == kCCSuccess, moved == data.count else { return nil }
        return out
    }
}

/// auth_aes128_md5 / auth_aes128_sha1。
///
/// 首帧：
///     7B  check_head = rand(1) + HMAC(macKey, rand)[:6]
///     4B  uid
///     16B AES-128-CBC(16B 头)       头 = timestamp + clientID + connectionID
///                                     + LE16(帧长) + LE16(随机长度)
///     4B  HMAC(macKey, uid+密文)[:4]
///     随机长度字节
///     首段明文（含目标地址）
///     4B  HMAC(userKey, 前面全部)[:4]
///
/// 数据帧：
///     LE16 帧长 | 2B HMAC(userKey+LE32(packID), 帧长)[:2]
///     | 随机长度字段 | 数据 | 4B HMAC(userKey+LE32(packID), 帧[:-4])[:4]
///
/// protocol-param 形如 "uid:password" 时进入多用户模式：uid 是 LE32，
/// userKey = hash(password)；否则 uid 随机、userKey = 流加密密钥
/// （与上游单用户服务端一致）。
final class SSRAuthAES128: SSRProtocolClient {
    private static let unitLength = 8100
    private static let tcpMSS = 1460
    private static let bufferSize = 32 * 1024 - 9

    private let key: Data
    private let iv: Data
    private let auth: SSRAuthIdentity
    private let hash: SSRHash
    private let userKey: Data
    private let uid: Data
    private let headerKey: Data
    private var packID: UInt32 = 1
    private var recvID: UInt32 = 1
    private var buffer = Data()
    private var sentHeader = false

    init(key: Data, iv: Data, auth: SSRAuthIdentity, param: String,
         hash: SSRHash) {
        self.key = key
        self.iv = iv
        self.auth = auth
        self.hash = hash
        var userKey = key
        var uid = Data((0..<4).map { _ in UInt8.random(in: 0...255) })
        let parts = param.split(separator: ":", maxSplits: 1)
        if parts.count == 2, let numeric = UInt32(parts[0]) {
            uid = SSRWire.le32(numeric)
            userKey = hash.digest(Data(parts[1].utf8))
        }
        self.userKey = userKey
        self.uid = uid
        // 上游用 base64(user_key) 的 **ASCII 字符** 拼 salt 再走 EVP_BytesToKey，
        // 不是把 base64 解码回原始字节。
        let password = Data(userKey.base64EncodedString().utf8) + hash.salt
        self.headerKey = SSRKey.derive(password: password, length: 16)
    }

    func preEncrypt(_ data: Data) -> Data {
        var out = Data()
        var rest = data
        if !sentHeader {
            let headSize = SSRWire.headSize(rest, defaultValue: 30)
            let dataLength = min(rest.count, headSize + Int.random(in: 0...31))
            out.append(packAuthData(Data(rest.prefix(dataLength))))
            rest = Data(rest.dropFirst(dataLength))
            sentHeader = true
        }
        let fullSize = data.count
        while rest.count > Self.unitLength {
            out.append(packData(Data(rest.prefix(Self.unitLength)),
                                fullSize: fullSize))
            rest = Data(rest.dropFirst(Self.unitLength))
        }
        if !rest.isEmpty {
            out.append(packData(rest, fullSize: fullSize))
        }
        return out
    }

    func postDecrypt(_ data: Data) throws -> Data {
        buffer.append(data)
        var out = Data()
        var pos = buffer.startIndex
        let end = buffer.endIndex
        while end - pos > 4 {
            let length = Int(SSRWire.le16(buffer, pos))
            if length >= 8192 || length < 7 {
                throw SSRProtocolError.invalidLength(length)
            }
            if end - pos < length { break }
            let macKey = userKey + SSRWire.le32(recvID)
            let mac = hash.hmac(macKey, Data(buffer[pos..<(pos + 2)]))
            if Data(buffer[(pos + 2)..<(pos + 4)]) != mac.prefix(2) {
                throw SSRProtocolError.crcMismatch
            }
            let bodyEnd = pos + length - 4
            let tag = hash.hmac(macKey, Data(buffer[pos..<bodyEnd]))
            if Data(buffer[bodyEnd..<(pos + length)]) != tag.prefix(4) {
                throw SSRProtocolError.checksumMismatch
            }
            recvID &+= 1
            let head = Int(buffer[pos + 4])
            let payloadStart = head < 255 ? head + 4
                : Int(SSRWire.le16(buffer, pos + 5)) + 4
            if payloadStart > length - 4 { throw SSRProtocolError.invalidLength(length) }
            out.append(contentsOf: buffer[(pos + payloadStart)..<bodyEnd])
            pos += length
        }
        if pos > buffer.startIndex { buffer = Data(buffer[pos...]) }
        return out
    }

    // MARK: 帧编码

    private func packData(_ payload: Data, fullSize: Int) -> Data {
        let paddingLength = randomPaddingLength(payloadSize: payload.count,
                                                fullSize: fullSize)
        let padding = SSRWire.randomFieldBytesLE(paddingLength)
        var frame = Data()
        let dataLength = padding.count + payload.count + 8
        let lengthBytes = SSRWire.le16(UInt16(dataLength))
        let macKey = userKey + SSRWire.le32(packID)
        let mac = hash.hmac(macKey, lengthBytes)
        frame.append(lengthBytes)
        frame.append(contentsOf: mac.prefix(2))
        frame.append(padding)
        frame.append(payload)
        frame.append(contentsOf: hash.hmac(macKey, frame).prefix(4))
        packID &+= 1
        return frame
    }

    private func packAuthData(_ first: Data) -> Data {
        let paddingLength = Int.random(in: 0..<(first.count > 400 ? 512 : 1024))
        let dataLength = 35 + first.count + paddingLength
        let macKey = iv + key
        let time = UInt32(truncatingIfNeeded: Int(Date().timeIntervalSince1970))
        var header = Data()
        header.append(SSRWire.le32(time))
        header.append(auth.clientID)
        header.append(SSRWire.le32(auth.connectionID))
        header.append(SSRWire.le16(UInt16(dataLength)))
        header.append(SSRWire.le16(UInt16(paddingLength)))
        guard let encrypted = SSRAES128CBC.process(header, key: headerKey,
                                                   encrypt: true) else {
            // 16 字节定长块不会走到这里；真发生说明密钥配置非法。
            return Data()
        }
        var authBlock = uid
        authBlock.append(encrypted)
        authBlock.append(contentsOf: hash.hmac(macKey, authBlock).prefix(4))

        let randomByte = Data([UInt8.random(in: 0...255)])
        var frame = randomByte
        frame.append(contentsOf: hash.hmac(macKey, randomByte).prefix(6))
        frame.append(authBlock)
        frame.append(Data((0..<paddingLength).map { _ in UInt8.random(in: 0...255) }))
        frame.append(first)
        frame.append(contentsOf: hash.hmac(userKey, frame).prefix(4))
        return frame
    }

    /// 与上游 rnd_data_len 相同的「让帧接近 TCP MSS」的填充策略。
    private func randomPaddingLength(payloadSize: Int, fullSize: Int) -> Int {
        if fullSize >= Self.bufferSize { return 0 }
        let remaining = Self.tcpMSS - payloadSize - 9
        if remaining == 0 { return 0 }
        if remaining < 0 {
            if remaining > -Self.tcpMSS {
                return trapezoidRandomInt(remaining + Self.tcpMSS, d: -0.3)
            }
            return Int.random(in: 0..<32)
        }
        if payloadSize > 900 { return Int.random(in: 0..<remaining) }
        return trapezoidRandomInt(remaining, d: -0.3)
    }

    private func trapezoidRandomInt(_ maxValue: Int, d: Double) -> Int {
        guard maxValue > 0 else { return 0 }
        if d == 0 { return Int(Double.random(in: 0..<1) * Double(maxValue)) }
        let s = Double.random(in: 0..<1)
        let a = 1 - d
        let value = (sqrt(a * a + 4 * d * s) - a) / (2 * d)
        return min(maxValue - 1, max(0, Int(value * Double(maxValue))))
    }
}

/// SSR 协议层的公共字节工具。
enum SSRWire {
    static func be16(_ value: UInt16) -> Data {
        Data([UInt8(value >> 8), UInt8(value & 0xFF)])
    }

    static func le16(_ value: UInt16) -> Data {
        Data([UInt8(value & 0xFF), UInt8(value >> 8)])
    }

    static func le32(_ value: UInt32) -> Data {
        Data([UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF),
              UInt8((value >> 16) & 0xFF), UInt8((value >> 24) & 0xFF)])
    }

    static func be32(_ value: UInt32) -> Data {
        Data([UInt8((value >> 24) & 0xFF), UInt8((value >> 16) & 0xFF),
              UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)])
    }

    static func be16(_ data: Data, _ offset: Int) -> UInt16 {
        guard offset + 1 < data.count else { return 0 }
        return UInt16(data[offset]) << 8 | UInt16(data[offset + 1])
    }

    static func le16(_ data: Data, _ offset: Int) -> UInt16 {
        guard offset + 1 < data.count else { return 0 }
        return UInt16(data[offset]) | UInt16(data[offset + 1]) << 8
    }

    static func le32(_ data: Data, _ offset: Int) -> UInt32 {
        guard offset + 3 < data.count else { return 0 }
        return UInt32(data[offset]) | UInt32(data[offset + 1]) << 8
            | UInt32(data[offset + 2]) << 16 | UInt32(data[offset + 3]) << 24
    }

    /// CRC32（IEEE，反射多项式 0xEDB88320），与 zlib/Python 的 binascii.crc32
    /// 一致。SSR 的协议帧用它做完整性前缀。
    private static let crc32Table: [UInt32] = (0..<256).map { i -> UInt32 in
        var c = UInt32(i)
        for _ in 0..<8 {
            c = (c & 1) != 0 ? (c >> 1) ^ 0xEDB8_8320 : (c >> 1)
        }
        return c
    }

    @inline(__always)
    static func crc32IEEE<D: DataProtocol>(_ data: D) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for region in data.regions {
            region.withUnsafeBytes { raw in
                guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                let n = raw.count
                var i = 0
                while i < n {
                    crc = crc32Table[Int((crc ^ UInt32(p[i])) & 0xFF)] ^ (crc >> 8)
                    i += 1
                }
            }
        }
        return crc ^ 0xFFFF_FFFF
    }

    @inline(__always)
    static func adler32<D: DataProtocol>(_ data: D) -> UInt32 {
        var a: UInt32 = 1
        var b: UInt32 = 0
        for region in data.regions {
            region.withUnsafeBytes { raw in
                guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                var i = 0
                let n = raw.count
                while i < n {
                    // zlib NMAX=5552：延迟取模，消除每字节两次整数除法
                    let end = min(n, i + 5552)
                    while i < end {
                        a &+= UInt32(p[i])
                        b &+= a
                        i += 1
                    }
                    a %= 65521
                    b %= 65521
                }
            }
        }
        return (b << 16) | a
    }

    /// 随机长度字段的**长度**（不含前缀），与上游 rnd_data 的选择一致。
    static func randomFieldLength(_ size: Int) -> Int {
        if size > 1200 { return 0 }
        if size > 400 { return Int.random(in: 0..<256) }
        return Int.random(in: 0..<512)
    }

    /// 随机长度字段本身（前缀 + 随机字节），长度由 size 规则选取。
    static func randomField(_ size: Int) -> Data {
        randomFieldBytes(randomFieldLength(size))
    }

    /// auth_aes128 的长随机字段用 **LE16**（auth_sha1_v4 是 BE16）。
    static func randomFieldBytesLE(_ length: Int) -> Data {
        let padding = Data((0..<length).map { _ in UInt8.random(in: 0...255) })
        if length < 128 {
            var out = Data([UInt8(length + 1)])
            out.append(padding)
            return out
        }
        var out = Data([0xFF])
        out.append(le16(UInt16(length + 3)))
        out.append(padding)
        return out
    }

    /// 指定随机字节数的长度字段（auth 头要先算总长再生成，必须复用同一个数）。
    static func randomFieldBytes(_ length: Int) -> Data {
        let padding = Data((0..<length).map { _ in UInt8.random(in: 0...255) })
        if length < 128 {
            var out = Data([UInt8(length + 1)])
            out.append(padding)
            return out
        }
        var out = Data([0xFF])
        out.append(be16(UInt16(length + 3)))
        out.append(padding)
        return out
    }

    /// 目标地址头长度（SOCKS5 ATYP 决定），与上游 get_head_size 一致。
    static func headSize(_ data: Data, defaultValue: Int) -> Int {
        guard data.count >= 2 else { return defaultValue }
        switch data[0] & 7 {
        case 1: return 7
        case 4: return 19
        case 3: return 4 + Int(data[1])
        default: return defaultValue
        }
    }

    /// 随机字节（UDP 数据报的 IV / 填充 / auth_chain 的 authData）。
    static func randomBytes(_ count: Int) -> Data {
        Data((0..<max(0, count)).map { _ in UInt8.random(in: 0...255) })
    }
}

// MARK: - auth_chain 系列

/// auth_chain 的协议变体。a..d 的帧格式完全相同，区别只在 TCP 数据帧的
/// 随机填充长度规则：
///   - a：只按数据长度分档（不读 protocol overhead）；
///   - b：data_sizeList / dataSizeList2 两张长度表；
///   - c：dataSizeList0 一张表，超出表范围时退回 a 式分档；
///   - d：dataSizeList0 一张表（初始化时不足 1300 会继续补长，最多 64 项），
///        数据长度超出表范围时不填充。
/// e/f 未实现：`SSRProtocolKind.named` 返回 nil，`supports()` 明确拒绝。
enum SSRAuthChainVariant: String {
    case a = "auth_chain_a"
    case b = "auth_chain_b"
    case c = "auth_chain_c"
    case d = "auth_chain_d"
}

/// auth_chain 系列共用的 RC4 流（SSR 只用 16 字节 key）。
final class SSRRC4 {
    private var s: [UInt8] = Array(0...255)
    private var i: UInt8 = 0
    private var j: UInt8 = 0

    init?(key: Data) {
        guard !key.isEmpty else { return nil }
        var j: UInt8 = 0
        for i in 0..<256 {
            j = j &+ s[i] &+ key[i % key.count]
            s.swapAt(i, Int(j))
        }
        self.i = 0
        self.j = 0
    }

    func process(_ data: Data) -> Data {
        guard !data.isEmpty else { return Data() }
        var out = data
        for k in out.indices {
            i = i &+ 1
            j = j &+ s[Int(i)]
            s.swapAt(Int(i), Int(j))
            let t = s[Int(i)] &+ s[Int(j)]
            out[k] ^= s[Int(t)]
        }
        return out
    }
}

/// mihomo/SSR 的 XorShift128Plus。链式协议的随机填充必须和上游逐位一致，
/// 否则服务端算出的填充长度不同，帧边界直接错位。
struct SSRXorShift128Plus {
    private var s0: UInt64 = 0
    private var s1: UInt64 = 0

    mutating func next() -> UInt64 {
        var x = s0
        let y = s1
        s0 = y
        x ^= x << 23
        x ^= y ^ (x >> 17) ^ (y >> 26)
        s1 = x
        return x &+ y
    }

    mutating func initFromBin(_ bin: Data) {
        var full = [UInt8](bin.prefix(16))
        while full.count < 16 { full.append(0) }
        s0 = Self.le64(full, 0)
        s1 = Self.le64(full, 8)
    }

    mutating func initFromBinAndLength(_ bin: Data, _ length: Int) {
        var full = [UInt8](bin.prefix(16))
        while full.count < 16 { full.append(0) }
        full[0] = UInt8(length & 0xFF)
        full[1] = UInt8((length >> 8) & 0xFF)
        s0 = Self.le64(full, 0)
        s1 = Self.le64(full, 8)
        for _ in 0..<4 { _ = next() }
    }

    private static func le64(_ bytes: [UInt8], _ offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for i in 0..<8 {
            value |= UInt64(bytes[offset + i]) << (8 * i)
        }
        return value
    }
}

/// auth_chain_a / b / c / d。
///
/// 首帧：4B 随机 + HMAC-MD5(iv+key, 4B)[0..8] + uid异或 + AES(16B 头)
/// + HMAC-MD5(userKey, 前面[12...])[0..4] + 第一段数据帧。
/// 数据帧：LE16(长度 ^ lastClientHash[14:16]) + 随机/数据混合 + HMAC-MD5(userKey+packID,...)[0..2]。
///
/// 所有变体共用这套帧格式（也共用 UDP 数据报格式），差异只在随机填充长度：
/// a/b/c/d 的规则见 `randDataLength`，其中 b/c/d 读总 overhead（= protocol 注册值 4 + obfs overhead，tls1.2_ticket_* 时为 9）。
final class SSRAuthChain: SSRProtocolClient {
    static let unitLength = 2800
    static let baseOverhead = 4

    private let key: Data
    private let iv: Data
    private let auth: SSRAuthIdentity
    private let variant: SSRAuthChainVariant
    private let overhead: Int
    private let userKey: Data
    private let userID: UInt32

    private var lastClientHash = Data(count: 16)
    private var lastServerHash = Data(count: 16)
    private var encrypter: SSRRC4?
    private var decrypter: SSRRC4?
    private var packID: UInt32 = 1
    private var recvID: UInt32 = 1
    private var randomClient = SSRXorShift128Plus()
    private var randomServer = SSRXorShift128Plus()
    private var hasSentHeader = false
    private var rawTrans = false
    private var buffer = Data()
    /// b 的两张长度表。
    private var dataSizeList: [Int] = []
    private var dataSizeList2: [Int] = []
    /// c/d 的长度表。
    private var dataSizeList0: [Int] = []

    init(key: Data, iv: Data, auth: SSRAuthIdentity,
         param: String, variant: SSRAuthChainVariant, obfsOverhead: Int = 0) {
        self.key = key
        self.iv = iv
        self.auth = auth
        self.variant = variant
        self.overhead = Self.baseOverhead + obfsOverhead
        var userKey = key
        var userID = UInt32.random(in: 0...UInt32.max)
        let parts = param.split(separator: ":", maxSplits: 1)
        if parts.count == 2, let numeric = UInt32(parts[0]) {
            userID = numeric
            userKey = Data(parts[1].utf8)
        }
        self.userKey = userKey
        self.userID = userID
        switch variant {
        case .a:
            break
        case .b:
            initDataSizeB()
        case .c, .d:
            initDataSizeC(extendTo1300: variant == .d)
        }
    }

    private func initDataSizeB() {
        // 上游 Python/SSR 服务端用**局部的** xorshift 生成 dataSizeList，
        // 不消耗 randomServer；decode 阶段的 randomServer 从零状态开始。
        // 这里必须一致，否则 B 的随机填充长度会和服务端错位。
        var random = SSRXorShift128Plus()
        random.initFromBin(key)
        var length = Int(random.next() % 8) + 4
        dataSizeList.removeAll()
        for _ in 0..<length {
            dataSizeList.append(Int(random.next() % 2340 % 2040 % 1440))
        }
        dataSizeList.sort()
        length = Int(random.next() % 16) + 8
        dataSizeList2.removeAll()
        for _ in 0..<length {
            dataSizeList2.append(Int(random.next() % 2340 % 2040 % 1440))
        }
        dataSizeList2.sort()
    }

    /// c/d 共用同一张 dataSizeList0 的初始化；d 额外把小于 1300 的表补长。
    private func initDataSizeC(extendTo1300: Bool) {
        var random = SSRXorShift128Plus()
        random.initFromBin(key)
        let count = Int(random.next() % 24) + 12
        dataSizeList0.removeAll()
        for _ in 0..<count {
            dataSizeList0.append(Int(random.next() % 2340 % 2040 % 1440))
        }
        dataSizeList0.sort()
        guard extendTo1300 else { return }
        // 上游在补长过程中读的是「当前最后一项」而不是排序后的最大值，补完才
        // 重新排序；必须照这个顺序复现，否则表内容会不同。
        let originalCount = dataSizeList0.count
        while let last = dataSizeList0.last, last < 1300,
              dataSizeList0.count < 64 {
            dataSizeList0.append(Int(random.next() % 2340 % 2040 % 1440))
        }
        if dataSizeList0.count != originalCount {
            dataSizeList0.sort()
        }
    }

    func preEncrypt(_ data: Data) -> Data {
        var out = Data()
        var rest = data
        if !hasSentHeader {
            let dataLength = Self.getDataLength(rest)
            packAuthData(Data(rest.prefix(dataLength)), into: &out)
            rest = Data(rest.dropFirst(dataLength))
            hasSentHeader = true
        }
        while rest.count > Self.unitLength {
            packData(Data(rest.prefix(Self.unitLength)), into: &out)
            rest = Data(rest.dropFirst(Self.unitLength))
        }
        if !rest.isEmpty {
            packData(rest, into: &out)
        }
        return out
    }

    func postDecrypt(_ data: Data) throws -> Data {
        if rawTrans { return data }
        buffer.append(data)
        var out = Data()
        var pos = buffer.startIndex
        let end = buffer.endIndex
        while end - pos > 4 {
            let macKey = userKey + SSRWire.le32(recvID)
            let dataLength = Int(SSRWire.le16(buffer, pos)
                ^ SSRWire.le16(lastServerHash, 14))
            let randLength = randDataLength(dataLength, lastServerHash, &randomServer)
            let length = dataLength + randLength
            if length < 0 || length >= 4096 {
                rawTrans = true
                buffer = Data()
                throw SSRProtocolError.invalidLength(length)
            }
            if 4 + length > end - pos { break }
            let serverHash = Self.hmacMD5(key: macKey,
                                          Data(buffer[pos..<(pos + length + 2)]))
            let tagStart = pos + length + 2
            guard tagStart + 2 <= end,
                  Data(buffer[tagStart..<(tagStart + 2)]) == serverHash.prefix(2) else {
                rawTrans = true
                buffer = Data()
                throw SSRProtocolError.checksumMismatch
            }
            lastServerHash = serverHash
            var offset = 2
            if dataLength > 0 && randLength > 0 {
                offset += getRandStartPos(randLength, &randomServer)
            }
            let payloadStart = pos + offset
            guard payloadStart + dataLength <= end else {
                rawTrans = true
                buffer = Data()
                throw SSRProtocolError.invalidLength(length)
            }
            var wanted = Data(buffer[payloadStart..<(payloadStart + dataLength)])
            if let decrypter { wanted = decrypter.process(wanted) }
            if recvID == 1 {
                if wanted.count > 2 { out.append(wanted.dropFirst(2)) }
            } else {
                out.append(wanted)
            }
            recvID &+= 1
            pos += length + 4
        }
        if pos > buffer.startIndex { buffer = Data(buffer[pos...]) }
        return out
    }

    private func packAuthData(_ first: Data, into out: inout Data) {
        var head = Data((0..<4).map { _ in UInt8.random(in: 0...255) })
        let macKey = iv + key
        lastClientHash = Self.hmacMD5(key: macKey, head)
        initRC4Cipher()
        head.append(contentsOf: lastClientHash.prefix(8))
        let uid = userID ^ Self.le32(lastClientHash, 8)
        head.append(SSRWire.le32(uid))
        var encrypted = Data()
        encrypted.append(SSRWire.le32(UInt32(truncatingIfNeeded: Int(Date().timeIntervalSince1970))))
        encrypted.append(auth.clientID)
        encrypted.append(SSRWire.le32(auth.connectionID))
        encrypted.append(SSRWire.le16(UInt16(overhead)))
        encrypted.append(SSRWire.le16(0))
        let cipherKey = Self.kdf(userKey: userKey, salt: variant.rawValue)
        if let block = SSRAES128CBC.process(encrypted, key: cipherKey, encrypt: true) {
            head.append(block)
        }
        lastServerHash = Self.hmacMD5(key: userKey, Data(head[12...]))
        head.append(contentsOf: lastServerHash.prefix(4))
        out.append(head)
        packData(first, into: &out)
    }

    private func packData(_ data: Data, into out: inout Data) {
        var body = data
        if let encrypter { body = encrypter.process(body) }
        let macKey = userKey + SSRWire.le32(packID)
        packID &+= 1
        let length = UInt16(truncatingIfNeeded: body.count)
            ^ SSRWire.le16(lastClientHash, 14)
        // HMAC 覆盖 length + 随机/数据（和上游一致），所以 original 必须在
        // append(length) 之前取。
        let original = out.count
        out.append(SSRWire.le16(length))
        putMixedRandDataAndData(body, into: &out)
        lastClientHash = Self.hmacMD5(key: macKey, Data(out[original...]))
        out.append(contentsOf: lastClientHash.prefix(2))
    }

    private func putMixedRandDataAndData(_ data: Data, into out: inout Data) {
        let randLength = randDataLength(data.count, lastClientHash, &randomClient)
        if data.isEmpty {
            out.append(Self.randomBytes(randLength))
            return
        }
        if randLength > 0 {
            let start = getRandStartPos(randLength, &randomClient)
            out.append(Self.randomBytes(start))
            out.append(data)
            out.append(Self.randomBytes(randLength - start))
        } else {
            out.append(data)
        }
    }

    private func initRC4Cipher() {
        let keyText = Data((userKey.base64EncodedString()
            + lastClientHash.base64EncodedString()).utf8)
        let cipherKey = SSRKey.derive(password: keyText, length: 16)
        encrypter = SSRRC4(key: cipherKey)
        decrypter = SSRRC4(key: cipherKey)
    }

    private func randDataLength(_ length: Int, _ hash: Data,
                                _ random: inout SSRXorShift128Plus) -> Int {
        switch variant {
        case .a:
            return chainARandLength(length, hash, &random)
        case .b:
            return chainBRandLength(length, hash, &random)
        case .c:
            return chainCRandLength(length, hash, &random)
        case .d:
            return chainDRandLength(length, hash, &random)
        }
    }

    /// a 式分档（不读 overhead）。
    private func chainARandLength(_ length: Int, _ hash: Data,
                                  _ random: inout SSRXorShift128Plus) -> Int {
        if length > 1440 { return 0 }
        random.initFromBinAndLength(hash, length)
        if length > 1300 { return Int(random.next() % 31) }
        if length > 900 { return Int(random.next() % 127) }
        if length > 400 { return Int(random.next() % 521) }
        return Int(random.next() % 1021)
    }

    private func chainBRandLength(_ length: Int, _ hash: Data,
                                  _ random: inout SSRXorShift128Plus) -> Int {
        if length >= 1440 { return 0 }
        random.initFromBinAndLength(hash, length)
        if !dataSizeList.isEmpty {
            let pos = searchLengthList(dataSizeList, length + overhead)
            let finalPos = pos + Int(random.next() % UInt64(dataSizeList.count))
            if finalPos < dataSizeList.count {
                return dataSizeList[finalPos] - length - overhead
            }
        }
        if !dataSizeList2.isEmpty {
            let pos = searchLengthList(dataSizeList2, length + overhead)
            let finalPos = pos + Int(random.next() % UInt64(dataSizeList2.count))
            if finalPos < dataSizeList2.count {
                return dataSizeList2[finalPos] - length - overhead
            }
            if finalPos < pos + dataSizeList2.count - 1 { return 0 }
        }
        if length > 1300 { return Int(random.next() % 31) }
        if length > 900 { return Int(random.next() % 127) }
        if length > 400 { return Int(random.next() % 521) }
        return Int(random.next() % 1021)
    }

    /// c：先 init（必须与服务端消耗同一串随机数），表内随机取一项；
    /// 超出表范围时退回 a 式分档（注意此分支在 init 之后）。
    private func chainCRandLength(_ length: Int, _ hash: Data,
                                  _ random: inout SSRXorShift128Plus) -> Int {
        let wanted = length + overhead
        random.initFromBinAndLength(hash, length)
        guard let last = dataSizeList0.last, wanted < last else {
            if length > 1440 { return 0 }
            if length > 1300 { return Int(random.next() % 31) }
            if length > 900 { return Int(random.next() % 127) }
            if length > 400 { return Int(random.next() % 521) }
            return Int(random.next() % 1021)
        }
        let pos = searchLengthList(dataSizeList0, wanted)
        let finalPos = pos + Int(random.next() % UInt64(dataSizeList0.count - pos))
        return dataSizeList0[finalPos] - wanted
    }

    /// d：超出表范围直接 0 填充（这一判断发生在 init 之前，不消耗随机数）。
    private func chainDRandLength(_ length: Int, _ hash: Data,
                                  _ random: inout SSRXorShift128Plus) -> Int {
        let wanted = length + overhead
        guard let last = dataSizeList0.last, wanted < last else { return 0 }
        random.initFromBinAndLength(hash, length)
        let pos = searchLengthList(dataSizeList0, wanted)
        let finalPos = pos + Int(random.next() % UInt64(dataSizeList0.count - pos))
        return dataSizeList0[finalPos] - wanted
    }

    /// 有序表的 lower_bound（第一个 >= key 的下标）。
    private func searchLengthList(_ list: [Int], _ key: Int) -> Int {
        list.firstIndex { $0 >= key } ?? list.count
    }

    private func getRandStartPos(_ length: Int,
                                 _ random: inout SSRXorShift128Plus) -> Int {
        guard length > 0 else { return 0 }
        return Int((random.next() % 8589934609) % UInt64(length))
    }

    private static func getDataLength(_ data: Data) -> Int {
        let head = SSRWire.headSize(data, defaultValue: 30)
        let wanted = head + Int.random(in: 0..<32)
        return min(data.count, wanted)
    }

    private static func kdf(userKey: Data, salt: String) -> Data {
        let text = Data((userKey.base64EncodedString() + salt).utf8)
        return SSRKey.derive(password: text, length: 16)
    }

    private static func hmacMD5(key: Data, _ data: Data) -> Data {
        Data(HMAC<Insecure.MD5>.authenticationCode(
            for: data, using: SymmetricKey(data: key)))
    }

    private static func le32(_ data: Data, _ offset: Int) -> UInt32 {
        SSRWire.le32(data, offset)
    }

    private static func randomBytes(_ count: Int) -> Data {
        Data((0..<max(0, count)).map { _ in UInt8.random(in: 0...255) })
    }
}

// MARK: - obfs 层（加密后的字节 ↔ 线上字节）

enum SSRObfsKind {
    case plain
    case tls12TicketAuth
    case tls12TicketFastauth
    case httpSimple
    case httpPost
    case randomHead

    static func named(_ name: String) -> SSRObfsKind? {
        switch name {
        case "", "plain": return .plain
        case "tls1.2_ticket_auth", "tls1.2_ticket_auth_compatible":
            return .tls12TicketAuth
        case "tls1.2_ticket_fastauth", "tls1.2_ticket_fastauth_compatible":
            return .tls12TicketFastauth
        case "http_simple", "http_simple_compatible": return .httpSimple
        case "http_post", "http_post_compatible": return .httpPost
        case "random_head", "random_head_compatible": return .randomHead
        default: return nil
        }
    }

    /// 记录层开销：tls1.2_ticket_auth / tls1.2_ticket_fastauth 均为 5，其余为 0。
    /// 口径对齐 mihomo（obfs/tls1.2_ticket_auth.go 两变体同注册值 5、同构造器）与
    /// SSR 3.4.0（obfs_tls.py 两名同类、`overhead = 5`）；auth_chain 的总 overhead
    /// 由 protocol 注册值（auth_chain_* 为 4）叠加本值 = 9，与 SSR 3.4.0
    /// tcprelay 的 `_overhead = obfs.get_overhead() + protocol.get_overhead()` 一致，
    /// 该总值写入 auth_chain 认证头且用于 b/c/d 随机填充长度表。
    var overhead: Int {
        switch self {
        case .tls12TicketAuth, .tls12TicketFastauth: return 5
        case .plain, .httpSimple, .httpPost, .randomHead: return 0
        }
    }

    func make(param: String, host: String, port: UInt16, key: Data,
              ivLength: Int, headLength: Int) -> SSRObfsClient {
        switch self {
        case .plain:
            return SSRPlainObfs()
        case .tls12TicketAuth, .tls12TicketFastauth:
            // 两变体线格式相同（SSR 3.4.0 同类、mihomo 同构造器），共用同一实现。
            return SSRTLS12TicketAuthObfs(key: key, param: param, host: host)
        case .httpSimple, .httpPost:
            return SSRHTTPObfs(post: self == .httpPost, param: param, host: host,
                               port: port, ivLength: ivLength,
                               headLength: headLength)
        case .randomHead:
            return SSRRandomHeadObfs()
        }
    }
}

protocol SSRObfsClient: AnyObject {
    /// 加密后的字节 → 线上字节（握手阶段可能只产出手握手数据）。
    func encode(_ data: Data) -> Data
    /// 线上字节 → 加密后的字节。obfs 层无法解析时必须抛错，不能静默放行。
    func decode(_ data: Data) throws -> Data
    /// 握手完成后才可以发送的、之前暂存的数据。
    func takePending() -> Data
}

enum SSRObfsError: LocalizedError {
    case malformed(String)

    var errorDescription: String? {
        switch self {
        case .malformed(let what): return "SSR obfs 数据非法：\(what)"
        }
    }
}

final class SSRPlainObfs: SSRObfsClient {
    func encode(_ data: Data) -> Data { data }
    func decode(_ data: Data) throws -> Data { data }
    func takePending() -> Data { Data() }
}

/// http_simple / http_post。
///
/// 把首段（IV + 目标地址 + 首包数据）的百分号十六进制编码塞进
/// `GET /<hex> HTTP/1.1` 或 `POST /<hex> HTTP/1.1` 的路径里，其余数据
/// 原样跟在头后面；服务端回包带一段 `HTTP/1.1 200 ...` 头，客户端要剥掉。
///
/// 头长度取「IV + 地址头」再加上 0..64 字节的首包数据（与上游一致），
/// 这样同一份流里前 16 字节 IV 也一并藏进 URL 路径。
final class SSRHTTPObfs: SSRObfsClient {
    /// 上游的 UA 池；每次连接随机选一个（指纹的一部分，不参与协议正确性）。
    private static let userAgents = [
        "Mozilla/5.0 (Windows NT 6.3; WOW64; rv:40.0) Gecko/20100101 Firefox/40.0",
        "Mozilla/5.0 (Windows NT 6.3; WOW64; rv:40.0) Gecko/20100101 Firefox/44.0",
        "Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/41.0.2228.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/535.11 (KHTML, like Gecko) Ubuntu/11.10 Chromium/27.0.1453.93 Chrome/27.0.1453.93 Safari/537.36",
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:35.0) Gecko/20100101 Firefox/35.0",
        "Mozilla/5.0 (compatible; WOW64; MSIE 10.0; Windows NT 6.2)",
        "Mozilla/5.0 (Windows; U; Windows NT 6.1; en-US) AppleWebKit/533.20.25 (KHTML, like Gecko) Version/5.0.4 Safari/533.20.27",
        "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.3; Trident/7.0; .NET4.0E; .NET4.0C)",
        "Mozilla/5.0 (Windows NT 6.3; Trident/7.0; rv:11.0) like Gecko",
        "Mozilla/5.0 (Linux; Android 4.4; Nexus 5 Build/BuildID) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/30.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (iPad; CPU OS 5_0 like Mac OS X) AppleWebKit/534.46 (KHTML, like Gecko) Version/5.1 Mobile/9A334 Safari/7534.48.3",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 5_0 like Mac OS X) AppleWebKit/534.46 (KHTML, like Gecko) Version/5.1 Mobile/9A334 Safari/7534.48.3",
    ]
    private static let headerEnd = Data("\r\n\r\n".utf8)

    private let post: Bool
    private let param: String
    private let host: String
    private let port: UInt16
    private let ivLength: Int
    private let headLength: Int
    private var sentHeader = false
    private var receivedHeader = false
    private var recvBuffer = Data()

    init(post: Bool, param: String, host: String, port: UInt16,
         ivLength: Int, headLength: Int) {
        self.post = post
        self.param = param
        self.host = host
        self.port = port
        self.ivLength = ivLength
        self.headLength = headLength
    }

    func encode(_ data: Data) -> Data {
        guard !sentHeader else { return data }
        let headSize = ivLength + headLength
        let take: Int
        if data.count - headSize > 64 {
            take = min(data.count, headSize + Int.random(in: 0...64))
        } else {
            take = data.count
        }
        let headData = Data(data.prefix(take))
        let rest = data.dropFirst(take)

        var hosts = param.isEmpty ? host : param
        var body: String?
        if let hash = hosts.firstIndex(of: "#") {
            body = String(hosts[hosts.index(after: hash)...])
            hosts = String(hosts[..<hash])
        }
        let chosen = hosts.split(separator: ",").map(String.init).randomElement() ?? hosts
        let portSuffix = port == 80 ? "" : ":\(port)"

        var head = (post ? "POST" : "GET") + " /"
        head += Self.percentHex(headData)
        head += " HTTP/1.1\r\nHost: \(chosen)\(portSuffix)\r\n"
        if let body {
            // http_simple 与 http_post 均同时将字面量 "\n" 与真实换行转换为 CRLF。
            let normalized = body
                .replacingOccurrences(of: "\r\n", with: "\n")
                .replacingOccurrences(of: "\\n", with: "\n")
                .replacingOccurrences(of: "\n", with: "\r\n")
            head += normalized
            head += "\r\n\r\n"
        } else if post {
            head += "User-Agent: \(Self.userAgents.randomElement()!)\r\n"
            head += "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
            head += "Accept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\n"
            head += "Content-Type: multipart/form-data; boundary=\(Self.boundary())\r\n"
            head += "DNT: 1\r\nConnection: keep-alive\r\n\r\n"
        } else {
            head += "User-Agent: \(Self.userAgents.randomElement()!)\r\n"
            head += "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
            head += "Accept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\n"
            head += "DNT: 1\r\nConnection: keep-alive\r\n\r\n"
        }
        sentHeader = true
        var out = Data(head.utf8)
        out.append(rest)
        return out
    }

    func decode(_ data: Data) throws -> Data {
        guard !receivedHeader else { return data }
        recvBuffer.append(data)
        guard let range = recvBuffer.range(of: Self.headerEnd) else { return Data() }
        receivedHeader = true
        let out = Data(recvBuffer[range.upperBound...])
        recvBuffer = Data()
        return out
    }

    func takePending() -> Data { Data() }

    private static func percentHex(_ data: Data) -> String {
        var out = ""
        out.reserveCapacity(data.count * 3)
        for byte in data {
            out += String(format: "%%%02x", byte)
        }
        return out
    }

    private static func boundary() -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        return String((0..<32).map { _ in alphabet.randomElement()! })
    }
}

/// random_head。
///
/// 首包发一段 4..99 字节随机数 + LE32(0xffffffff - crc32(随机数))，
/// 使整段（随机数 + CRC）的 crc32 恰为 0xffffffff。服务端回一段随机数，
/// 客户端丢掉它之后，才把之前暂存的真实数据原样发出去；此后双向都是
/// 裸字节。作用是让首个数据包看起来像随机噪声。
final class SSRRandomHeadObfs: SSRObfsClient {
    private var sentHeader = false
    private var rawTransSent = false
    private var rawTransRecv = false
    private var sendBuffer = Data()

    func encode(_ data: Data) -> Data {
        if rawTransSent { return data }
        sendBuffer.append(data)
        guard !sentHeader else { return Data() }
        sentHeader = true
        let count = Int(UInt8.random(in: 0...255)) % 96 + 4
        let random = Data((0..<count).map { _ in UInt8.random(in: 0...255) })
        var out = random
        out.append(SSRWire.le32(0xffff_ffff &- SSRWire.crc32IEEE(random)))
        return out
    }

    func decode(_ data: Data) throws -> Data {
        if rawTransRecv { return data }
        rawTransRecv = true
        return Data()            // 服务端的随机头，丢弃
    }

    func takePending() -> Data {
        guard rawTransRecv, !rawTransSent else { return Data() }
        rawTransSent = true
        let out = sendBuffer
        sendBuffer = Data()
        return out
    }
}

/// tls1.2_ticket_auth。
///
/// 在加密流外面套一层「像 TLS 1.2 握手 + 应用数据」的壳（与上游
/// obfs_tls.py 的客户端方向逐字节对齐）：
///
///   ClientHello：
///     16 0301 len | 0100 len | 0303 | 4B UTC + 18B 随机 +
///     HMAC-SHA1(key+clientID, 前 22B)[:10] | 20 clientID(32B) |
///     密码套件 | 扩展（SNI / session ticket / 各种固定项）
///   收到 ServerHello 后补：ChangeCipherSpec + Finished + 之前暂存的记录，
///     Finished 末尾带 HMAC-SHA1(key+clientID, 前面全部)[:10]
///   握手完成后：每条应用数据包成 17 0303 len 记录（>2048 时随机切分）
///
/// 目标地址/首段数据在握手完成前只能暂存（此时发送对方不会接受），这是
/// 与 http_simple 那类「首包直接带数据」的 obfs 最大的区别。
final class SSRTLS12TicketAuthObfs: SSRObfsClient {
    private static let version = Data([0x03, 0x03])
    private let key: Data
    private let sniHost: String
    private let clientID: Data = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    private var status = 0            // 0 未发 hello，1 已发 hello，8 握手完成
    private var sendBuffer = Data()
    private var recvBuffer = Data()
    private var recvOffset = 0
    private var pending = Data()

    init(key: Data, param: String, host: String) {
        self.key = key
        var name = param.isEmpty ? host : param
        // 上游：主机名以数字结尾（多半是 IP）就不发 SNI。
        if let last = name.last, last.isNumber { name = "" }
        let hosts = name.split(separator: ",").map(String.init)
        self.sniHost = hosts.randomElement() ?? ""
    }

    func encode(_ data: Data) -> Data {
        if status == 8 { return Self.wrapRecords(data) }
        if !data.isEmpty {
            sendBuffer.append(Self.record(data))
        }
        if status == 0 {
            status = 1
            return clientHello()
        }
        return Data()
    }

    func decode(_ data: Data) throws -> Data {
        if status == 8 {
            if recvOffset == recvBuffer.count {
                recvBuffer = data
                recvOffset = 0
            } else {
                recvBuffer.append(data)
            }
            return try takeAppData()
        }
        recvBuffer.append(data)
        guard let (handshakeEnd, finishedMACStart) = handshakeBoundary(recvBuffer) else {
            return Data()
        }
        guard recvBuffer.count >= handshakeEnd else { return Data() }
        let handshake = recvBuffer.prefix(handshakeEnd)
        let macKey = key + clientID
        // 同时校验 ServerHello random 末 10 字节 HMAC-SHA1(key+clientID, random[0..<22])[:10]
        // （偏移 11..<33 为 random 前 22B，33..<43 为后 10B）与末尾 10 字节 Finished HMAC。
        guard handshake.count >= 43 else {
            throw SSRObfsError.malformed("tls ServerHello 长度不足")
        }
        let sIdx = handshake.startIndex
        let serverRandomMAC = Data(HMAC<Insecure.SHA1>.authenticationCode(
            for: handshake[(sIdx + 11)..<(sIdx + 33)], using: SymmetricKey(data: macKey)))
        guard Data(handshake[(sIdx + 33)..<(sIdx + 43)]) == serverRandomMAC.prefix(10) else {
            throw SSRObfsError.malformed("tls ServerHello random 校验失败")
        }
        let mac = Data(HMAC<Insecure.SHA1>.authenticationCode(
            for: handshake.prefix(finishedMACStart), using: SymmetricKey(data: macKey)))
        guard Data(handshake[finishedMACStart..<handshakeEnd]) == mac.prefix(10) else {
            throw SSRObfsError.malformed("tls Finished 校验失败")
        }
        recvBuffer = Data(recvBuffer.dropFirst(handshakeEnd))
        status = 8
        // 握手完成：补发 CCS + Finished + 之前暂存的应用记录。
        var tail = Data([0x14]) + Self.version + Data([0x00, 0x01, 0x01])
        var finished = Data([0x16]) + Self.version + Data([0x00, 0x20])
        finished.append(Self.randomBytes(22))
        tail.append(finished)
        let finishedMAC = HMAC<Insecure.SHA1>.authenticationCode(
            for: tail, using: SymmetricKey(data: macKey))
        tail.append(contentsOf: finishedMAC.prefix(10))
        tail.append(sendBuffer)
        sendBuffer = Data()
        pending = tail
        return try takeAppData()
    }

    func takePending() -> Data {
        let out = pending
        pending = Data()
        return out
    }

    // MARK: 组包

    private func clientHello() -> Data {
        var body = Self.version
        body.append(packAuthData())
        body.append(0x20)
        body.append(clientID)
        body.append(Self.hex("001cc02bc02fcca9cca8cc14cc13c00ac014c009c013009c0035002f000a0100"))
        var ext = Self.hex("ff01000100")
        ext.append(sni(sniHost))
        ext.append(Data([0x00, 0x17, 0x00, 0x00]))
        let ticket = Self.randomBytes((Int(Self.random16() % 17) + 8) * 16)
        ext.append(Data([0x00, 0x23]))
        ext.append(SSRWire.be16(UInt16(ticket.count)))
        ext.append(ticket)
        ext.append(Self.hex("000d001600140601060305010503040104030301030302010203"))
        ext.append(Self.hex("000500050100000000"))
        ext.append(Self.hex("00120000"))
        ext.append(Self.hex("75500000"))
        ext.append(Self.hex("000b00020100"))
        ext.append(Self.hex("000a0006000400170018"))
        body.append(SSRWire.be16(UInt16(ext.count)))
        body.append(ext)
        var handshake = Data([0x01, 0x00])
        handshake.append(SSRWire.be16(UInt16(body.count)))
        handshake.append(body)
        var record = Data([0x16, 0x03, 0x01])
        record.append(SSRWire.be16(UInt16(handshake.count)))
        record.append(handshake)
        return record
    }

    private func packAuthData() -> Data {
        var data = SSRWire.be32(UInt32(truncatingIfNeeded:
            Int(Date().timeIntervalSince1970)))
        data.append(Self.randomBytes(18))
        let mac = HMAC<Insecure.SHA1>.authenticationCode(
            for: data, using: SymmetricKey(data: key + clientID))
        data.append(contentsOf: mac.prefix(10))
        return data
    }

    private func sni(_ host: String) -> Data {
        let name = Data(host.utf8)
        var data = Data([0x00])
        data.append(SSRWire.be16(UInt16(name.count)))
        data.append(name)
        var out = Data([0x00, 0x00])
        out.append(SSRWire.be16(UInt16(data.count + 2)))
        out.append(SSRWire.be16(UInt16(data.count)))
        out.append(data)
        return out
    }

    private static func record(_ data: Data) -> Data {
        var out = Data([0x17])
        out.append(version)
        out.append(SSRWire.be16(UInt16(data.count)))
        out.append(data)
        return out
    }

    private static func wrapRecords(_ data: Data) -> Data {
        var out = Data()
        var rest = data
        while rest.count > 2048 {
            let size = min(Int(random16() % 4096) + 100, rest.count)
            out.append(record(Data(rest.prefix(size))))
            rest = rest.dropFirst(size)
        }
        if !rest.isEmpty { out.append(record(Data(rest))) }
        return out
    }

    /// 握手长度：ServerHello（可能夹着 NewSessionTicket）→ CCS → Finished → 10B MAC。
    /// 返回 (握手总长, Finished 记录之后 MAC 的起始偏移)；数据不够时返回 nil。
    private func handshakeBoundary(_ buffer: Data) -> (Int, Int)? {
        var pos = 0
        guard buffer.count >= 5, buffer[0] == 0x16 else { return nil }
        while true {
            guard buffer.count >= pos + 5 else { return nil }
            let type = buffer[pos]
            let length = Int(SSRWire.be16(buffer, pos + 3))
            let end = pos + 5 + length
            guard end <= 65536 else { return nil }
            if type == 0x14 {                       // ChangeCipherSpec
                guard buffer.count >= end + 5 else { return nil }
                guard buffer[end] == 0x16 else {
                    return nil
                }
                // 服务端的 Finished 记录把 10 字节 HMAC 算在记录长度里；
                // 客户端的 Finished 记录则把 MAC 放在记录之后（见 encode 方向）。
                let finishedLength = Int(SSRWire.be16(buffer, end + 3))
                guard finishedLength > 10 else { return nil }
                let recordEnd = end + 5 + finishedLength
                return (recordEnd, recordEnd - 10)
            }
            guard end > pos else { return nil }
            pos = end
            if pos > 65536 { return nil }
        }
    }

    private func takeAppData() throws -> Data {
        var out = Data()
        while recvBuffer.count - recvOffset >= 5 {
            let b = recvBuffer.startIndex + recvOffset
            guard recvBuffer[b] == 0x17 else {
                throw SSRObfsError.malformed("期望 0x17 应用数据记录")
            }
            let length = Int(SSRWire.be16(recvBuffer, b + 3))
            guard length > 0 else { throw SSRObfsError.malformed("空记录") }
            guard recvBuffer.count - recvOffset >= 5 + length else { break }
            let start = b + 5
            out.append(contentsOf: recvBuffer[start..<(start + length)])
            recvOffset += 5 + length
        }
        if recvOffset == recvBuffer.count {
            recvBuffer.removeAll(keepingCapacity: true)
            recvOffset = 0
        } else if recvOffset >= 65536 && recvOffset * 2 >= recvBuffer.count {
            recvBuffer.removeFirst(recvOffset)
            recvOffset = 0
        }
        return out
    }

    private static func hex(_ text: String) -> Data {
        var out = Data()
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            out.append(UInt8(text[index..<next], radix: 16)!)
            index = next
        }
        return out
    }

    private static func randomBytes(_ count: Int) -> Data {
        Data((0..<max(0, count)).map { _ in UInt8.random(in: 0...255) })
    }

    private static func random16() -> UInt16 {
        UInt16.random(in: 0...UInt16.max)
    }
}

// MARK: - 流

/// CFB128 流式加解密；CommonCrypto 的实现与 OpenSSL 逐字节一致。
///
/// 只允许在**同一条连接自己的回调队列**上串行调用（`SSRStream`/`VMessStream`
/// 都是这样用的）；`@unchecked Sendable` 是给 Swift 6 的闭包捕获检查用的。
final class SSRCFB: @unchecked Sendable {
    private var cryptor: CCCryptorRef?

    init?(key: Data, iv: Data, encrypt: Bool) {
        guard key.count == 16 || key.count == 24 || key.count == 32, iv.count == 16 else {
            return nil
        }
        let operation = encrypt ? CCOperation(kCCEncrypt) : CCOperation(kCCDecrypt)
        var reference: CCCryptorRef?
        let status = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                CCCryptorCreateWithMode(operation, CCMode(kCCModeCFB),
                                        CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding),
                                        ivBytes.baseAddress, keyBytes.baseAddress, key.count,
                                        nil, 0, 0, 0, &reference)
            }
        }
        guard status == kCCSuccess, let reference else { return nil }
        cryptor = reference
    }

    deinit {
        if let cryptor { CCCryptorRelease(cryptor) }
    }

    func process(_ data: Data) -> Data {
        guard !data.isEmpty, let cryptor else { return Data() }
        var out = Data(count: data.count)
        let outCount = out.count
        var moved = 0
        let status = out.withUnsafeMutableBytes { outBytes in
            data.withUnsafeBytes { inBytes in
                CCCryptorUpdate(cryptor, inBytes.baseAddress, data.count,
                                outBytes.baseAddress, outCount, &moved)
            }
        }
        guard status == kCCSuccess else { return Data() }
        out.count = moved
        return out
    }
}

final class SSRStream: ProxyStream, @unchecked Sendable {
    private let conn: ManagedNWConnection
    private let queue: DispatchQueue
    private let work = DispatchQueue(label: "ssr.stream.work")
    private let config: SSRStreamConfig
    private let key: Data

    private var encryptor: SSRCFB?
    private var decryptor: SSRCFB?
    private var protocolLayer: SSRProtocolClient?
    private var obfs: SSRObfsClient?
    private var writeIV = Data()
    private var ivSent = false
    private var cipherBuffer = Data()

    private var inbound = Data()
    private var inboundOffset = 0
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var reading = false
    private var sendClosed = false
    private var closed = false

    private static let highWatermark = 256 * 1024

    var onFailure: ((Error) -> Void)?

    init(conn: ManagedNWConnection, config: SSRStreamConfig, queue: DispatchQueue) {
        self.conn = conn
        self.config = config
        self.key = config.key
        self.queue = queue
        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            self.work.async {
                switch state {
                case .failed(let error):
                    self.fail(DialerError.transport("\(error)"))
                case .cancelled:
                    self.fail(DialerError.transport("连接被取消"))
                default:
                    break
                }
            }
        }
    }

    func start(completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        work.async {
            self.writeIV = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
            guard let encryptor = SSRCFB(key: self.key, iv: self.writeIV, encrypt: true) else {
                let error = DialerError.transport("ssr 初始化加密失败")
                self.fail(error)
                self.queue.async { completion(.failure(error)) }
                return
            }
            self.encryptor = encryptor
            self.protocolLayer = self.config.protocolKind.make(
                key: self.key, iv: self.writeIV,
                auth: self.config.auth,
                param: self.config.protocolParam,
                obfsOverhead: self.config.obfsKind.overhead)
            self.obfs = self.config.obfsKind.make(param: self.config.obfsParam,
                                                  host: self.config.obfsHost,
                                                  port: self.config.obfsPort,
                                                  key: self.key, ivLength: 16,
                                                  headLength: self.config.target.count)
            // completion 返回前没有别人保留 stream，所以闭包里强持有 self。
            self.sendThroughLayers(self.config.target) { error in
                if let error {
                    self.work.async { self.fail(error) }
                    self.queue.async { completion(.failure(error)) }
                } else {
                    self.queue.async { completion(.success(self)) }
                }
            }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            guard self.failure == nil, !self.closed, !self.sendClosed else {
                let err = self.failure ?? DialerError.transport("ssr 连接已关闭")
                self.queue.async { completion(err) }
                return
            }
            guard self.encryptor != nil else {
                self.queue.async { completion(DialerError.transport("ssr 还没开始")) }
                return
            }
            self.sendThroughLayers(data) { error in
                let mapped = error.map { DialerError.transport("ssr 发送失败：\($0)") }
                self.queue.async { completion(mapped) }
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            if let failure = self.failure {
                self.queue.async { completion(nil, false, failure) }
                return
            }
            if self.inboundOffset < self.inbound.count {
                let chunk = self.takeInboundChunk(maxLen: max(1, maximumLength))
                self.queue.async { completion(chunk, false, nil) }
                return
            }
            if self.eof {
                self.queue.async { completion(nil, true, nil) }
                return
            }
            if self.closed {
                self.queue.async { completion(nil, false, DialerError.transport("ssr 连接已取消")) }
                return
            }
            self.pendingReceive = completion
            self.pendingMaximum = maximumLength
            self.pump()
        }
    }

    func finishSend() {
        work.async {
            guard !self.closed, !self.sendClosed else { return }
            self.sendClosed = true
            self.conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                           completion: .contentProcessed { _ in })
        }
    }

    func cancel() {
        work.async {
            guard !self.closed else { return }
            self.closed = true
            self.sendClosed = true
            let pending = self.pendingReceive
            self.pendingReceive = nil
            self.conn.close()
            if let pending {
                self.queue.async { pending(nil, false, DialerError.transport("ssr 连接已取消")) }
            }
        }
    }

    // MARK: 发送

    private func sendThroughLayers(_ data: Data,
                                   completion: @escaping (Error?) -> Void) {
        guard let encryptor, let protocolLayer, let obfs else {
            completion(DialerError.transport("ssr 层未初始化"))
            return
        }
        let framed = protocolLayer.preEncrypt(data)
        var encrypted = encryptor.process(framed)
        if !ivSent {
            encrypted = writeIV + encrypted
            ivSent = true
        }
        var wire = obfs.encode(encrypted)
        wire.append(obfs.takePending())
        sendWire(wire, completion: completion)
    }

    private func sendWire(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard !data.isEmpty else {
            completion(nil)
            return
        }
        conn.send(content: data, completion: .contentProcessed { error in
            completion(error)
        })
    }

    // MARK: 接收

    private func takeInboundChunk(maxLen: Int) -> Data {
        let avail = inbound.count - inboundOffset
        if inboundOffset == 0 && avail <= maxLen {
            let chunk = inbound
            inbound = Data()
            return chunk
        }
        let n = min(avail, maxLen)
        let start = inbound.startIndex + inboundOffset
        let chunk = Data(inbound[start..<(start + n)])
        inboundOffset += n
        if inboundOffset == inbound.count {
            inbound.removeAll(keepingCapacity: true)
            inboundOffset = 0
        } else if inboundOffset >= 65536 && inboundOffset * 2 >= inbound.count {
            inbound.removeFirst(inboundOffset)
            inboundOffset = 0
        }
        return chunk
    }

    private func pump() {
        guard !closed, failure == nil, !eof, !reading else { return }
        if pendingReceive == nil && (inbound.count - inboundOffset) >= Self.highWatermark { return }
        reading = true
        conn.receive(minimumIncompleteLength: 1, maximumLength: 262_144) {
            [weak self] data, _, isDone, error in
            guard let self else { return }
            self.work.async {
                self.reading = false
                if let error {
                    self.fail(error)
                    return
                }
                if let data, !data.isEmpty, let obfs = self.obfs {
                    do {
                        let decoded = try obfs.decode(data)
                        if !decoded.isEmpty { self.processCiphertext(decoded) }
                        let pending = obfs.takePending()
                        if !pending.isEmpty {
                            self.sendWire(pending) { [weak self] error in
                                guard let self, let error else { return }
                                self.work.async { self.fail(error) }
                            }
                        }
                    } catch {
                        self.fail(error)
                        return
                    }
                    self.deliver()
                }
                if self.failure != nil { return }
                if isDone {
                    self.eof = true
                    self.deliver()
                    return
                }
                self.pump()
            }
        }
    }

    /// 解密后的协议字节 → 明文。首个 16 字节是服务端写 IV（obfs 层之后）。
    private func processCiphertext(_ data: Data) {
        if decryptor == nil {
            cipherBuffer.append(data)
            guard cipherBuffer.count >= 16 else { return }
            let iv = Data(cipherBuffer.prefix(16))
            let rest = Data(cipherBuffer.dropFirst(16))
            cipherBuffer.removeAll()
            guard let decryptor = SSRCFB(key: key, iv: iv, encrypt: false) else {
                fail(DialerError.transport("ssr 初始化解密失败"))
                return
            }
            self.decryptor = decryptor
            processCleartext(rest)
            return
        }
        processCleartext(data)
    }

    private func processCleartext(_ data: Data) {
        guard !data.isEmpty, let decryptor, let protocolLayer else { return }
        do {
            let plain = try protocolLayer.postDecrypt(decryptor.process(data))
            if !plain.isEmpty {
                if inboundOffset == inbound.count {
                    inbound = plain
                    inboundOffset = 0
                } else {
                    inbound.append(plain)
                }
            }
        } catch {
            fail(error)
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if inboundOffset < inbound.count {
            let chunk = takeInboundChunk(maxLen: max(1, pendingMaximum))
            pendingReceive = nil
            queue.async { completion(chunk, false, nil) }
        } else if eof {
            pendingReceive = nil
            queue.async { completion(nil, true, nil) }
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        let onFail = onFailure
        conn.close()
        queue.async {
            pending?(nil, false, error)
            onFail?(error)
        }
    }
}

// MARK: - UDP transport

/// UDP 数据报的 protocol 层（客户端方向）。
///
/// 与 TCP 的帧协议不同，SSR 的 UDP 没有跨包状态：每个数据报自带完整封装，
/// 丢包/乱序都不影响后续包。三种形态：
///
///   - origin / auth_sha1_v4：protocol 层不存在，加密后直接上线；
///   - auth_aes128_*：明文 + userID(4) + HMAC(hash, userKey, 明文+userID)[:4]；
///     回包只有 HMAC(key, 整个包)[:4]（没有 userID），且 HMAC 用的是流加密
///     key 而不是 userKey——这是上游客户端的既定行为，不是笔误；
///   - auth_chain_a/b/c/d：RC4 加密后 append 随机填充 + 3B authData +
///     LE32(userID ^ HMAC(key, authData)[:4]) + HMAC(userKey, 整包)[:1]；
///     回包换成 7B authData、没有 userID，其余对称。
///     auth_chain 的 UDP 编解码只有一套（上游 c/d 继承 a 的 UDP 实现，
///     填充长度表只用于 TCP 帧）。
struct SSRUDPCodec {
    private enum Layer {
        case passthrough
        case authAES128(SSRHash)
        case authChain
    }

    private let layer: Layer
    /// 流加密 key（auth_* 里作为 macKey 的前半段）。
    private let key: Data
    /// 协议层实际使用的用户 key（单用户时等于 key）。
    private let userKey: Data
    private let userID: UInt32

    init(kind: SSRProtocolKind, key: Data, param: String) {
        switch kind {
        case .origin, .authSHA1V4:
            layer = .passthrough
            userKey = key
            userID = 0
        case .authAES128MD5, .authAES128SHA1:
            let hash: SSRHash = kind == .authAES128MD5 ? .md5 : .sha1
            var resolvedKey = key
            var resolvedID = UInt32.random(in: 0...UInt32.max)
            let parts = param.split(separator: ":", maxSplits: 1)
            if parts.count == 2, let numeric = UInt32(parts[0]) {
                resolvedID = numeric
                resolvedKey = hash.digest(Data(parts[1].utf8))
            }
            layer = .authAES128(hash)
            userKey = resolvedKey
            userID = resolvedID
        case .authChain:
            // UDP 数据报格式只有一套：a/b/c/d 完全通用（上游的 UDP 编解码
            // 都继承 auth_chain_a，c/d 只改了 TCP 的填充长度规则）。
            var resolvedKey = key
            var resolvedID = UInt32.random(in: 0...UInt32.max)
            let parts = param.split(separator: ":", maxSplits: 1)
            if parts.count == 2, let numeric = UInt32(parts[0]) {
                resolvedID = numeric
                resolvedKey = Data(parts[1].utf8)
            }
            layer = .authChain
            userKey = resolvedKey
            userID = resolvedID
        }
        self.key = key
    }

    /// 明文（SOCKS5 地址 + payload）→ 交给流加密层的字节。
    func encode(_ plaintext: Data) throws -> Data {
        switch layer {
        case .passthrough:
            return plaintext
        case .authAES128(let hash):
            var out = plaintext
            out.append(SSRWire.le32(userID))
            out.append(contentsOf: hash.hmac(userKey, out).prefix(4))
            return out
        case .authChain:
            let authData = SSRWire.randomBytes(3)
            let md5 = Self.hmacMD5(key: key, authData)
            var random = SSRXorShift128Plus()
            random.initFromBin(md5)
            let randomLength = Int(random.next() % 127)
            let uid = userID ^ SSRWire.le32(md5, 0)
            guard let rc4 = SSRRC4(key: Self.rc4Key(userKey: userKey, md5: md5)) else {
                throw SSRProtocolError.invalidLength(plaintext.count)
            }
            var out = rc4.process(plaintext)
            out.append(SSRWire.randomBytes(randomLength))
            out.append(authData)
            out.append(SSRWire.le32(uid))
            out.append(contentsOf: Self.hmacMD5(key: userKey, out).prefix(1))
            return out
        }
    }

    /// 解密后的字节 → 明文。校验失败必须抛错，不能把坏包当数据放行。
    func decode(_ data: Data) throws -> Data {
        switch layer {
        case .passthrough:
            return data
        case .authAES128(let hash):
            guard data.count > 4 else {
                throw SSRProtocolError.invalidLength(data.count)
            }
            let count = data.count
            let body = Data(data.prefix(count - 4))
            let tag = Data(data.suffix(4))
            // 回包 HMAC 固定用流加密 key（上游 client_udp_post_decrypt 如此）。
            guard Data(hash.hmac(key, body).prefix(4)) == tag else {
                throw SSRProtocolError.checksumMismatch
            }
            return body
        case .authChain:
            guard data.count >= 9 else {
                throw SSRProtocolError.invalidLength(data.count)
            }
            let bytes = [UInt8](data)
            let body = Data(bytes[0..<(bytes.count - 1)])
            guard Data(Self.hmacMD5(key: userKey, body).prefix(1))
                == Data(bytes[(bytes.count - 1)...]) else {
                throw SSRProtocolError.checksumMismatch
            }
            let authData = Data(bytes[(bytes.count - 8)..<(bytes.count - 1)])
            let md5 = Self.hmacMD5(key: key, authData)
            var random = SSRXorShift128Plus()
            random.initFromBin(md5)
            let randomLength = Int(random.next() % 127)
            let cipherLength = bytes.count - 8 - randomLength
            guard cipherLength > 0 else {
                throw SSRProtocolError.invalidLength(data.count)
            }
            guard let rc4 = SSRRC4(key: Self.rc4Key(userKey: userKey, md5: md5)) else {
                throw SSRProtocolError.invalidLength(data.count)
            }
            return rc4.process(Data(bytes[0..<cipherLength]))
        }
    }

    /// auth_chain 的 RC4 密钥：EVP_BytesToKey(base64(userKey)+base64(md5Data))。
    private static func rc4Key(userKey: Data, md5: Data) -> Data {
        let text = userKey.base64EncodedString() + md5.base64EncodedString()
        return SSRKey.derive(password: Data(text.utf8), length: 16)
    }

    private static func hmacMD5(key: Data, _ data: Data) -> Data {
        Data(HMAC<Insecure.MD5>.authenticationCode(
            for: data, using: SymmetricKey(data: key)))
    }
}

/// SSR UDP 通道：一条 UDP socket 对应一个出口节点，每个 send 的数据报独立
/// 加密，回包按 protocol 层校验/剥离后交回 (payload, 目标地址)。
final class SSRUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private static let maxQueuedReplies = 1024

    private let connection: ManagedNWConnection
    private let key: Data
    private let codec: SSRUDPCodec

    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(payload: Data, address: String)] = []
    private var repliesHead = 0
    private var closed = false
    private var failure: Error?

    init(server: String, port: UInt16, key: Data, codec: SSRUDPCodec,
         queue: DispatchQueue) {
        self.key = key
        self.codec = codec
        let params = NWParameters.udp
        ProxyTransport.applyDefaultPhysicalInterface(to: params, host: server)
        self.connection = ManagedNWConnection(
            host: NWEndpoint.Host(server),
            port: NWEndpoint.Port(rawValue: port)!,
            using: params)
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let e):
                self?.fail(DialerError.transport("ssr UDP 连接失败：\(e)"))
            case .cancelled:
                self?.fail(DialerError.transport("ssr UDP 连接已取消"))
            default:
                break
            }
        }
        connection.start(queue: queue)
        readNext()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if let error = currentFailure {
            return error
        }
        guard let address = SOCKS5Address.encode(host: host, port: port) else {
            return DialerError.badConfig("ssr UDP 目标地址过长")
        }
        var plain = Data(capacity: address.count + payload.count)
        plain.append(contentsOf: address)
        plain.append(payload)
        do {
            let framed = try codec.encode(plain)
            let iv = SSRWire.randomBytes(16)
            guard let encryptor = SSRCFB(key: key, iv: iv, encrypt: true) else {
                return DialerError.transport("ssr UDP 初始化加密失败")
            }
            let encrypted = encryptor.process(framed)
            var packet = Data(capacity: iv.count + encrypted.count)
            packet.append(iv)
            packet.append(encrypted)
            if packet.count > 65507 {
                return DialerError.badConfig(
                    "ssr UDP 数据报 \(packet.count)B 超过 UDP 上限 65507B")
            }
            connection.send(content: packet, completion: .contentProcessed {
                [weak self] error in
                guard let error else { return }
                self?.fail(DialerError.transport("ssr UDP 发送失败：\(error)"))
            })
            return nil
        } catch {
            return error
        }
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock()
        defer { lock.unlock() }
        guard repliesHead < replies.count else { return nil }
        let reply = replies[repliesHead]
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return reply
    }

    func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        lock.unlock()
        connection.close()
        semaphore.signal()
    }

    private var currentFailure: Error? {
        lock.lock()
        defer { lock.unlock() }
        if let failure { return failure }
        return closed ? DialerError.transport("ssr UDP 通道已关闭") : nil
    }

    private func readNext() {
        lock.lock()
        let stopped = closed
        lock.unlock()
        if stopped { return }
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if let error {
                self.fail(DialerError.transport("ssr UDP 接收失败：\(error)"))
                return
            }
            if let data, !data.isEmpty {
                if let reply = self.decode(data) {
                    var shouldSignal = false
                    self.lock.lock()
                    if !self.closed {
                        if self.replies.count - self.repliesHead >= Self.maxQueuedReplies {
                            self.repliesHead += 1
                        } else {
                            shouldSignal = true
                        }
                        self.replies.append(reply)
                        if self.repliesHead >= 64 && self.repliesHead * 2 >= self.replies.count {
                            self.replies.removeFirst(self.repliesHead)
                            self.repliesHead = 0
                        }
                    }
                    self.lock.unlock()
                    if shouldSignal {
                        self.semaphore.signal()
                    }
                }
            }
            self.readNext()
        }
    }

    /// 一个 UDP 数据报 → (payload, 回包目标地址)。单个损坏/验签失败包直接丢弃，
    /// 不杀死整个 UDP 通道（C-5）。
    private func decode(_ packet: Data) -> (payload: Data, address: String)? {
        guard packet.count > 16 else { return nil }
        let iv = Data(packet.prefix(16))
        guard let decryptor = SSRCFB(key: key, iv: iv, encrypt: false) else { return nil }
        do {
            let plain = try codec.decode(decryptor.process(Data(packet.dropFirst(16))))
            guard let parsed = SOCKS5Address.decode(plain) else { return nil }
            let address = parsed.host.contains(":")
                ? "[\(parsed.host)]:\(parsed.port)" : "\(parsed.host):\(parsed.port)"
            return (parsed.payload, address)
        } catch {
            return nil
        }
    }

    private func fail(_ error: Error) {
        lock.lock()
        if closed || failure != nil {
            lock.unlock()
            return
        }
        failure = error
        closed = true
        lock.unlock()
        connection.close()
        semaphore.signal()
    }
}
