import CryptoKit
import Foundation

/// ShadowQUIC 的 JLS 握手：自写的 TLS 1.3 客户端（QUIC 形态，无记录层）。
///
/// 为什么不用 BoringSSL 的 SSL 状态机：JLS 要求把 ClientHello.random 整体替换
/// 成一段派生值，而 BoringSSL 既不暴露也不允许注入 ClientHello.random。这里
/// 自己构造 ClientHello、自己做 TLS 1.3 密钥调度，BoringSSL 只提供密码学原语
/// （X25519、HKDF、AES-GCM、X509 验签/证书链），与 `metacubex/jls-tls` 的
/// `jls.go` 逐字节对齐：
///
///     authData = ClientHello（含 4 字节握手头）random 32 字节清零
///     nonce    = SHA256(username || authData)
///     key      = SHA256(password || authData)
///     seed     = 原始 random 的前 16 字节
///     random   = AES-256-GCM-Seal(key, nonce, seed) = 16B 密文 + 16B tag
///
/// 服务端用同样的方式替换 ServerHello.random；客户端解密成功才算 JLS 认证
/// 通过（通过后与 Go 客户端一致，跳过证书链校验，但仍校验 CertificateVerify）。
///
/// 只实现 1-RTT 与 PSK 会话恢复（0-RTT）：无客户端证书。
/// cipher suite 列表与 key_share 组可由构造参数配置（缺省仍是
/// TLS_AES_128_GCM_SHA256 + X25519 的历史形态）：SHA384 套件的 transcript
/// 哈希、HKDF、Finished、binder 与 early traffic 派生全部跟随协商套件；
/// X25519MLKEM768 经 CryptoKit MLKEM768 生成（与 WireGuard 混合握手的
/// 同一原语）。HelloRetryRequest / 客户端证书仍会在握手前明确报错。
///
/// 0-RTT：NewSessionTicket 里的 PSK 与 ticket 存进 `QUICSessionCache` 的
/// 不透明 blob（本文件定义线格式），下一次握手带 pre_shared_key + early_data；
/// binder 在 JLS 替换 ClientHello.random 之后、对截断掉 binders 向量的整条
/// 消息计算。服务端拒绝早数据时 EE 不带 early_data，连接层按 1-RTT 重发。
final class QUICJLSHandshakeProvider: QUICHandshakeProvider {
    private enum State {
        case idle
        case waitServerHello
        case waitServerFlight
        case waitFinished
        case complete
        case failed
    }

    private struct Configuration {
        let serverName: String?
        let alpn: [String]
        let insecure: Bool
        let transportParams: Data
        let pinnedServerPublicKey: Data?
    }

    private let configuration: Configuration
    private let username: Data
    private let password: Data
    /// 构造时可配的 ClientHello 参数（Dialer 传入；缺省 = 历史固定形态）。
    private let offeredCipherSuites: [UInt16]
    private let offeredKeyShareGroups: [UInt16]
    /// 已接受的 resumption 票所属 suite（binder 在协商前按它派生）。
    private let resumptionCipherSuite: UInt16?
    /// ServerHello 选定的 suite；0 = 尚未协商。
    private var negotiatedCipherSuite: UInt16 = 0
    /// X25519MLKEM768 的本地 KEM 私钥（只配了该组时生成）。
    private var mlkemPrivateKey: MLKEM768.PrivateKey?

    private var state: State = .idle
    private var buffer: [UInt8] = []
    private var transcript = Data()
    private var privateKey = Data()
    private var publicKey = Data()
    private var clientHello = Data()

    private var handshakeSecret = Data()
    private var masterSecret = Data()
    private var clientHandshakeTrafficSecret = Data()
    private var serverHandshakeTrafficSecret = Data()
    private var transcriptAfterServerFinished = Data()
    private var transcriptAfterClientFinished = Data()
    private var resumptionMasterSecret = Data()
    private var peerTransportParameters = Data()
    private var peerCertificateChain: [Data] = []
    var negotiatedALPN = ""
    private var jlsAuthenticated = false
    private var gotEncryptedExtensions = false
    private var gotCertificate = false
    private var gotCertificateVerify = false

    // 0-RTT / 会话恢复
    private let resumption: JLSSession?
    private let enableEarlyData: Bool
    /// 上次 NewSessionTicket 里的 PSK；服务端选中 pre_shared_key 时进入密钥调度。
    private var usingPSK = false
    private var earlyDataOffered = false
    private var earlyDataAccepted = false
    private var earlyDataRejected = false
    private var postHandshakeBuffer: [UInt8] = []


    var handshakeDataHandler: ((Int, Data) -> Void)?
    var flushHandler: (() -> Void)?
    var alertHandler: ((Int, UInt8) -> Void)?
    var sessionHandler: ((Data) -> Void)?
    var earlyDataRejectedHandler: (() -> Void)?
    var secretsHandler: ((Int, Data?, Data?, UInt16) -> Void)?

    /// - Parameters:
    ///   - cipherSuites: ClientHello 提供的 TLS 1.3 cipher suite（优先序）；
    ///     只接受 0x1301/0x1302/0x1303。
    ///   - keyShareGroups: ClientHello 提供的 key_share 组（优先序）与
    ///     supported_groups；只接受 X25519 (0x001d) 与 X25519MLKEM768
    ///     (0x11ec)。两个组都配时会发两份 share，服务端选哪组都不需要
    ///     HelloRetryRequest。缺省 [0x001d] 与改造前逐字节一致。
    init(parameters: QUICHandshakeParameters, username: String,
         password: String,
         cipherSuites: [UInt16] = [0x1301],
         keyShareGroups: [UInt16] = [0x001d]) throws {
        guard !username.isEmpty, !password.isEmpty else {
            throw QUICJLSError.configuration("JLS 需要非空的 username/password")
        }
        guard parameters.clientCertificateChainDER.isEmpty,
              parameters.clientPrivateKeyDER == nil,
              parameters.clientCertificatePEM == nil,
              parameters.clientPrivateKeyPEM == nil else {
            throw QUICJLSError.configuration("JLS 握手不支持客户端证书")
        }
        guard !parameters.alpn.isEmpty else {
            throw QUICJLSError.configuration("ALPN 不能为空")
        }
        guard !cipherSuites.isEmpty,
              cipherSuites.allSatisfy({ [0x1301, 0x1302, 0x1303].contains($0) }),
              Set(cipherSuites).count == cipherSuites.count else {
            throw QUICJLSError.configuration(
                "JLS cipherSuites 非法（只接受 0x1301/0x1302/0x1303 且不重复）")
        }
        guard !keyShareGroups.isEmpty,
              keyShareGroups.allSatisfy({ [0x001d, 0x11ec].contains($0) }),
              Set(keyShareGroups).count == keyShareGroups.count else {
            throw QUICJLSError.configuration(
                "JLS keyShareGroups 非法（只接受 X25519/X25519MLKEM768 且不重复）")
        }
        self.offeredCipherSuites = cipherSuites
        self.offeredKeyShareGroups = keyShareGroups
        configuration = Configuration(
            serverName: parameters.serverName,
            alpn: parameters.alpn,
            insecure: parameters.insecure,
            transportParams: parameters.transportParams,
            pinnedServerPublicKey: parameters.pinnedServerPublicKeyDER)
        self.username = Data(username.utf8)
        self.password = Data(password.utf8)
        self.enableEarlyData = parameters.enableEarlyData
        var acceptedResumptionSuite: UInt16?
        if let blob = parameters.session {
            // blob 是 QUICSessionCache 里的不透明数据；身份/ALPN/位数不匹配时
            // 不复用（例如节点换了 username），而不是拿旧票去试探。
            if let parsed = JLSSessionBlob(data: blob),
               parsed.username == username,
               parsed.alpn == (parameters.alpn.first ?? ""),
               cipherSuites.contains(parsed.cipherSuite) {
                resumption = parsed.session
                acceptedResumptionSuite = parsed.cipherSuite
            } else {
                resumption = nil
            }
        } else {
            resumption = nil
        }
        self.resumptionCipherSuite = acceptedResumptionSuite
    }

    var isHandshakeComplete: Bool { state == .complete }
    var peerTransportParams: Data { peerTransportParameters }
    /// 协商后的 suite；协商前回落到 PSK 所属 suite / 首选 suite（level-1
    /// 秘密在 ClientHello 构造时就要报给连接层）。
    var cipherID: UInt16 {
        negotiatedCipherSuite != 0 ? negotiatedCipherSuite
            : (resumptionCipherSuite ?? offeredCipherSuites.first ?? 0x1301)
    }

    private func hashFunction(for suite: UInt16) -> QUICHashFunction {
        suite == 0x1302 ? .sha384 : .sha256
    }

    /// 当前密钥调度用的哈希：协商后跟协商套件，协商前跟 PSK 套件/首选套件。
    private var suiteHash: QUICHashFunction {
        hashFunction(for: cipherID)
    }

    private func hashData(_ data: Data, _ hash: QUICHashFunction) -> Data {
        hash == .sha256 ? Data(SHA256.hash(data: data)) : Data(SHA384.hash(data: data))
    }

    /// Finished/binder 的 HMAC：算法必须与 suite 哈希一致（SHA384 套件用
    /// HMAC-SHA384、输出 48 字节），这是本文件此前写死 SHA256 的全部位置。
    private func macData(key: Data, message: Data, hash: QUICHashFunction) -> Data {
        if hash == .sha256 {
            return Data(HMAC<SHA256>.authenticationCode(for: message,
                                                        using: SymmetricKey(data: key)))
        }
        return Data(HMAC<SHA384>.authenticationCode(for: message,
                                                    using: SymmetricKey(data: key)))
    }

    var sessionBlob: Data? { nil }
    var isSessionReused: Bool { usingPSK }
    var isEarlyDataCapableSession: Bool { resumption?.earlyData ?? false }
    var isEarlyDataOffered: Bool { earlyDataOffered }
    var isEarlyDataAccepted: Bool { earlyDataAccepted }
    var isEarlyDataRejected: Bool { earlyDataRejected }

    // MARK: - 握手驱动

    func start() throws {
        switch state {
        case .idle:
            break
        case .waitServerHello, .waitServerFlight, .waitFinished, .complete:
            // 0-RTT 被拒时连接层调用 resetEarlyDataReject() 后重新 start；
            // 这里不重建 ClientHello，只让现有握手继续（与 BoringSSL 一致）。
            return
        case .failed:
            throw QUICJLSError.protocolViolation("JLS 握手已经失败")
        }
        privateKey = quicRandomBytes(32)
        guard privateKey.count == 32,
              let publicKey = quicX25519PublicFromPrivate(privateKey) else {
            throw QUICJLSError.crypto("X25519 密钥生成失败")
        }
        self.publicKey = publicKey
        if offeredKeyShareGroups.contains(0x11ec) {
            do {
                mlkemPrivateKey = try MLKEM768.PrivateKey()
            } catch {
                throw QUICJLSError.crypto("ML-KEM-768 密钥生成失败：\(error)")
            }
        }
        clientHello = try buildClientHello()
        transcript.append(clientHello)
        state = .waitServerHello
        handshakeDataHandler?(0, clientHello)
    }

    func provideHandshakeData(_ data: Data, level: Int) throws {
        guard state != .failed else {
            throw QUICJLSError.protocolViolation("JLS 握手已经失败")
        }
        switch level {
        case 0:
            if state == .complete { return }
            guard state == .waitServerHello else {
                throw QUICJLSError.protocolViolation("Initial 阶段收到额外的 CRYPTO 数据")
            }
            try consume(data, level: 0)
        case 2:
            if state == .complete { return }
            guard state == .waitServerFlight || state == .waitFinished else {
                throw QUICJLSError.protocolViolation("Handshake 阶段收到意外的 CRYPTO 数据")
            }
            try consume(data, level: 2)
        case 3:
            // post-handshake：NewSessionTicket / KeyUpdate。1-RTT 不支持恢复，
            // 只消费不处理；KeyUpdate 在 QUIC 里由连接层自己的机制负责。
            try consumePostHandshake(data)
        default:
            throw QUICJLSError.protocolViolation("未知加密级别 \(level)")
        }
    }

    func processPostHandshake() throws {}

    func resetEarlyDataReject() throws {
        guard earlyDataRejected else {
            throw QUICJLSError.protocolViolation("JLS 没有待重置的早数据拒绝")
        }
        // 握手本身不变（服务端已经在做 1-RTT 握手），只清掉「已通知」状态，
        // 让连接层重发 0-RTT 数据。与 BoringSSL 的 SSL_reset_early_data_reject 一致。
        earlyDataRejected = false
    }

    func exportKeyingMaterial(label: Data, context: Data, length: Int) -> Data? {
        guard state == .complete, length > 0 else { return nil }
        let exporterSecret = Data(deriveSecret(
            secret: masterSecret, label: "exp master",
            transcriptHash: transcriptAfterServerFinished, hash: suiteHash))
        // RFC 8446 §7.5：RFC 5705 exporter 的 label 不再加 "tls13 " 前缀。
        let contextHash = hashData(context, suiteHash)
        guard let derived = QUICHKDF.expand(
            prk: exporterSecret, info: Self.exporterInfo(label: label,
                                                         context: contextHash,
                                                         length: length),
            length: length, hash: suiteHash) else { return nil }
        return derived
    }

    // MARK: - 消息分帧

    private func consume(_ data: Data, level: Int) throws {
        buffer.append(contentsOf: data)
        while buffer.count >= 4 {
            let length = Int(buffer[1]) << 16 | Int(buffer[2]) << 8 | Int(buffer[3])
            let total = 4 + length
            guard total <= 64 * 1024 else {
                throw QUICJLSError.protocolViolation("握手消息过大（\(total) 字节）")
            }
            guard buffer.count >= total else { return }
            let raw = Data(buffer[0..<total])
            buffer.removeFirst(total)
            if level == 0 {
                guard state == .waitServerHello else {
                    throw QUICJLSError.protocolViolation("Initial 阶段收到多余握手消息")
                }
                try handleServerHello(raw)
            } else {
                guard level >= 2 else {
                    throw QUICJLSError.protocolViolation("握手消息加密级别非法：\(level)")
                }
                try handleHandshakeMessage(raw)
            }
        }
    }

    private func consumePostHandshake(_ data: Data) throws {
        postHandshakeBuffer.append(contentsOf: data)
        while postHandshakeBuffer.count >= 4 {
            let length = Int(postHandshakeBuffer[1]) << 16
                | Int(postHandshakeBuffer[2]) << 8 | Int(postHandshakeBuffer[3])
            let total = 4 + length
            guard total <= 256 * 1024 else {
                throw QUICJLSError.protocolViolation(
                    "post-handshake 消息过大（\(total) 字节）")
            }
            guard postHandshakeBuffer.count >= total else { return }
            let raw = Data(postHandshakeBuffer[0..<total])
            postHandshakeBuffer.removeFirst(total)
            if raw[raw.startIndex] == 4 {  // NewSessionTicket
                try handleNewSessionTicket(raw)
            }
            // KeyUpdate 等消息由 QUIC 连接层自己的密钥轮换负责，这里只消费。
        }
    }

    /// NewSessionTicket（RFC 8446 §4.6.1）。PSK 用 resumption_master_secret
    /// 和 ticket_nonce 派生；连同 ticket 一起写进不透明缓存 blob。
    private func handleNewSessionTicket(_ raw: Data) throws {
        var reader = TLSReader(Array(raw.dropFirst(4)))
        let lifetime = try reader.u32()
        let ageAdd = try reader.u32()
        let nonce = try reader.bytes(Int(try reader.u8()))
        let ticket = try reader.bytes(Int(try reader.u16()))
        let extensions = try reader.extensions()
        var earlyData = false
        if let ext = extensions[0x002a]?.first {
            var value = TLSReader(ext)
            earlyData = try value.u32() == 0xffffffff
        }
        guard lifetime > 0, !ticket.isEmpty,
              jlsAuthenticated, !resumptionMasterSecret.isEmpty else {
            return
        }
        // PSK 长度 = 协商套件哈希长度（SHA384 套件 48 字节）。
        let psk = Data(expandLabel(
            secret: resumptionMasterSecret, label: "resumption",
            context: Data(nonce), length: suiteHash.length, hash: suiteHash))
        let session = JLSSession(ticket: Data(ticket), psk: psk, ageAdd: ageAdd,
                                 receivedAtMillis: UInt64(
                                    Date().timeIntervalSince1970 * 1000),
                                 lifetimeSeconds: lifetime,
                                 earlyData: earlyData)
        let blob = JLSSessionBlob(
            cipherSuite: cipherID, alpn: configuration.alpn.first ?? "",
            username: String(decoding: username, as: UTF8.self),
            session: session)
        sessionHandler?(blob.encoded())
    }

    private func handleServerHello(_ raw: Data) throws {
        var reader = TLSReader([UInt8](raw))
        guard try reader.u8() == 2 else {
            throw QUICJLSError.protocolViolation("服务端第一条消息不是 ServerHello")
        }
        _ = try reader.u24()
        let body = try reader.remaining()
        var hello = TLSReader(body)
        _ = try hello.u16()  // legacy_version
        let random = try hello.bytes(32)
        if Data(random) == Self.helloRetryRequestRandom {
            throw QUICJLSError.protocolViolation("服务端要求 HelloRetryRequest（JLS 不实现 HRR）")
        }
        let sessionID = try hello.bytes(Int(try hello.u8()))
        _ = sessionID
        let cipherSuite = try hello.u16()
        guard offeredCipherSuites.contains(cipherSuite) else {
            throw QUICJLSError.protocolViolation(
                "服务端选择了未提供的 cipher suite 0x\(String(cipherSuite, radix: 16))")
        }
        guard try hello.u8() == 0 else {
            throw QUICJLSError.protocolViolation("服务端选择了非零压缩方法")
        }
        let extensions = try hello.extensions()
        guard extensions[0x002b]?.first?.count == 2,
              extensions[0x002b]?.first?.first == 0x03,
              extensions[0x002b]?.first?.last == 0x04 else {
            throw QUICJLSError.protocolViolation("服务端没有选择 TLS 1.3")
        }
        // pre_shared_key = selected_identity(0)；只有 0 个 identity。
        if let selected = extensions[0x0029]?.first {
            var psk = TLSReader(selected)
            let identity = try psk.u16()
            guard resumption != nil else {
                throw QUICJLSError.protocolViolation("服务端选择了未提供的 PSK")
            }
            guard identity == 0 else {
                throw QUICJLSError.protocolViolation(
                    "服务端选择了未知的 PSK identity \(identity)")
            }
            usingPSK = true
        } else {
            usingPSK = false
        }
        if usingPSK, let resumptionCipherSuite, cipherSuite != resumptionCipherSuite {
            // binder 在 ClientHello 里已按 PSK 所属 suite 的哈希算好；服务端
            // 选别的 suite 后整个密钥调度无法自洽，按协议错误拒绝而不是猜。
            throw QUICJLSError.protocolViolation(
                "服务端为 PSK 会话选择了与票面不一致的 cipher suite "
                + "0x\(String(cipherSuite, radix: 16))（票面 0x\(String(resumptionCipherSuite, radix: 16))）")
        }
        negotiatedCipherSuite = cipherSuite
        guard let keyShare = extensions[0x0033]?.first else {
            throw QUICJLSError.protocolViolation("ServerHello 缺少 key_share")
        }
        var share = TLSReader(keyShare)
        let selectedGroup = try share.u16()
        let peerShare = try share.bytes(Int(try share.u16()))
        let sharedSecret: Data
        switch selectedGroup {
        case 0x001d:
            guard offeredKeyShareGroups.contains(0x001d) else {
                throw QUICJLSError.protocolViolation("服务端选择了未提供的 X25519 组")
            }
            guard peerShare.count == 32 else {
                throw QUICJLSError.protocolViolation("X25519 公钥长度不是 32")
            }
            guard let secret = quicX25519SharedSecret(privateKey: privateKey,
                                                      peerPublicKey: Data(peerShare)) else {
                throw QUICJLSError.crypto("X25519 共享密钥计算失败")
            }
            sharedSecret = secret
        case 0x11ec:
            // X25519MLKEM768：server share = ML-KEM 密文(1088) || X25519 公钥(32)，
            // shared secret = ML-KEM ss(32) || X25519 ss(32)（与 HybridKEM.h 同序）。
            guard offeredKeyShareGroups.contains(0x11ec), peerShare.count == 1120,
                  let kemPrivateKey = mlkemPrivateKey else {
                throw QUICJLSError.protocolViolation(
                    "服务端选择了 X25519MLKEM768，但本端未提供该组或 share 长度非法")
            }
            let kemSecret: Data
            do {
                kemSecret = try kemPrivateKey.decapsulate(
                    Data(peerShare.prefix(1088))).withUnsafeBytes { Data($0) }
            } catch {
                throw QUICJLSError.crypto("ML-KEM-768 解封失败：\(error)")
            }
            guard let xSecret = quicX25519SharedSecret(
                privateKey: privateKey, peerPublicKey: Data(peerShare.suffix(32))) else {
                throw QUICJLSError.crypto("混合组中的 X25519 共享密钥计算失败")
            }
            sharedSecret = kemSecret + xSecret
        default:
            throw QUICJLSError.protocolViolation(
                "服务端选择了未提供的 key_share 组 0x\(String(selectedGroup, radix: 16))")
        }

        // JLS：ServerHello.random 必须能被 username/password 派生的 key 解开。
        var authData = [UInt8](raw)
        let randomOffset = 4 + 2
        for index in randomOffset..<(randomOffset + 32) { authData[index] = 0 }
        let nonce = SHA256.hash(data: username + Data(authData))
        let key = SHA256.hash(data: password + Data(authData))
        let fakeRandom = Data(random)
        let opened = quicGCMOpen(key: Data(key), nonce: Data(nonce), ciphertext: fakeRandom)
        // 与 Go 客户端一致：JLS 失败不立即断开，落到「普通证书链校验」；
        // JLS 成功时证书链是伪装证书，跳过链校验（CertificateVerify 仍校验）。
        jlsAuthenticated = opened?.count == 16
        // 恢复会话时服务端不发证书链，退无可退：必须由 JLS 证明身份。
        if usingPSK, !jlsAuthenticated, !configuration.insecure {
            throw QUICJLSError.authentication("恢复会话的 ServerHello 没有通过 JLS 认证")
        }

        transcript.append(raw)
        deriveHandshakeSecrets(sharedSecret: sharedSecret)
        secretsHandler?(2, serverHandshakeTrafficSecret,
                        clientHandshakeTrafficSecret, cipherSuite)
        state = .waitServerFlight
    }

    private func handleHandshakeMessage(_ raw: Data) throws {
        let type = raw[raw.startIndex]
        switch type {
        case 8:  // EncryptedExtensions
            guard !gotEncryptedExtensions else {
                throw QUICJLSError.protocolViolation("重复的 EncryptedExtensions")
            }
            var reader = TLSReader(Array(raw.dropFirst(4)))
            let extensions = try reader.extensions()
            if let alpn = extensions[0x0010]?.first, !alpn.isEmpty {
                var list = TLSReader(alpn)
                let listLength = Int(try list.u16())
                var names: [String] = []
                var consumed = 0
                while consumed < listLength, !list.isAtEnd {
                    let nameLength = Int(try list.u8())
                    let name = try list.bytes(nameLength)
                    consumed += 1 + nameLength
                    if let text = String(bytes: name, encoding: .utf8) {
                        names.append(text)
                    }
                }
                guard let selected = names.first,
                      configuration.alpn.contains(selected) else {
                    throw QUICJLSError.protocolViolation(
                        "服务端选择了未提供的 ALPN：\(names.joined(separator: ","))")
                }
                negotiatedALPN = selected
            }
            if let parameters = extensions[0x0039]?.first {
                peerTransportParameters = Data(parameters)
            }
            // early_data（42）只有在服务端接受 0-RTT 时出现。
            if extensions[0x002a] != nil {
                guard earlyDataOffered, usingPSK else {
                    throw QUICJLSError.protocolViolation(
                        "服务端接受了没有提供的 early data")
                }
                earlyDataAccepted = true
            } else if earlyDataOffered, !earlyDataRejected {
                earlyDataRejected = true
                earlyDataRejectedHandler?()
            }
            gotEncryptedExtensions = true
            transcript.append(raw)
        case 11:  // Certificate
            guard gotEncryptedExtensions, !usingPSK, !gotCertificate else {
                throw QUICJLSError.protocolViolation("未预期的 Certificate 消息")
            }
            var reader = TLSReader(Array(raw.dropFirst(4)))
            _ = try reader.bytes(Int(try reader.u8()))
            let list = try reader.bytes(Int(try reader.u24()))
            var chainReader = TLSReader(list)
            var chain: [Data] = []
            while !chainReader.isAtEnd {
                let der = try chainReader.bytes(Int(try chainReader.u24()))
                let extensionsLength = Int(try chainReader.u16())
                _ = try chainReader.bytes(extensionsLength)
                chain.append(Data(der))
            }
            guard !chain.isEmpty else {
                throw QUICJLSError.protocolViolation("服务端证书链为空")
            }
            peerCertificateChain = chain
            if let pinned = configuration.pinnedServerPublicKey, !pinned.isEmpty {
                guard let spki = QUICX509SubjectPublicKeyInfo(chain[0]),
                      spki == pinned else {
                    throw QUICJLSError.authentication("服务端公钥 pin 不匹配")
                }
            }
            if !configuration.insecure, !jlsAuthenticated {
                if let errMsg = quicVerifyCertificateChain(
                    chain, hostname: configuration.serverName) {
                    throw QUICJLSError.authentication(errMsg)
                }
            }
            gotCertificate = true
            transcript.append(raw)
        case 13:
            throw QUICJLSError.protocolViolation("JLS 握手不支持客户端证书请求")
        case 15:  // CertificateVerify
            guard gotCertificate, !usingPSK, !gotCertificateVerify, !peerCertificateChain.isEmpty else {
                throw QUICJLSError.protocolViolation("收到 CertificateVerify 但状态/证书前置条件不满足")
            }
            var reader = TLSReader(Array(raw.dropFirst(4)))
            let algorithm = try reader.u16()
            let signature = try reader.bytes(Int(try reader.u16()))
            // JLS 协议语义（jls-tls handshake_client_tls13.go:663-668）：
            // 仅当 ServerHello 32B AES-256-GCM JLS MAC 已验证通过（jlsAuthenticated == true）
            // 时跳过 CertificateVerify 验签（伪装证书无服务端私钥），后续仍强制校验 Finished MAC。
            if !jlsAuthenticated {
                let hash = hashData(transcript, suiteHash)
                var content = Data(repeating: 0x20, count: 64)
                content.append(Data("TLS 1.3, server CertificateVerify".utf8))
                content.append(0)
                content.append(Data(hash))
                var error: NSError?
                guard QUICVerifyCertificateSignature(
                    peerCertificateChain[0], Data(signature), content,
                    algorithm, &error) else {
                    throw QUICJLSError.authentication(
                        error?.localizedDescription ?? "CertificateVerify 签名校验失败")
                }
            }
            gotCertificateVerify = true
            transcript.append(raw)
        case 20:  // Finished
            guard gotEncryptedExtensions, (usingPSK || (gotCertificate && gotCertificateVerify)) else {
                throw QUICJLSError.protocolViolation("握手消息序列不完整（缺少证书或签名校验）")
            }
            let hash = hashData(transcript, suiteHash)
            let finishedKey = expandLabel(
                secret: serverHandshakeTrafficSecret, label: "finished",
                context: Data(), length: suiteHash.length, hash: suiteHash)
            let expected = macData(key: Data(finishedKey), message: hash, hash: suiteHash)
            let received = Data(raw.dropFirst(4))
            guard received.count == expected.count,
                  Self.constantTimeEqual(received, expected) else {
                throw QUICJLSError.authentication("服务端 Finished 校验失败")
            }
            transcript.append(raw)
            transcriptAfterServerFinished = hashData(transcript, suiteHash)
            deriveApplicationSecrets()
            emitClientFinished()
            state = .complete
        default:
            throw QUICJLSError.protocolViolation("收到未实现的握手消息类型 \(type)")
        }
    }

    // MARK: - TLS 1.3 密钥调度

    private func deriveHandshakeSecrets(sharedSecret: Data) {
        let hash = suiteHash
        let zeros = [UInt8](repeating: 0, count: hash.length)
        // 会话恢复时 Early Secret 的 IKM 是 PSK；否则是 Hash.length 个 0。
        let ikm: [UInt8]
        if usingPSK, let psk = resumption?.psk, !psk.isEmpty {
            ikm = [UInt8](psk)
        } else {
            ikm = zeros
        }
        let earlySecret = QUICHKDF.extract(salt: [], ikm: ikm, hash: hash)
        // Derive-Secret(., "derived", "") 的 context 是空 transcript 的哈希，
        // 不是空字节（RFC 8446 §7.1）。
        let emptyHash = hashData(Data(), hash)
        let derived = expandLabel(secret: Data(earlySecret), label: "derived",
                                  context: emptyHash, length: hash.length, hash: hash)
        handshakeSecret = Data(QUICHKDF.extract(
            salt: derived, ikm: [UInt8](sharedSecret), hash: hash))
        let transcriptHash = hashData(transcript, hash)
        clientHandshakeTrafficSecret = Data(deriveSecret(
            secret: handshakeSecret, label: "c hs traffic",
            transcriptHash: transcriptHash, hash: hash))
        serverHandshakeTrafficSecret = Data(deriveSecret(
            secret: handshakeSecret, label: "s hs traffic",
            transcriptHash: transcriptHash, hash: hash))
        let derived2 = expandLabel(secret: handshakeSecret, label: "derived",
                                   context: emptyHash, length: hash.length, hash: hash)
        masterSecret = Data(QUICHKDF.extract(
            salt: derived2, ikm: zeros, hash: hash))
    }

    private func deriveApplicationSecrets() {
        let transcriptHash = transcriptAfterServerFinished
        let clientSecret = deriveSecret(secret: masterSecret,
                                        label: "c ap traffic",
                                        transcriptHash: transcriptHash, hash: suiteHash)
        let serverSecret = deriveSecret(secret: masterSecret,
                                        label: "s ap traffic",
                                        transcriptHash: transcriptHash, hash: suiteHash)
        secretsHandler?(3, Data(serverSecret), Data(clientSecret), cipherID)
    }

    private func emitClientFinished() {
        let finishedKey = expandLabel(secret: clientHandshakeTrafficSecret,
                                      label: "finished", context: Data(),
                                      length: suiteHash.length, hash: suiteHash)
        let hash = transcriptAfterServerFinished
        let verifyData = macData(key: Data(finishedKey), message: hash, hash: suiteHash)
        var message: [UInt8] = [20, 0, 0, UInt8(verifyData.count)]
        message.append(contentsOf: verifyData)
        handshakeDataHandler?(2, Data(message))
        // resumption_master_secret 的 transcript 到客户端 Finished 为止；
        // 下一个 NewSessionTicket 的 PSK 从它派生。
        transcript.append(Data(message))
        transcriptAfterClientFinished = hashData(transcript, suiteHash)
        resumptionMasterSecret = Data(deriveSecret(
            secret: masterSecret, label: "res master",
            transcriptHash: transcriptAfterClientFinished, hash: suiteHash))
    }

    private func expandLabel(secret: Data, label: String,
                             context: Data, length: Int, hash: QUICHashFunction) -> [UInt8] {
        QUICHKDF.expandLabel(secret: [UInt8](secret), label: label,
                             context: [UInt8](context), length: length,
                             hash: hash)
    }

    private func deriveSecret(secret: Data, label: String,
                              transcriptHash: Data, hash: QUICHashFunction) -> [UInt8] {
        expandLabel(secret: secret, label: label,
                    context: transcriptHash, length: hash.length, hash: hash)
    }

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var difference: UInt8 = 0
        for index in 0..<a.count { difference |= a[index] ^ b[index] }
        return difference == 0
    }

    // MARK: - ClientHello

    private func buildClientHello() throws -> Data {
        let sessionID = [UInt8](quicRandomBytes(32))
        let random = [UInt8](quicRandomBytes(32))
        let seed = Data(random.prefix(16))

        var extensions: [UInt8] = []
        if let name = configuration.serverName, !name.isEmpty,
           !Self.isIPLiteral(name) {
            let encoded = Array(name.utf8)
            var entry: [UInt8] = [0]  // host_name
            entry += Self.u16(UInt16(encoded.count))
            entry += encoded
            // ServerName 扩展体 = server_name_list 的 u16 长度 + 列表项。
            let body = Self.u16(UInt16(entry.count)) + entry
            extensions += Self.tlsExtension(0x0000, body)
        }
        // supported_groups: 按配置的组列表（优先序）。
        var groupsBody = Self.u16(UInt16(offeredKeyShareGroups.count * 2))
        for group in offeredKeyShareGroups { groupsBody += Self.u16(group) }
        extensions += Self.tlsExtension(0x000a, groupsBody)
        // signature_algorithms：覆盖 ECDSA/RSA-PSS/Ed25519，与 BoringSSL 能验的集合一致。
        let algorithms: [UInt16] = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805,
                                    0x0806, 0x0807, 0x0808]
        var algorithmBody = Self.u16(UInt16(algorithms.count * 2))
        for algorithm in algorithms {
            algorithmBody += Self.u16(algorithm)
        }
        extensions += Self.tlsExtension(0x000d, algorithmBody)
        // ALPN
        var alpnBody: [UInt8] = []
        for name in configuration.alpn {
            let encoded = Array(name.utf8)
            guard encoded.count > 0, encoded.count < 256 else {
                throw QUICJLSError.configuration("ALPN 名称非法")
            }
            alpnBody.append(UInt8(encoded.count))
            alpnBody.append(contentsOf: encoded)
        }
        extensions += Self.tlsExtension(0x0010,
                                        Self.u16(UInt16(alpnBody.count)) + alpnBody)
        // key_share: 按配置的组顺序发 share（同一份 X25519 临时密钥同时
        // 做纯 X25519 share 与混合 share 的 X25519 成分）。
        var shares: [UInt8] = []
        for group in offeredKeyShareGroups {
            switch group {
            case 0x001d:
                shares += Self.u16(0x001d)
                shares += Self.u16(UInt16(publicKey.count))
                shares.append(contentsOf: publicKey)
            case 0x11ec:
                guard let kemPrivateKey = mlkemPrivateKey else {
                    throw QUICJLSError.crypto("MLKEM768 私钥未生成（先调 start()）")
                }
                let kemPublic = kemPrivateKey.publicKey.rawRepresentation
                guard kemPublic.count == 1184 else {
                    throw QUICJLSError.crypto(
                        "ML-KEM-768 公钥长度不是 1184（得到 \(kemPublic.count)）")
                }
                // client share = ML-KEM 公钥(1184) || X25519 公钥(32)。
                shares += Self.u16(0x11ec)
                shares += Self.u16(UInt16(kemPublic.count + publicKey.count))
                shares.append(contentsOf: kemPublic)
                shares.append(contentsOf: publicKey)
            default:
                throw QUICJLSError.configuration("不支持的 key_share 组 \(group)")
            }
        }
        extensions += Self.tlsExtension(0x0033,
                                        Self.u16(UInt16(shares.count)) + shares)
        // psk_key_exchange_modes: psk_dhe_ke
        extensions += Self.tlsExtension(0x002d, [0x01, 0x01])
        // quic_transport_parameters
        extensions += Self.tlsExtension(0x0039, [UInt8](configuration.transportParams))
        // supported_versions: TLS 1.3
        extensions += Self.tlsExtension(0x002b, [0x02, 0x03, 0x04])

        // 0-RTT / 会话恢复：过期 ticket 不发 PSK 与 early_data（RFC 8446 §4.6.1）。
        let nowMillis = UInt64(Date().timeIntervalSince1970 * 1000)
        let activeResumption: JLSSession? = {
            guard let session = resumption else { return nil }
            if session.lifetimeSeconds > 0 {
                let expiryMillis = session.receivedAtMillis &+ UInt64(session.lifetimeSeconds) * 1000
                if nowMillis >= expiryMillis {
                    return nil
                }
            }
            return session
        }()
        // early_data（42）必须在 pre_shared_key（41）之前，
        // pre_shared_key 必须是最后一个扩展。
        let offeringEarlyData = activeResumption?.earlyData == true && enableEarlyData
        if offeringEarlyData {
            extensions += Self.tlsExtension(0x002a, [])
        }
        // binder 按 PSK 所属 suite 的哈希（协商前唯一能确定的哈希）。
        let pskHash = hashFunction(for: resumptionCipherSuite ?? cipherID)
        let binderLength = pskHash.length
        var binderOffsetFromEnd = 0
        if let session = activeResumption {
            guard session.ticket.count > 0, session.ticket.count <= Int(UInt16.max) else {
                throw QUICJLSError.configuration("缓存会话的 ticket 长度非法")
            }
            let ageMillis = nowMillis >= session.receivedAtMillis
                ? nowMillis - session.receivedAtMillis : 0
            // obfuscated_ticket_age = ticket_age + ticket_age_add (mod 2^32)。
            let obfuscatedAge = UInt32(truncatingIfNeeded: ageMillis) &+ session.ageAdd
            var identities: [UInt8] = []
            identities += Self.u16(UInt16(session.ticket.count))
            identities += [UInt8](session.ticket)
            identities += Self.u32(obfuscatedAge)
            // binder 先占位 Hash.length 个 0：JLS 认证数据要先按零值算 fake random。
            let bindersCount = 2 + 1 + binderLength
            var body: [UInt8] = Self.u16(UInt16(identities.count))
            body += identities
            body += Self.u16(UInt16(1 + binderLength))
            body += [UInt8(binderLength)]
            body += [UInt8](repeating: 0, count: binderLength)
            extensions += Self.tlsExtension(0x0029, body)
            binderOffsetFromEnd = bindersCount
        }

        var body: [UInt8] = [0x03, 0x03]
        body += [UInt8](repeating: 0, count: 32)  // random 先清零，JLS 用零版本算 authData
        body.append(UInt8(sessionID.count))
        body += sessionID
        body += Self.u16(UInt16(offeredCipherSuites.count * 2))  // cipher_suites 向量长度
        for suite in offeredCipherSuites { body += Self.u16(suite) }
        body += [0x01, 0x00]  // null compression
        body += Self.u16(UInt16(extensions.count))
        body += extensions

        var hello: [UInt8] = [0x01]
        hello += Self.u24(UInt32(body.count))
        hello += body
        let authData = Data(hello)

        // JLS v3 会避开 TLS downgrade canary / HRR random 后缀。
        var fakeRandom: Data
        var currentSeed = seed
        while true {
            let nonce = SHA256.hash(data: username + authData)
            let key = SHA256.hash(data: password + authData)
            guard let sealed = quicGCMSeal(key: Data(key), nonce: Data(nonce),
                                           plaintext: currentSeed),
                  sealed.count == 32 else {
                throw QUICJLSError.crypto("JLS fake random 生成失败")
            }
            fakeRandom = sealed
            if !Self.hasForbiddenRandomSuffix(fakeRandom) { break }
            currentSeed = quicRandomBytes(16)
        }
        hello.replaceSubrange(6..<38, with: [UInt8](fakeRandom))

        if let session = activeResumption {
            // binder 覆盖「random 已被 JLS 替换后」的整条 ClientHello，但按
            // RFC 8446 §4.2.11.2 截断 binders 向量（2 + 1 + Hash.length 字节）。
            let truncated = Data(hello[0..<(hello.count - binderOffsetFromEnd)])
            let earlySecret = QUICHKDF.extract(salt: [], ikm: [UInt8](session.psk),
                                               hash: pskHash)
            let binderKey = deriveSecret(
                secret: Data(earlySecret), label: "res binder",
                transcriptHash: hashData(Data(), pskHash), hash: pskHash)
            let finishedKey = expandLabel(secret: Data(binderKey),
                                          label: "finished",
                                          context: Data(), length: binderLength,
                                          hash: pskHash)
            let binder = macData(key: Data(finishedKey),
                                 message: hashData(truncated, pskHash), hash: pskHash)
            hello.replaceSubrange((hello.count - binderLength)..<hello.count,
                                  with: [UInt8](binder))
            if offeringEarlyData {
                // c e traffic 的 transcript 是带真实 binder 的整条 ClientHello。
                let transcriptHash = hashData(Data(hello), pskHash)
                let earlyTraffic = Data(deriveSecret(
                    secret: Data(earlySecret), label: "c e traffic",
                    transcriptHash: transcriptHash, hash: pskHash))
                secretsHandler?(1, nil, earlyTraffic, cipherID)
            }
        }
        earlyDataOffered = offeringEarlyData
        return Data(hello)
    }

    private static func hasForbiddenRandomSuffix(_ random: Data) -> Bool {
        guard random.count >= 8 else { return false }
        let suffix = Data(random.suffix(8))
        let tls12 = Data([0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01])
        let tls11 = Data([0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00])
        let hrr = Data([0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c])
        return suffix == tls12 || suffix == tls11 || suffix == hrr
    }

    private static func isIPLiteral(_ text: String) -> Bool {
        var address = in_addr()
        if inet_pton(AF_INET, text, &address) == 1 { return true }
        var address6 = in6_addr()
        return inet_pton(AF_INET6, text, &address6) == 1
    }

    private static let helloRetryRequestRandom = Data([
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
        0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
        0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
        0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
    ])

    private static func u16(_ value: UInt16) -> [UInt8] {
        [UInt8(value >> 8), UInt8(value & 0xff)]
    }

    private static func u32(_ value: UInt32) -> [UInt8] {
        [UInt8((value >> 24) & 0xff), UInt8((value >> 16) & 0xff),
         UInt8((value >> 8) & 0xff), UInt8(value & 0xff)]
    }

    private static func u24(_ value: UInt32) -> [UInt8] {
        [UInt8((value >> 16) & 0xff), UInt8((value >> 8) & 0xff),
         UInt8(value & 0xff)]
    }

    /// RFC 8446 §7.1 的 HkdfLabel，但 label 使用调用方给的原始字节
    /// （exporter 与握手阶段的标签规则不同）。
    private static func exporterInfo(label: Data, context: Data,
                                     length: Int) -> Data {
        var info: [UInt8] = [UInt8((length >> 8) & 0xff), UInt8(length & 0xff)]
        info.append(UInt8(label.count))
        info.append(contentsOf: label)
        info.append(UInt8(context.count))
        info.append(contentsOf: context)
        return Data(info)
    }

    private static func tlsExtension(_ type: UInt16, _ body: [UInt8]) -> [UInt8] {
        var result = u16(type)
        result += u16(UInt16(body.count))
        result += body
        return result
    }
}

/// 上一次 JLS 会话的复用材料。它整体存进 `QUICSessionCache` 的不透明 blob：
/// 服务端签发的 ticket + 客户端用 resumption_master_secret 派生的 PSK。
private struct JLSSession {
    let ticket: Data
    let psk: Data
    let ageAdd: UInt32
    let receivedAtMillis: UInt64
    let lifetimeSeconds: UInt32
    let earlyData: Bool
}

/// JLS 会话缓存 blob 的线格式（magic 即版本号，没有旧版本需要兼容）。
///
///     "JLSQ" | flags(1) | cipher(2) | ageAdd(4) | receivedAtMillis(8)
///            | username<u16> | alpn<u16> | psk<u8> | ticket<u16> | lifetimeSeconds(4)
///
/// 身份（username）与 ALPN 一起入 blob：换了节点身份就不复用旧票。
private struct JLSSessionBlob {
    static let magic: [UInt8] = [0x4a, 0x4c, 0x53, 0x51]  // "JLSQ"

    let cipherSuite: UInt16
    let alpn: String
    let username: String
    let session: JLSSession

    func encoded() -> Data {
        var bytes = Self.magic
        bytes.append(session.earlyData ? 1 : 0)
        Self.appendU16(cipherSuite, to: &bytes)
        Self.appendU32(session.ageAdd, to: &bytes)
        Self.appendU64(session.receivedAtMillis, to: &bytes)
        Self.appendLengthPrefixed16(Data(username.utf8), to: &bytes)
        Self.appendLengthPrefixed16(Data(alpn.utf8), to: &bytes)
        bytes.append(UInt8(clamping: session.psk.count))
        bytes.append(contentsOf: session.psk)
        Self.appendLengthPrefixed16(session.ticket, to: &bytes)
        Self.appendU32(session.lifetimeSeconds, to: &bytes)
        return Data(bytes)
    }

    init?(data: Data) {
        let bytes = [UInt8](data)
        guard bytes.count > 4, Array(bytes[0..<4]) == Self.magic else { return nil }
        var offset = 4
        let flags = bytes[offset]
        offset += 1
        guard let cipher = Self.readU16(bytes, &offset),
              let ageAdd = Self.readU32(bytes, &offset),
              let receivedAt = Self.readU64(bytes, &offset),
              let username = Self.readLengthPrefixed16(bytes, &offset),
              let alpn = Self.readLengthPrefixed16(bytes, &offset),
              let psk = Self.readLengthPrefixed8(bytes, &offset),
              let ticket = Self.readLengthPrefixed16(bytes, &offset),
              // PSK 长度 = 票面 suite 的哈希长度（0x1302 时 48）。
              psk.count == (cipher == 0x1302 ? 48 : 32), !ticket.isEmpty,
              let usernameText = String(bytes: username, encoding: .utf8),
              let alpnText = String(bytes: alpn, encoding: .utf8) else {
            return nil
        }
        let lifetime: UInt32
        if offset + 4 == bytes.count, let parsed = Self.readU32(bytes, &offset) {
            lifetime = parsed
        } else if offset == bytes.count {
            lifetime = 0
        } else {
            return nil
        }
        cipherSuite = cipher
        self.username = usernameText
        self.alpn = alpnText
        session = JLSSession(ticket: ticket, psk: psk, ageAdd: ageAdd,
                             receivedAtMillis: receivedAt,
                             lifetimeSeconds: lifetime,
                             earlyData: flags & 1 == 1)
    }

    init(cipherSuite: UInt16, alpn: String, username: String,
         session: JLSSession) {
        self.cipherSuite = cipherSuite
        self.alpn = alpn
        self.username = username
        self.session = session
    }

    // MARK: - 编解码

    private static func appendU16(_ value: UInt16, to bytes: inout [UInt8]) {
        bytes.append(UInt8(value >> 8))
        bytes.append(UInt8(value & 0xff))
    }

    private static func appendU32(_ value: UInt32, to bytes: inout [UInt8]) {
        bytes.append(UInt8((value >> 24) & 0xff))
        bytes.append(UInt8((value >> 16) & 0xff))
        bytes.append(UInt8((value >> 8) & 0xff))
        bytes.append(UInt8(value & 0xff))
    }

    private static func appendU64(_ value: UInt64, to bytes: inout [UInt8]) {
        for shift in stride(from: 56, through: 0, by: -8) {
            bytes.append(UInt8((value >> UInt64(shift)) & 0xff))
        }
    }

    private static func appendLengthPrefixed16(_ value: Data,
                                               to bytes: inout [UInt8]) {
        appendU16(UInt16(value.count), to: &bytes)
        bytes.append(contentsOf: value)
    }

    private static func readU16(_ bytes: [UInt8], _ offset: inout Int) -> UInt16? {
        guard offset + 2 <= bytes.count else { return nil }
        defer { offset += 2 }
        return UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }

    private static func readU32(_ bytes: [UInt8], _ offset: inout Int) -> UInt32? {
        guard offset + 4 <= bytes.count else { return nil }
        defer { offset += 4 }
        return UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16
            | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
    }

    private static func readU64(_ bytes: [UInt8], _ offset: inout Int) -> UInt64? {
        guard offset + 8 <= bytes.count else { return nil }
        var value: UInt64 = 0
        for index in 0..<8 {
            value = value << 8 | UInt64(bytes[offset + index])
        }
        offset += 8
        return value
    }

    private static func readLengthPrefixed16(_ bytes: [UInt8],
                                              _ offset: inout Int) -> Data? {
        guard let length = readU16(bytes, &offset),
              offset + Int(length) <= bytes.count else { return nil }
        defer { offset += Int(length) }
        return Data(bytes[offset..<(offset + Int(length))])
    }

    private static func readLengthPrefixed8(_ bytes: [UInt8],
                                             _ offset: inout Int) -> Data? {
        guard offset < bytes.count else { return nil }
        let length = Int(bytes[offset])
        offset += 1
        guard offset + length <= bytes.count else { return nil }
        defer { offset += length }
        return Data(bytes[offset..<(offset + length)])
    }
}

enum QUICJLSError: LocalizedError {
    case configuration(String)
    case protocolViolation(String)
    case authentication(String)
    case crypto(String)

    var errorDescription: String? {
        switch self {
        case .configuration(let message): return "JLS 配置错误：\(message)"
        case .protocolViolation(let message): return "JLS 协议错误：\(message)"
        case .authentication(let message): return "JLS 认证失败：\(message)"
        case .crypto(let message): return "JLS 密码学错误：\(message)"
        }
    }
}

/// 解析 TLS 扩展块：type -> [body]，同一类型可能出现多次。
private struct TLSReader {
    private let bytes: [UInt8]
    private var offset = 0

    init(_ bytes: [UInt8]) { self.bytes = bytes }

    var isAtEnd: Bool { offset >= bytes.count }

    mutating func u8() throws -> UInt8 {
        guard offset < bytes.count else {
            throw QUICJLSError.protocolViolation("握手消息越界")
        }
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func u16() throws -> UInt16 {
        guard offset + 2 <= bytes.count else {
            throw QUICJLSError.protocolViolation("握手消息越界")
        }
        defer { offset += 2 }
        return UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }

    mutating func u24() throws -> UInt32 {
        guard offset + 3 <= bytes.count else {
            throw QUICJLSError.protocolViolation("握手消息越界")
        }
        defer { offset += 3 }
        return UInt32(bytes[offset]) << 16
            | UInt32(bytes[offset + 1]) << 8 | UInt32(bytes[offset + 2])
    }

    mutating func u32() throws -> UInt32 {
        guard offset + 4 <= bytes.count else {
            throw QUICJLSError.protocolViolation("握手消息越界")
        }
        defer { offset += 4 }
        return UInt32(bytes[offset]) << 24
            | UInt32(bytes[offset + 1]) << 16
            | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
    }

    mutating func bytes(_ count: Int) throws -> [UInt8] {
        guard count >= 0, offset + count <= bytes.count else {
            throw QUICJLSError.protocolViolation("握手消息越界")
        }
        defer { offset += count }
        return Array(bytes[offset..<(offset + count)])
    }

    mutating func remaining() throws -> [UInt8] {
        try bytes(bytes.count - offset)
    }

    mutating func extensions() throws -> [UInt16: [[UInt8]]] {
        let length = Int(try u16())
        let block = try bytes(length)
        var reader = TLSReader(block)
        var result: [UInt16: [[UInt8]]] = [:]
        while !reader.isAtEnd {
            let type = try reader.u16()
            let body = try reader.bytes(Int(try reader.u16()))
            result[type, default: []].append(body)
        }
        return result
    }
}
