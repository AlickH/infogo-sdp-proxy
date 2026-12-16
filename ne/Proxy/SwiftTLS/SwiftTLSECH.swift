//
// SwiftTLSECH.swift
// TLS Encrypted Client Hello (ECH, RFC 9849 / 0xfe0d) 解析、CryptoKit HPKE 封装、
// Inner/Outer ClientHello 构造与 fail-closed 接受判定。
//

import CryptoKit
import Foundation

// MARK: - ECHConfig & ECHConfigList

public struct SwiftTLSECHCipherSuite: Sendable, Equatable {
    public let kdfId: UInt16
    public let aeadId: UInt16

    public init(kdfId: UInt16, aeadId: UInt16) {
        self.kdfId = kdfId
        self.aeadId = aeadId
    }
}

public struct SwiftTLSECHConfig: Sendable {
    public static let supportedVersion: UInt16 = 0xFE0D

    public let version: UInt16
    public let rawConfig: Data // 含 version(2) + length(2) + contents，用于 HPKE info
    public let configId: UInt8
    public let kemId: UInt16
    public let publicKey: Data
    public let cipherSuites: [SwiftTLSECHCipherSuite]
    public let maximumNameLength: UInt8
    public let publicName: String
    public let extensions: Data

    /// 解析单个 ECHConfig（不含外层 ECHConfigList 2 字节总长）。
    public static func parseList(_ echConfigList: Data) throws -> [SwiftTLSECHConfig] {
        guard echConfigList.count >= 2 else {
            throw SwiftTLSError.config("ECHConfigList is empty or truncated")
        }
        var r = SwiftTLSByteReader(echConfigList)
        let totalLen = Int(try r.readUInt16())
        guard totalLen > 0, r.remaining == totalLen else {
            throw SwiftTLSError.config("ECHConfigList length mismatch (declared=\(totalLen), actual=\(r.remaining))")
        }

        var configs: [SwiftTLSECHConfig] = []
        while !r.isAtEnd {
            let entryStart = r.offset
            let version = try r.readUInt16()
            let contentsLen = Int(try r.readUInt16())
            let contents = try r.readBytes(contentsLen)
            let entryEnd = r.offset
            let rawConfig = Data(echConfigList[(echConfigList.startIndex + entryStart)..<(echConfigList.startIndex + entryEnd)])

            guard version == Self.supportedVersion else {
                // 跳过未知版本的 ECHConfig，但若整个列表没有受支持配置会在后续 fail-closed
                continue
            }

            var cr = SwiftTLSByteReader(contents)
            let configId = try cr.readUInt8()
            let kemId = try cr.readUInt16()
            let publicKey = try cr.readVector16()
            guard !publicKey.isEmpty else {
                throw SwiftTLSError.config("ECHConfig has empty HPKE public key")
            }

            let suitesData = try cr.readVector16()
            guard !suitesData.isEmpty, suitesData.count % 4 == 0 else {
                throw SwiftTLSError.config("ECHConfig has invalid cipher_suites length")
            }
            var sr = SwiftTLSByteReader(suitesData)
            var suites: [SwiftTLSECHCipherSuite] = []
            while !sr.isAtEnd {
                let kdfId = try sr.readUInt16()
                let aeadId = try sr.readUInt16()
                suites.append(SwiftTLSECHCipherSuite(kdfId: kdfId, aeadId: aeadId))
            }

            let maxNameLen = try cr.readUInt8()
            let pubNameBytes = try cr.readVector8()
            guard !pubNameBytes.isEmpty,
                  let publicName = String(data: pubNameBytes, encoding: .utf8),
                  !publicName.isEmpty else {
                throw SwiftTLSError.config("ECHConfig has invalid public_name")
            }

            let extensions = try cr.readVector16()
            guard cr.isAtEnd else {
                throw SwiftTLSError.config("ECHConfig has trailing unexpected bytes")
            }

            configs.append(SwiftTLSECHConfig(
                version: version,
                rawConfig: rawConfig,
                configId: configId,
                kemId: kemId,
                publicKey: publicKey,
                cipherSuites: suites,
                maximumNameLength: maxNameLen,
                publicName: publicName,
                extensions: extensions
            ))
        }

        return configs
    }

    /// 构造一个合法的 ECHConfigList（主要用于测试与服务端生成配置）。
    public static func encodeConfigList(
        configId: UInt8,
        kemId: UInt16 = 0x0020,
        publicKey: Data,
        cipherSuites: [SwiftTLSECHCipherSuite] = [SwiftTLSECHCipherSuite(kdfId: 0x0001, aeadId: 0x0001)],
        maximumNameLength: UInt8 = 64,
        publicName: String,
        extensions: Data = Data()
    ) -> Data {
        var contents = SwiftTLSByteWriter()
        contents.writeUInt8(configId)
        contents.writeUInt16(kemId)
        contents.writeVector16(publicKey)
        contents.writeVector16 { sw in
            for s in cipherSuites {
                sw.writeUInt16(s.kdfId)
                sw.writeUInt16(s.aeadId)
            }
        }
        contents.writeUInt8(maximumNameLength)
        contents.writeVector8(Data(publicName.utf8))
        contents.writeVector16(extensions)

        var list = SwiftTLSByteWriter()
        list.writeVector16 { entry in
            entry.writeUInt16(Self.supportedVersion)
            entry.writeVector16(contents.data)
        }
        return list.data
    }

    /// 尝试把本 ECHConfig 映射到 CryptoKit.HPKE 参数；不支持返回 nil。
    public func selectSupportedHPKE() -> (
        kem: HPKE.KEM,
        kdf: HPKE.KDF,
        aead: HPKE.AEAD,
        suite: SwiftTLSECHCipherSuite
    )? {
        let kem: HPKE.KEM
        switch kemId {
        case 0x0020: kem = .Curve25519_HKDF_SHA256
        case 0x0010: kem = .P256_HKDF_SHA256
        case 0x0011: kem = .P384_HKDF_SHA384
        default: return nil
        }

        for s in cipherSuites {
            let kdf: HPKE.KDF
            switch s.kdfId {
            case 0x0001: kdf = .HKDF_SHA256
            case 0x0002: kdf = .HKDF_SHA384
            default: continue
            }

            let aead: HPKE.AEAD
            switch s.aeadId {
            case 0x0001: aead = .AES_GCM_128
            case 0x0002: aead = .AES_GCM_256
            case 0x0003: aead = .chaChaPoly
            default: continue
            }

            return (kem, kdf, aead, s)
        }
        return nil
    }
}

// MARK: - ECH Client Engine (HPKE + Inner/Outer ClientHello + Fail-Closed)

public final class SwiftTLSECHClientState {
    public let config: SwiftTLSECHConfig
    public let selectedSuite: SwiftTLSECHCipherSuite
    public let hpkeCiphersuite: HPKE.Ciphersuite
    public let encapsulatedKey: Data
    public private(set) var innerClientHelloRaw: Data = Data()
    public private(set) var innerClientHelloRandom: Data = Data()
    public private(set) var outerClientHelloRaw: Data = Data()

    private var sender: HPKE.Sender

    /// 从 ECHConfigList 选取第一个本实现支持的 ECHConfig 并初始化 HPKE Sender。
    /// 若 ECHConfigList 畸形或没有任何受支持的 HPKE 套件，立即抛出 `.config` 错误（fail-closed）。
    public init(echConfigList: Data) throws {
        let configs = try SwiftTLSECHConfig.parseList(echConfigList)
        guard !configs.isEmpty else {
            throw SwiftTLSError.config("ECHConfigList contains no supported ECH v13 (0xfe0d) configs")
        }

        var chosen: (SwiftTLSECHConfig, HPKE.KEM, HPKE.KDF, HPKE.AEAD, SwiftTLSECHCipherSuite)?
        for cfg in configs {
            if let match = cfg.selectSupportedHPKE() {
                chosen = (cfg, match.kem, match.kdf, match.aead, match.suite)
                break
            }
        }
        guard let (cfg, kem, kdf, aead, suite) = chosen else {
            throw SwiftTLSError.config("ECHConfigList has no supported HPKE KEM/KDF/AEAD suite")
        }

        self.config = cfg
        self.selectedSuite = suite
        self.hpkeCiphersuite = HPKE.Ciphersuite(kem: kem, kdf: kdf, aead: aead)

        // info = "tls ech\0" || ECHConfig (RFC 9849 §6.1)
        var info = Data("tls ech".utf8)
        info.append(0x00)
        info.append(cfg.rawConfig)

        do {
            let hpkeSender: HPKE.Sender
            switch kem {
            case .Curve25519_HKDF_SHA256:
                let pk = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: cfg.publicKey)
                hpkeSender = try HPKE.Sender(recipientKey: pk, ciphersuite: self.hpkeCiphersuite, info: info)
            case .P256_HKDF_SHA256:
                let pk = try P256.KeyAgreement.PublicKey(x963Representation: cfg.publicKey)
                hpkeSender = try HPKE.Sender(recipientKey: pk, ciphersuite: self.hpkeCiphersuite, info: info)
            case .P384_HKDF_SHA384:
                let pk = try P384.KeyAgreement.PublicKey(x963Representation: cfg.publicKey)
                hpkeSender = try HPKE.Sender(recipientKey: pk, ciphersuite: self.hpkeCiphersuite, info: info)
            default:
                throw SwiftTLSError.config("Unsupported HPKE KEM")
            }
            self.sender = hpkeSender
            self.encapsulatedKey = hpkeSender.encapsulatedKey
        } catch let e as SwiftTLSError {
            throw e
        } catch {
            throw SwiftTLSError.config("Invalid ECH HPKE public key: \(error.localizedDescription)")
        }
    }

    /// 使用 HPKE 封装 ClientHelloInner 并生成完整的 ClientHelloOuter（含 4 字节 Handshake 头）。
    ///
    /// - Parameters:
    ///   - innerClientHelloBody: 真实的 ClientHello body（含真实 SNI、不含外层 4 字节 Handshake 头；
    ///     本方法会自动追加 `encrypted_client_hello` inner 扩展 `0x01` 并生成 `innerClientHelloRaw`）。
    ///   - innerSNI: 真实 SNI（用于 RFC 9849 padding 计算）。
    ///   - outerRandom: 外层 ClientHello 32 字节随机数。
    ///   - legacySessionID: 外层与内层共享的 legacy_session_id（QUIC 为空，TCP 为 32 字节）。
    ///   - cipherSuites: 密码套件列表。
    ///   - outerBaseExtensions: 外层扩展列表（不含 SNI 和 ECH；本方法会自动插入 `publicName` SNI 与 ECH outer 扩展）。
    ///   - isHRRRetry: HelloRetryRequest 二次发送时，outer ECH 扩展中 `enc` 为空（复用已有 HPKE 上下文）。
    public func buildOuterClientHello(
        innerClientHelloBodyWithoutECHExt: Data,
        innerRandom: Data,
        innerSNI: String,
        outerRandom: Data,
        legacySessionID: Data,
        cipherSuites: [SwiftTLSCipherSuite],
        outerBaseExtensions: [(SwiftTLSExtensionType, Data)],
        isHRRRetry: Bool = false
    ) throws -> (outerHandshakeRaw: Data, innerHandshakeRaw: Data) {
        // 1. Append ECH inner extension (type = 0xfe0d, payload = 0x01) to innerClientHelloBody
        let innerBodyWithExt = try appendECHInnerExtension(to: innerClientHelloBodyWithoutECHExt)
        let innerRaw = swiftTLSWrapHandshake(type: .clientHello, body: innerBodyWithExt)
        self.innerClientHelloRaw = innerRaw
        self.innerClientHelloRandom = innerRandom

        // 2. Build EncodedClientHelloInner (same as innerBodyWithExt except legacy_session_id is empty, plus RFC 9849 padding)
        let encodedInner = try buildEncodedClientHelloInner(
            innerBody: innerBodyWithExt,
            innerSNI: innerSNI
        )

        let encToSend = isHRRRetry ? Data() : encapsulatedKey
        let ciphertextLen = encodedInner.count + 16 // AEAD tag is 16 bytes for all supported suites

        // 3. Build ClientHelloOuter with placeholder zeros for ECH payload to form AAD
        let (outerBodyZeroed, payloadRange) = buildOuterBody(
            outerRandom: outerRandom,
            legacySessionID: legacySessionID,
            cipherSuites: cipherSuites,
            outerBaseExtensions: outerBaseExtensions,
            enc: encToSend,
            payloadPlaceholderLen: ciphertextLen
        )

        // 4. HPKE Seal(encodedInner, aad = ClientHelloOuterAAD)
        let ciphertext: Data
        do {
            ciphertext = try sender.seal(encodedInner, authenticating: outerBodyZeroed)
        } catch {
            throw SwiftTLSError.ech("HPKE seal failed: \(error.localizedDescription)")
        }
        guard ciphertext.count == ciphertextLen else {
            throw SwiftTLSError.ech("Unexpected HPKE ciphertext length")
        }

        // 5. Substitute actual ciphertext into outer ClientHello body
        var finalOuterBody = outerBodyZeroed
        finalOuterBody.replaceSubrange(payloadRange, with: ciphertext)
        let outerRaw = swiftTLSWrapHandshake(type: .clientHello, body: finalOuterBody)
        self.outerClientHelloRaw = outerRaw
        return (outerRaw, innerRaw)
    }

    /// 仅用 HPKE 加密任意明文（便于单元测试直接验证 HPKE 加解密）。
    public func sealRaw(_ plaintext: Data, aad: Data) throws -> Data {
        do {
            return try sender.seal(plaintext, authenticating: aad)
        } catch {
            throw SwiftTLSError.ech("HPKE seal failed: \(error.localizedDescription)")
        }
    }

    /// 检查 ServerHello 是否包含 RFC 9849 §7.2 ECH 接受确认信号。
    /// 若服务端拒绝 ECH，**严格 fail-closed**（返回 false，调用方必须立即中止握手，绝不回落外层明文 SNI）。
    public func verifyServerAcceptance(
        serverHelloRaw: Data,
        transcriptBeforeSH: Data,
        isSHA384: Bool
    ) throws -> Bool {
        // serverHelloRaw: 4-byte handshake header + 2-byte version + 32-byte random + ...
        guard serverHelloRaw.count >= 4 + 2 + 32 else {
            throw SwiftTLSError.ech("ServerHello too short for ECH confirmation check")
        }
        let randomStart = serverHelloRaw.startIndex + 6
        let actualLast8 = Data(serverHelloRaw[(randomStart + 24)..<(randomStart + 32)])

        // Zero out last 8 bytes of ServerHello.random for transcript hash
        var modifiedSH = serverHelloRaw
        for i in (randomStart + 24)..<(randomStart + 32) {
            modifiedSH[i] = 0
        }

        var transcriptInput = transcriptBeforeSH
        transcriptInput.append(modifiedSH)
        let th = SwiftTLS13Crypto.hash(transcriptInput, isSHA384: isSHA384)

        let acceptSecret = SwiftTLS13Crypto.hkdfExtract(
            salt: Data(repeating: 0, count: isSHA384 ? 48 : 32),
            ikm: innerClientHelloRandom,
            isSHA384: isSHA384
        )
        let expected = SwiftTLS13Crypto.hkdfExpandLabel(
            secret: acceptSecret,
            label: "ech accept confirmation",
            context: th,
            length: 8,
            isSHA384: isSHA384
        )
        return swiftTLSConstantTimeEqual(actualLast8, expected)
    }

    /// 检查 HelloRetryRequest 是否包含合法的 RFC 9849 §7.2.1 ECH HRR 确认扩展（0xfe0d，8 字节）。
    /// `transcriptBeforeHRR` 为 `message_hash(CH1_inner)`。
    public func verifyHRRAcceptance(
        hrrRaw: Data,
        transcriptBeforeHRR: Data,
        isSHA384: Bool
    ) throws -> Bool {
        // hrrRaw: 4-byte handshake header + body
        guard hrrRaw.count >= 4 + 2 + 32 + 1 + 2 + 1 + 2 else {
            return false
        }
        let base = hrrRaw.startIndex
        var r = SwiftTLSByteReader(hrrRaw[(base + 4)...])
        _ = try r.readUInt16() // legacy_version
        _ = try r.readBytes(32) // HRR random
        _ = try r.readVector8() // legacy_session_id_echo
        _ = try r.readUInt16() // cipher_suite
        _ = try r.readUInt8() // legacy_compression_method
        guard !r.isAtEnd else { return false }
        let extListLen = Int(try r.readUInt16())
        let extStartInBody = r.offset
        let extEndInBody = extStartInBody + extListLen
        guard extEndInBody <= r.data.count else { return false }

        var echPayloadRangeInRaw: Range<Data.Index>?
        while r.offset < extEndInBody {
            let extType = try r.readUInt16()
            let extLen = Int(try r.readUInt16())
            let payloadStartInBody = r.offset
            _ = try r.readBytes(extLen)
            if extType == SwiftTLSExtensionType.encryptedClientHello.rawValue {
                guard extLen == 8 else { return false }
                let rawStart = base + 4 + payloadStartInBody
                echPayloadRangeInRaw = rawStart..<(rawStart + 8)
                break
            }
        }
        guard let confirmRange = echPayloadRangeInRaw else {
            return false
        }

        let actual8 = Data(hrrRaw[confirmRange])
        var modifiedHRR = hrrRaw
        for i in confirmRange {
            modifiedHRR[i] = 0
        }

        var transcriptInput = transcriptBeforeHRR
        transcriptInput.append(modifiedHRR)
        let th = SwiftTLS13Crypto.hash(transcriptInput, isSHA384: isSHA384)

        let acceptSecret = SwiftTLS13Crypto.hkdfExtract(
            salt: Data(repeating: 0, count: isSHA384 ? 48 : 32),
            ikm: innerClientHelloRandom,
            isSHA384: isSHA384
        )
        let expected = SwiftTLS13Crypto.hkdfExpandLabel(
            secret: acceptSecret,
            label: "hrr ech accept confirmation",
            context: th,
            length: 8,
            isSHA384: isSHA384
        )
        return swiftTLSConstantTimeEqual(actual8, expected)
    }

    /// 构造 RFC 8446 §4.4.1 `message_hash` 合成握手消息（用于 ECH + HRR 内层抄本）。
    public static func makeMessageHash(_ message: Data, isSHA384: Bool) -> Data {
        let digest = SwiftTLS13Crypto.hash(message, isSHA384: isSHA384)
        var out = Data(capacity: 4 + digest.count)
        out.append(0xfe)
        out.append(0x00)
        out.append(0x00)
        out.append(UInt8(digest.count))
        out.append(digest)
        return out
    }

    // MARK: - Private Helpers

    private func appendECHInnerExtension(to body: Data) throws -> Data {
        var r = SwiftTLSByteReader(body)
        _ = try r.readUInt16() // legacy_version
        _ = try r.readBytes(32) // random
        _ = try r.readVector8() // legacy_session_id
        _ = try r.readVector16() // cipher_suites
        _ = try r.readVector8() // compression_methods
        let extLenOffset = r.offset
        let existingExtData = try r.readVector16()

        var newExts = SwiftTLSByteWriter(capacity: existingExtData.count + 5)
        newExts.writeBytes(existingExtData)
        newExts.writeExtension(.encryptedClientHello, payload: Data([0x01])) // ECHClientHelloType.inner = 1

        var out = Data(body[body.startIndex..<(body.startIndex + extLenOffset)])
        var w = SwiftTLSByteWriter(capacity: newExts.data.count + 2)
        w.writeVector16(newExts.data)
        out.append(w.data)
        return out
    }

    private func buildEncodedClientHelloInner(innerBody: Data, innerSNI: String) throws -> Data {
        // Strip legacy_session_id (set length to 0) per RFC 9849 §5.1
        var r = SwiftTLSByteReader(innerBody)
        let ver = try r.readUInt16()
        let rnd = try r.readBytes(32)
        _ = try r.readVector8() // drop session id
        let rest = try r.readBytes(r.remaining)

        var w = SwiftTLSByteWriter(capacity: innerBody.count + 64)
        w.writeUInt16(ver)
        w.writeBytes(rnd)
        w.writeUInt8(0) // empty legacy_session_id
        w.writeBytes(rest)

        // Padding per RFC 9849 §6.1.3
        let maxNameLen = Int(config.maximumNameLength)
        let sniLen = innerSNI.utf8.count
        var paddingLen = sniLen > 0 ? max(0, maxNameLen - sniLen) : (maxNameLen + 9)
        let totalUnaligned = w.data.count + paddingLen
        let remainder = totalUnaligned % 32
        if remainder != 0 {
            paddingLen += (32 - remainder)
        }
        w.writeBytes(Data(repeating: 0, count: paddingLen))
        return w.data
    }

    private func buildOuterBody(
        outerRandom: Data,
        legacySessionID: Data,
        cipherSuites: [SwiftTLSCipherSuite],
        outerBaseExtensions: [(SwiftTLSExtensionType, Data)],
        enc: Data,
        payloadPlaceholderLen: Int
    ) -> (body: Data, payloadRange: Range<Data.Index>) {
        var w = SwiftTLSByteWriter(capacity: 512)
        w.writeUInt16(SwiftTLSVersion.tls12.rawValue)
        w.writeBytes(outerRandom)
        w.writeVector8(legacySessionID)
        w.writeVector16 { cw in
            for cs in cipherSuites {
                cw.writeUInt16(cs.rawValue)
            }
        }
        w.writeUInt8(1)
        w.writeUInt8(0) // legacy_compression_methods = [0]

        // Build ECH outer extension payload
        var echExt = SwiftTLSByteWriter(capacity: 16 + enc.count + payloadPlaceholderLen)
        echExt.writeUInt8(0x00) // ECHClientHelloType.outer = 0
        echExt.writeUInt16(selectedSuite.kdfId)
        echExt.writeUInt16(selectedSuite.aeadId)
        echExt.writeUInt8(config.configId)
        echExt.writeVector16(enc)
        echExt.writeUInt16(UInt16(payloadPlaceholderLen))
        let payloadOffsetInExt = echExt.data.count
        echExt.writeBytes(Data(repeating: 0, count: payloadPlaceholderLen))

        var extsWriter = SwiftTLSByteWriter(capacity: 256 + echExt.data.count)
        // Outer SNI is always ECHConfig.publicName
        extsWriter.writeExtension(.serverName, payload: SwiftTLSExtensions.encodeSNI(config.publicName))
        for (extType, extPayload) in outerBaseExtensions {
            extsWriter.writeExtension(extType, payload: extPayload)
        }
        let echExtHeaderOffset = extsWriter.data.count
        extsWriter.writeExtension(.encryptedClientHello, payload: echExt.data)

        let extsListStartInBody = w.data.count + 2
        w.writeVector16(extsWriter.data)

        let payloadStart = w.data.startIndex + extsListStartInBody + echExtHeaderOffset + 4 + payloadOffsetInExt
        let payloadEnd = payloadStart + payloadPlaceholderLen
        return (w.data, payloadStart..<payloadEnd)
    }
}
