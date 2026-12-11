import Foundation

enum QUICLongPacketType: UInt8 {
    case initial = 0
    case zeroRTT = 1
    case handshake = 2
    case retry = 3

    var encryptionLevel: Int {
        switch self {
        case .initial: return 0
        case .zeroRTT: return 1
        case .handshake: return 2
        case .retry: return 0
        }
    }
}

enum QUICPacketKind {
    case long(QUICLongPacketType)
    case short
    case versionNegotiation
}

/// 解析后的包头（PN 长度和 PN 值要拆掉头保护才知道）。
struct QUICPacketHeader {
    let kind: QUICPacketKind
    let version: UInt32
    let destinationConnectionID: [UInt8]
    let sourceConnectionID: [UInt8]
    let token: [UInt8]
    let packetNumberOffset: Int
    let payloadOffset: Int
    let bytes: [UInt8]

    var isLong: Bool {
        if case .short = kind { return false }
        return true
    }

    var longType: QUICLongPacketType? {
        if case .long(let type) = kind { return type }
        return nil
    }
}

/// 去掉头保护并完成 AEAD 解密后的包。
struct QUICDecryptedPacket {
    let kind: QUICPacketKind
    let packetNumber: UInt64
    let packetNumberLength: Int
    let payload: [UInt8]
    let bytes: [UInt8]
    /// 长头包的 SCID；短头包为 nil。
    let sourceConnectionID: [UInt8]?
    /// 短头包的 Key Phase 位；长头包为 nil。
    let keyPhase: UInt8?
}

enum QUICPacketCodec {
    static let version1: UInt32 = 0x00000001

    // MARK: - 解析

    static func parseHeader(datagram: [UInt8], offset: Int,
                            destinationConnectionIDLength: Int) throws -> QUICPacketHeader {
        guard offset < datagram.count else {
            throw QUICError.protocolViolation("空数据报")
        }
        let first = datagram[offset]
        if first & 0x80 == 0 {
            let dcidLength = destinationConnectionIDLength
            let pnOffset = offset + 1 + dcidLength
            guard pnOffset <= datagram.count else {
                throw QUICError.protocolViolation("短包头被截断")
            }
            let dcid = Array(datagram[(offset + 1)..<pnOffset])
            let bytes = Array(datagram[offset...])
            return QUICPacketHeader(kind: .short, version: version1,
                                    destinationConnectionID: dcid,
                                    sourceConnectionID: [], token: [],
                                    packetNumberOffset: 1 + dcidLength,
                                    payloadOffset: bytes.count, bytes: bytes)
        }

        var cursor = offset + 1
        guard cursor + 4 <= datagram.count else {
            throw QUICError.protocolViolation("长包头被截断")
        }
        let version = UInt32(datagram[cursor]) << 24 |
            UInt32(datagram[cursor + 1]) << 16 |
            UInt32(datagram[cursor + 2]) << 8 |
            UInt32(datagram[cursor + 3])
        cursor += 4

        func readLengthByte() throws -> Int {
            guard cursor < datagram.count else {
                throw QUICError.protocolViolation("连接 ID 长度缺失")
            }
            let length = Int(datagram[cursor])
            cursor += 1
            return length
        }

        let dcidLength = try readLengthByte()
        guard dcidLength <= 20, cursor + dcidLength <= datagram.count else {
            throw QUICError.protocolViolation("目标连接 ID 非法")
        }
        let dcid = Array(datagram[cursor..<cursor + dcidLength])
        cursor += dcidLength
        let scidLength = try readLengthByte()
        guard scidLength <= 20, cursor + scidLength <= datagram.count else {
            throw QUICError.protocolViolation("源连接 ID 非法")
        }
        let scid = Array(datagram[cursor..<cursor + scidLength])
        cursor += scidLength

        if version == 0 {
            let bytes = Array(datagram[offset...])
            return QUICPacketHeader(kind: .versionNegotiation, version: 0,
                                    destinationConnectionID: dcid,
                                    sourceConnectionID: scid, token: [],
                                    packetNumberOffset: 0, payloadOffset: 0,
                                    bytes: bytes)
        }

        let type = QUICLongPacketType(rawValue: (first >> 4) & 0x03) ?? .initial
        if type == .retry {
            guard datagram.count > cursor + 16 else {
                throw QUICError.protocolViolation("Retry 包被截断或空 token")
            }
            let token = Array(datagram[cursor..<(datagram.count - 16)])
            let bytes = Array(datagram[offset...])
            return QUICPacketHeader(kind: .long(.retry), version: version,
                                    destinationConnectionID: dcid,
                                    sourceConnectionID: scid, token: token,
                                    packetNumberOffset: 0,
                                    payloadOffset: bytes.count - 16, bytes: bytes)
        }

        var token: [UInt8] = []
        if type == .initial {
            var reader = QUICReader(datagram, offset: cursor)
            let tokenLength = try reader.readLength(2048)
            token = try reader.readBytes(tokenLength)
            cursor = reader.offset
        }
        var reader = QUICReader(datagram, offset: cursor)
        let packetLength = try reader.readLength(Int64(datagram.count))
        let pnOffset = reader.offset
        let payloadOffset = pnOffset + packetLength
        guard payloadOffset <= datagram.count else {
            throw QUICError.protocolViolation("长头包长度超出数据报")
        }
        let bytes = Array(datagram[offset..<payloadOffset])
        return QUICPacketHeader(kind: .long(type), version: version,
                                destinationConnectionID: dcid,
                                sourceConnectionID: scid, token: token,
                                packetNumberOffset: pnOffset - offset,
                                payloadOffset: bytes.count, bytes: bytes)
    }

    // MARK: - 去头保护 + 解密

    /// 去头保护并解密。`expectedKeyPhase` 非 nil 时用于 1-RTT Key Update：
    /// 头保护解出的 Key Phase 位必须与候选密钥的阶段一致，否则返回 nil，
    /// 让调用方尝试下一个阶段的密钥。
    static func removeProtectionAndDecrypt(header: QUICPacketHeader,
                                           keys: QUICPacketProtection,
                                           largestReceived: UInt64?,
                                           expectedKeyPhase: UInt8? = nil) throws
        -> QUICDecryptedPacket? {
        let bytes = header.bytes
        let pnOffset = header.packetNumberOffset
        // plaintext（EasyTier quic://）：首字节和包号都是明文，末尾 8 字节是
        // SeaHash(header+payload)，没有头保护。
        if keys.isPlaintext {
            let first = bytes[0]
            if header.isLong {
                guard first & 0x0c == 0 else {
                    throw QUICError.protocolViolation("长头包保留位非 0")
                }
            } else {
                guard first & 0x18 == 0 else {
                    if expectedKeyPhase != nil { return nil }
                    throw QUICError.protocolViolation("短头包保留位非 0")
                }
                if let expectedKeyPhase, (first >> 2) & 1 != expectedKeyPhase {
                    return nil
                }
            }
            let keyPhase: UInt8? = header.isLong ? nil : (first >> 2) & 1
            let pnLength = Int(first & 0x03) + 1
            guard pnOffset + pnLength <= bytes.count else {
                throw QUICError.protocolViolation("包号被截断")
            }
            var truncated: UInt64 = 0
            for index in 0..<pnLength {
                truncated = truncated << 8 | UInt64(bytes[pnOffset + index])
            }
            let packetNumber = decodePacketNumber(truncated: truncated, length: pnLength,
                                                  largestReceived: largestReceived)
            var aad = Array(bytes[0..<pnOffset])
            aad.append(contentsOf: bytes[pnOffset..<(pnOffset + pnLength)])
            let ciphertext = Array(bytes[(pnOffset + pnLength)...])
            guard let plaintext = keys.open(packetNumber: packetNumber, header: aad,
                                            ciphertext: ciphertext) else {
                return nil
            }
            return QUICDecryptedPacket(kind: header.kind, packetNumber: packetNumber,
                                       packetNumberLength: pnLength,
                                       payload: plaintext, bytes: bytes,
                                       sourceConnectionID: header.isLong
                                           ? header.sourceConnectionID : nil,
                                       keyPhase: keyPhase)
        }
        let sampleOffset = pnOffset + 4
        guard sampleOffset + 16 <= bytes.count else {
            return nil
        }
        let mask = keys.headerMaskTuple(bytes: bytes, sampleOffset: sampleOffset)
        let firstMask: UInt8 = header.isLong ? 0x0f : 0x1f
        let first = bytes[0] ^ (mask.0 & firstMask)
        let keyPhase: UInt8? = header.isLong ? nil : (first >> 2) & 1
        if !header.isLong, let expectedKeyPhase, keyPhase != expectedKeyPhase {
            return nil
        }
        let pnLength = Int(first & 0x03) + 1
        guard pnOffset + pnLength <= bytes.count else {
            return nil
        }
        var aad = [UInt8]()
        aad.reserveCapacity(pnOffset + pnLength)
        aad.append(first)
        if pnOffset > 1 {
            aad.append(contentsOf: bytes[1..<pnOffset])
        }
        var truncated: UInt64 = 0
        for index in 0..<pnLength {
            let maskByte: UInt8
            switch index {
            case 0: maskByte = mask.1
            case 1: maskByte = mask.2
            case 2: maskByte = mask.3
            default: maskByte = mask.4
            }
            let plain = bytes[pnOffset + index] ^ maskByte
            aad.append(plain)
            truncated = truncated << 8 | UInt64(plain)
        }
        let packetNumber = decodePacketNumber(truncated: truncated, length: pnLength,
                                              largestReceived: largestReceived)

        guard let plaintext = keys.open(packetNumber: packetNumber, aad: aad,
                                        bytes: bytes,
                                        ciphertextOffset: pnOffset + pnLength) else {
            return nil
        }
        // RFC 9001 §5.4.1：保留位必须在 AEAD 解密认证成功后才校验，避免损坏包误杀连接。
        if header.isLong {
            guard first & 0x0c == 0 else {
                throw QUICError.protocolViolation("长头包保留位非 0")
            }
        } else {
            guard first & 0x18 == 0 else {
                throw QUICError.protocolViolation("短头包保留位非 0")
            }
        }
        return QUICDecryptedPacket(kind: header.kind, packetNumber: packetNumber,
                                   packetNumberLength: pnLength,
                                   payload: plaintext, bytes: bytes,
                                   sourceConnectionID: header.isLong
                                       ? header.sourceConnectionID : nil,
                                   keyPhase: keyPhase)
    }

    static func decodePacketNumber(truncated: UInt64, length: Int,
                                   largestReceived: UInt64?) -> UInt64 {
        guard let largest = largestReceived else { return truncated }
        let expected = largest &+ 1
        let window = UInt64(1) << (length * 8)
        let half = window >> 1
        let mask = window - 1
        var candidate = (expected & ~mask) | truncated
        if candidate &+ half <= expected && candidate < (UInt64(1) << 62) - window {
            candidate &+= window
        } else if candidate > expected &+ half && candidate >= window {
            candidate &-= window
        }
        return candidate
    }

    // MARK: - 构造

    /// 是否启用最短包号编码（RFC 9000 §17.1）。置 false 时恒用 4 字节直路。
    nonisolated(unsafe) static var useShortestPacketNumberEncoding = true

    /// 按「与对端 largest acked 的差」选最小可解码长度（1–4 字节），
    /// 与 quic-go `PacketNumberLengthForHeader` 同口径；区别是 quic-go
    /// 下限为 2 字节，这里按下限 1 字节实现（差 <2^7 时选 1 字节）。
    static func packetNumberLengthForHeader(packetNumber: UInt64,
                                            largestAcked: UInt64?) -> Int {
        guard useShortestPacketNumberEncoding else { return 4 }
        let numUnacked: UInt64
        if let largestAcked {
            numUnacked = packetNumber >= largestAcked ? packetNumber - largestAcked : 1
        } else {
            numUnacked = packetNumber + 1
        }
        if numUnacked < (1 << 7) { return 1 }
        if numUnacked < (1 << 15) { return 2 }
        if numUnacked < (1 << 23) { return 3 }
        return 4
    }

    static func appendPacketNumber(_ packetNumber: UInt64, length: Int,
                                   to bytes: inout [UInt8]) {
        for index in 0..<length {
            let shift = UInt64((length - 1 - index) * 8)
            bytes.append(UInt8(truncatingIfNeeded: packetNumber >> shift))
        }
    }

    /// RFC 9000 §10.3.2 Stateless Reset 包：短头首字节 0x40 + 触发包的
    /// DCID + 16 字节 token，总长不足 38 时在 DCID 后补零到 38。
    /// 接收端按「末尾 16 字节全等」识别，与补零位置无关。
    static func buildStatelessReset(destinationConnectionID: [UInt8],
                                    token: [UInt8]) -> [UInt8] {
        precondition(token.count == 16, "stateless reset token 必须是 16 字节")
        var packet: [UInt8] = [0x40]
        packet.append(contentsOf: destinationConnectionID)
        let minimumLength = 38
        if packet.count + token.count < minimumLength {
            packet.append(contentsOf: repeatElement(
                UInt8(0), count: minimumLength - packet.count - token.count))
        }
        packet.append(contentsOf: token)
        return packet
    }

    static func buildLong(type: QUICLongPacketType, destinationConnectionID: [UInt8],
                          sourceConnectionID: [UInt8], token: [UInt8],
                          packetNumber: UInt64, largestAcked: UInt64? = nil,
                          frames: [UInt8],
                          keys: QUICPacketProtection, padTo: Int? = nil) -> [UInt8] {
        let packetNumberLength = packetNumberLengthForHeader(
            packetNumber: packetNumber, largestAcked: largestAcked)
        var base: [UInt8] = []
        base.append(0xc0 | (type.rawValue << 4) | UInt8(packetNumberLength - 1))
        appendUInt32(version1, to: &base)
        base.append(UInt8(destinationConnectionID.count))
        base.append(contentsOf: destinationConnectionID)
        base.append(UInt8(sourceConnectionID.count))
        base.append(contentsOf: sourceConnectionID)
        if type == .initial {
            QUICVarint.append(UInt64(token.count), to: &base)
            base.append(contentsOf: token)
        }

        var payload = frames
        // RFC 9001 §5.4.2：头保护样本从 pnOffset+4 起取 16 字节，要求
        // pnLen + payload.count + tagLength >= 20；不足时用 PADDING(0x00) 补齐。
        if !keys.isPlaintext {
            let minPayload = max(0, 20 - packetNumberLength - keys.tagLength)
            if payload.count < minPayload {
                payload.append(contentsOf: repeatElement(UInt8(0), count: minPayload - payload.count))
            }
        }
        func assemble() -> [UInt8] {
            let lengthValue = UInt64(packetNumberLength + payload.count + keys.tagLength)
            var header = base
            QUICVarint.append(lengthValue, to: &header)
            let pnOffset = header.count
            appendPacketNumber(packetNumber, length: packetNumberLength, to: &header)
            let aad = header
            guard let ciphertext = keys.seal(packetNumber: packetNumber, header: aad,
                                             payload: payload) else {
                fatalError("QUIC AEAD 加密失败")
            }
            var packet = header
            packet.append(contentsOf: ciphertext)
            applyHeaderProtection(packet: &packet, pnOffset: pnOffset,
                                  pnLength: packetNumberLength, keys: keys,
                                  longHeader: true)
            return packet
        }

        guard let padTo else { return assemble() }
        // PADDING 必须让“整个包”恰好等于 padTo：Length 字段是 varint，payload
        // 跨过 63/16383 边界时头会变长 1 字节，所以不能按包长差直接补零
        // （否则会得到 1201 字节的 Initial，超过对端 max_udp_payload_size=1200
        // 的接收缓冲而被截断）。这里按 4 种 varint 长度解出唯一可行值。
        let unpadded = payload.count
        for varintLength in [1, 2, 4, 8] {
            let candidate = padTo - base.count - varintLength
                - packetNumberLength - keys.tagLength
            guard candidate >= unpadded else { continue }
            let lengthValue = UInt64(packetNumberLength + candidate + keys.tagLength)
            guard QUICVarint.length(lengthValue) == varintLength else { continue }
            payload.append(contentsOf: repeatElement(0, count: candidate - unpadded))
            return assemble()
        }
        return assemble()
    }

    static func buildShort(destinationConnectionID: [UInt8], packetNumber: UInt64,
                           largestAcked: UInt64? = nil,
                           frames: [UInt8], keys: QUICPacketProtection,
                           keyPhase: UInt8 = 0) -> [UInt8] {
        let packetNumberLength = packetNumberLengthForHeader(
            packetNumber: packetNumber, largestAcked: largestAcked)
        let pnOffset = 1 + destinationConnectionID.count
        let headerLen = pnOffset + packetNumberLength
        if keys.isPlaintext {
            var header: [UInt8] = [0x40 | (keyPhase << 2) | UInt8(packetNumberLength - 1)]
            header.append(contentsOf: destinationConnectionID)
            appendPacketNumber(packetNumber, length: packetNumberLength, to: &header)
            guard let ciphertext = keys.seal(packetNumber: packetNumber, header: header,
                                             payload: frames) else {
                fatalError("QUIC AEAD 加密失败")
            }
            var packet = header
            packet.append(contentsOf: ciphertext)
            return packet
        }
        // RFC 9001 §5.4.2：短头包（如单独 1 字节 PING 的 PTO 探测包）在 pnLen=1/2 时
        // pnLen + frames.count + tagLength < 20，头保护采样会越界；不足时补 PADDING(0x00)。
        let minPayload = max(0, 20 - packetNumberLength - keys.tagLength)
        let payloadFrames: [UInt8]
        if frames.count < minPayload {
            var padded = frames
            padded.append(contentsOf: repeatElement(UInt8(0), count: minPayload - frames.count))
            payloadFrames = padded
        } else {
            payloadFrames = frames
        }
        let totalCap = headerLen + payloadFrames.count + 16
        return [UInt8](unsafeUninitializedCapacity: totalCap) { dst, initializedCount in
            guard let base = dst.baseAddress else { fatalError("QUIC 缓冲区分配失败") }
            base[0] = 0x40 | (keyPhase << 2) | UInt8(packetNumberLength - 1)
            if !destinationConnectionID.isEmpty {
                destinationConnectionID.withUnsafeBufferPointer { dcidBuf in
                    if let dcidBase = dcidBuf.baseAddress {
                        base.advanced(by: 1).initialize(from: dcidBase, count: dcidBuf.count)
                    }
                }
            }
            for index in 0..<packetNumberLength {
                let shift = UInt32((packetNumberLength - 1 - index) * 8)
                base[pnOffset + index] = UInt8(truncatingIfNeeded: packetNumber >> UInt64(shift))
            }
            let sealedLen: Int? = payloadFrames.withUnsafeBufferPointer { ptBuf in
                keys.sealRaw(packetNumber: packetNumber,
                             aad: base, aadLen: headerLen,
                             plaintext: ptBuf.baseAddress, plaintextLen: ptBuf.count,
                             outCiphertext: base.advanced(by: headerLen))
            }
            guard let sealedLen else { fatalError("QUIC AEAD 加密失败") }
            let total = headerLen + sealedLen
            // 头保护样本偏移恒为 pnOffset+4，与本次包号长度无关（RFC 9001 §5.4.1）。
            let sampleOffset = pnOffset + 4
            guard sampleOffset + 16 <= total,
                  let mask = keys.headerMaskRaw(sample: base.advanced(by: sampleOffset)) else {
                fatalError("QUIC 数据包太短，无法做头保护")
            }
            base[0] ^= mask.0 & 0x1f
            let maskBytes: [UInt8] = [mask.1, mask.2, mask.3, mask.4]
            for index in 0..<packetNumberLength {
                base[pnOffset + index] ^= maskBytes[index]
            }
            initializedCount = total
        }
    }

    private static func applyHeaderProtection(packet: inout [UInt8], pnOffset: Int,
                                              pnLength: Int,
                                              keys: QUICPacketProtection,
                                              longHeader: Bool) {
        guard !keys.isPlaintext else { return }
        let sampleOffset = pnOffset + 4
        guard sampleOffset + 16 <= packet.count else {
            fatalError("QUIC 数据包太短，无法做头保护")
        }
        let mask = keys.headerMaskTuple(bytes: packet, sampleOffset: sampleOffset)
        packet[0] ^= mask.0 & (longHeader ? 0x0f : 0x1f)
        if pnLength >= 1 { packet[pnOffset] ^= mask.1 }
        if pnLength >= 2 { packet[pnOffset + 1] ^= mask.2 }
        if pnLength >= 3 { packet[pnOffset + 2] ^= mask.3 }
        if pnLength >= 4 { packet[pnOffset + 3] ^= mask.4 }
    }

    static func appendUInt32(_ value: UInt32, to bytes: inout [UInt8]) {
        bytes.append(UInt8(value >> 24))
        bytes.append(UInt8((value >> 16) & 0xff))
        bytes.append(UInt8((value >> 8) & 0xff))
        bytes.append(UInt8(value & 0xff))
    }

    static func appendUInt64(_ value: UInt64, to bytes: inout [UInt8]) {
        for shift in stride(from: 56, through: 0, by: -8) {
            bytes.append(UInt8((value >> UInt64(shift)) & 0xff))
        }
    }

    /// 版本协商包里的版本列表（第一个除外，因为首字段是我们发的版本）。
    static func offeredVersions(from header: QUICPacketHeader) -> [UInt32] {
        guard case .versionNegotiation = header.kind else { return [] }
        var reader = QUICReader(header.bytes)
        do {
            _ = try reader.readByte()
            _ = try reader.readUInt32()
            let dcidLength = Int(try reader.readByte())
            _ = try reader.readBytes(dcidLength)
            let scidLength = Int(try reader.readByte())
            _ = try reader.readBytes(scidLength)
            var versions: [UInt32] = []
            while reader.remaining >= 4 {
                versions.append(try reader.readUInt32())
            }
            return versions
        } catch {
            return []
        }
    }
}
