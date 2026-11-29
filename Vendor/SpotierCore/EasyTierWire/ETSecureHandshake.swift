import CryptoKit
import Foundation

/// EasyTier 隧道（TCP/UDP 等）在 ZCPacket 帧之上的统一接口。
///
/// `ETPeerLink` 只依赖这一层：TCP 用 4 字节长度帧，UDP 用 8 字节 tunnel header
/// 的数据报（见 `ETUDPSocket` / 官方 `tunnel/udp.rs`），但两者读写出来的都是
/// 完整的 `ETPacket`。
protocol ETWireTunnel: AnyObject {
    var tunnelType: String { get }
    func readPacket() throws -> ETPacket
    func writePacket(_ packet: ETPacket) throws
    func close()
}

extension ETTCPSocket: ETWireTunnel {
    var tunnelType: String { "tcp" }
}

extension ETProto {
    /// 官方 `PeerConnNoiseMsg1Pb`（peer_rpc.proto 343 行）。
    struct PeerConnNoiseMsg1 {
        var version: UInt32 = 1
        var networkName: String
        var sessionGeneration: UInt32?
        var connID: UUIDParts
        var encryptionAlgorithm: String

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, varint: UInt64(version))
            writer.field(2, string: networkName)
            if let sessionGeneration {
                writer.field(3, varint: UInt64(sessionGeneration))
            }
            writer.field(4, bytes: connID.encode())
            writer.field(5, string: encryptionAlgorithm)
            return writer.data
        }

        static func decode(_ data: Data) throws -> PeerConnNoiseMsg1 {
            let fields = try PBReader.parse(data)
            guard let name = PBReader.string(fields, 2),
                  let connID = PBReader.bytes(fields, 4).flatMap(UUIDParts.init(data:)) else {
                throw ETNoiseError.malformedMessage("NoiseMsg1 缺少 network name / conn id")
            }
            return PeerConnNoiseMsg1(
                version: UInt32(truncatingIfNeeded: PBReader.varint(fields, 1) ?? 1),
                networkName: name,
                sessionGeneration: PBReader.varint(fields, 3).map { UInt32(truncatingIfNeeded: $0) },
                connID: connID,
                encryptionAlgorithm: PBReader.string(fields, 5) ?? ""
            )
        }
    }

    /// 官方 `PeerConnNoiseMsg2Pb`。
    struct PeerConnNoiseMsg2 {
        var networkName: String
        var roleHint: UInt32
        var action: UInt32
        var sessionGeneration: UInt32
        var rootKey: Data?
        var initialEpoch: UInt32
        var connID: UUIDParts?
        var connIDEcho: UUIDParts?
        var secretProof: Data?
        var encryptionAlgorithm: String

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, string: networkName)
            writer.field(2, varint: UInt64(roleHint))
            writer.field(3, varint: UInt64(action))
            writer.field(4, varint: UInt64(sessionGeneration))
            if let rootKey {
                writer.field(5, bytes: rootKey)
            }
            writer.field(6, varint: UInt64(initialEpoch))
            if let connID {
                writer.field(7, bytes: connID.encode())
            }
            if let connIDEcho {
                writer.field(8, bytes: connIDEcho.encode())
            }
            if let secretProof {
                writer.field(9, bytes: secretProof)
            }
            writer.field(10, string: encryptionAlgorithm)
            return writer.data
        }

        static func decode(_ data: Data) throws -> PeerConnNoiseMsg2 {
            let fields = try PBReader.parse(data)
            return PeerConnNoiseMsg2(
                networkName: PBReader.string(fields, 1) ?? "",
                roleHint: UInt32(truncatingIfNeeded: PBReader.varint(fields, 2) ?? 0),
                action: UInt32(truncatingIfNeeded: PBReader.varint(fields, 3) ?? 0),
                sessionGeneration: UInt32(truncatingIfNeeded: PBReader.varint(fields, 4) ?? 0),
                rootKey: PBReader.bytes(fields, 5),
                initialEpoch: UInt32(truncatingIfNeeded: PBReader.varint(fields, 6) ?? 0),
                connID: PBReader.bytes(fields, 7).flatMap(UUIDParts.init(data:)),
                connIDEcho: PBReader.bytes(fields, 8).flatMap(UUIDParts.init(data:)),
                secretProof: PBReader.bytes(fields, 9),
                encryptionAlgorithm: PBReader.string(fields, 10) ?? ""
            )
        }
    }

    /// 官方 `PeerConnNoiseMsg3Pb`。
    struct PeerConnNoiseMsg3 {
        var connIDEcho: UUIDParts
        var remoteConnIDEcho: UUIDParts
        var secretProof: Data?
        var secretDigest: Data

        func encode() -> Data {
            var writer = PBWriter()
            writer.field(1, bytes: connIDEcho.encode())
            writer.field(2, bytes: remoteConnIDEcho.encode())
            if let secretProof {
                writer.field(3, bytes: secretProof)
            }
            writer.field(4, bytes: secretDigest)
            return writer.data
        }

        static func decode(_ data: Data) throws -> PeerConnNoiseMsg3 {
            let fields = try PBReader.parse(data)
            guard let connIDEcho = PBReader.bytes(fields, 1).flatMap(UUIDParts.init(data:)),
                  let remoteConnIDEcho = PBReader.bytes(fields, 2).flatMap(UUIDParts.init(data:)) else {
                throw ETNoiseError.malformedMessage("NoiseMsg3 缺少 conn id")
            }
            return PeerConnNoiseMsg3(
                connIDEcho: connIDEcho,
                remoteConnIDEcho: remoteConnIDEcho,
                secretProof: PBReader.bytes(fields, 3),
                secretDigest: PBReader.bytes(fields, 4) ?? Data()
            )
        }
    }

    /// 官方 `PeerConnSessionActionPb`。
    static let sessionActionCreate: UInt32 = 2
}

extension ETProto.UUIDParts {
    static func random() -> ETProto.UUIDParts {
        ETProto.UUIDParts(
            part1: UInt32.random(in: 1...UInt32.max),
            part2: UInt32.random(in: 1...UInt32.max),
            part3: UInt32.random(in: 1...UInt32.max),
            part4: UInt32.random(in: 1...UInt32.max)
        )
    }
}

struct ETSecureHandshakeResult {
    var remotePeerID: UInt32
    var session: ETSecureSession
    var remoteStaticPublicKey: Data
    var handshakeHash: Data
    var remoteNetworkName: String
}

/// 官方 secure mode 的 peer conn 握手：Noise_XX + credential/secret proof。
///
/// 与官方 `peer_conn.rs::do_noise_handshake_as_client/as_server` 对齐。当前只
/// 支持“同 network name + network secret”的 Admin↔Admin 场景；credential
/// （无 network secret、信任公钥列表）与 shared node 未实现。
enum ETSecureHandshake {
    /// 解析 base64 或 64 位十六进制 X25519 公钥列表。
    static func parseTrustedPublicKeys(_ items: [String]) -> Set<Data> {
        var result = Set<Data>()
        for raw in items {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if let b64 = Data(base64Encoded: trimmed), b64.count == 32 {
                result.insert(b64)
                continue
            }
            if trimmed.count == 64 {
                var bytes = Data()
                bytes.reserveCapacity(32)
                var ok = true
                var idx = trimmed.startIndex
                while idx < trimmed.endIndex {
                    let next = trimmed.index(idx, offsetBy: 2)
                    if let b = UInt8(trimmed[idx..<next], radix: 16) {
                        bytes.append(b)
                    } else {
                        ok = false
                        break
                    }
                    idx = next
                }
                if ok && bytes.count == 32 {
                    result.insert(bytes)
                }
            }
        }
        return result
    }

    static func client(
        tunnel: ETWireTunnel,
        localPeerID: UInt32,
        networkName: String,
        networkSecret: String,
        secretDigest: Data,
        keyPair: ETNoiseKeyPair,
        algorithm: String,
        sessions: ETSecureSessionStore? = nil,
        expectedPeerID: UInt32? = nil,
        trustedPublicKeys: Set<Data> = []
    ) throws -> ETSecureHandshakeResult {
        let useCredentialMode = networkSecret.isEmpty && !trustedPublicKeys.isEmpty
        guard !networkSecret.isEmpty || useCredentialMode else {
            throw ETWireError.handshakeRejected("secure mode 需要 network secret 或 trustedPeerPublicKeys")
        }
        let connID = ETProto.UUIDParts.random()
        let handshake = ETNoiseXXHandshake(role: .initiator, keyPair: keyPair)
        let knownGen = expectedPeerID.flatMap { sessions?.get($0)?.generation }
        let msg1 = ETProto.PeerConnNoiseMsg1(
            networkName: networkName,
            sessionGeneration: knownGen,
            connID: connID,
            encryptionAlgorithm: algorithm
        )
        let wire1 = try handshake.writeMessage(payload: msg1.encode())
        let hashAfterMsg1 = handshake.hash
        try send(
            tunnel: tunnel,
            from: localPeerID,
            to: 0,
            type: ETPacketType.noiseHandshake1.rawValue,
            payload: wire1
        )

        let packet2 = try readPacket(tunnel: tunnel, expecting: .noiseHandshake2)
        let remotePeerID = packet2.header.from
        guard remotePeerID != 0, remotePeerID != localPeerID else {
            throw ETWireError.handshakeRejected("secure mode 对端 peer id 非法")
        }
        let msg2 = try ETProto.PeerConnNoiseMsg2.decode(
            handshake.readMessage(packet2.payload)
        )
        guard msg2.connIDEcho == connID else {
            throw ETWireError.handshakeRejected("Noise msg2 conn id 不匹配")
        }
        let remoteStatic = handshake.remoteStaticPublic ?? Data()
        if !trustedPublicKeys.isEmpty {
            guard remoteStatic.count == 32, trustedPublicKeys.contains(remoteStatic) else {
                throw ETWireError.handshakeRejected("服务端静态公钥不在 trustedPeerPublicKeys 白名单中")
            }
        }
        if useCredentialMode {
            guard msg2.roleHint == 2 || msg2.roleHint == 1 else {
                throw ETWireError.handshakeRejected("Credential 模式收到非法 role_hint=\(msg2.roleHint)")
            }
        } else {
            guard msg2.networkName == networkName, msg2.roleHint == 1 else {
                throw ETWireError.handshakeRejected(
                    "secure mode 只支持同名网络（对端 network=\(msg2.networkName) role=\(msg2.roleHint)）"
                )
            }
            guard let serverProof = msg2.secretProof,
                  constantTimeEqual(
                    serverProof,
                    ETHMAC.secretProof(networkSecret: networkSecret, challenge: hashAfterMsg1)
                  ) else {
                throw ETWireError.handshakeRejected("服务端 network secret proof 校验失败")
            }
        }
        guard let serverConnID = msg2.connID else {
            throw ETWireError.handshakeRejected("Noise msg2 缺少 conn id")
        }

        let hashAfterMsg2 = handshake.hash
        let msg3 = ETProto.PeerConnNoiseMsg3(
            connIDEcho: connID,
            remoteConnIDEcho: serverConnID,
            secretProof: useCredentialMode ? nil : ETHMAC.secretProof(
                networkSecret: networkSecret,
                challenge: hashAfterMsg2
            ),
            secretDigest: useCredentialMode ? Data() : secretDigest
        )
        let wire3 = try handshake.writeMessage(payload: msg3.encode())
        try send(
            tunnel: tunnel,
            from: localPeerID,
            to: remotePeerID,
            type: ETPacketType.noiseHandshake3.rawValue,
            payload: wire3
        )

        let action = ETSessionAction(rawValue: msg2.action) ?? .create
        let session: ETSecureSession
        if let sessions {
            session = try sessions.applyInitiator(
                peerID: remotePeerID,
                action: action,
                bGeneration: msg2.sessionGeneration,
                rootKey: msg2.rootKey,
                initialEpoch: msg2.initialEpoch,
                sendAlgorithm: algorithm,
                recvAlgorithm: msg2.encryptionAlgorithm,
                peerStaticKey: remoteStatic
            )
        } else {
            guard let rootKey = msg2.rootKey, rootKey.count == 32 else {
                throw ETWireError.handshakeRejected("Noise msg2 缺少 root key")
            }
            session = ETSecureSession(
                rootKey: rootKey,
                generation: msg2.sessionGeneration,
                initialEpoch: msg2.initialEpoch,
                sendAlgorithm: algorithm,
                recvAlgorithm: msg2.encryptionAlgorithm
            )
        }
        return ETSecureHandshakeResult(
            remotePeerID: remotePeerID,
            session: session,
            remoteStaticPublicKey: remoteStatic,
            handshakeHash: handshake.hash,
            remoteNetworkName: msg2.networkName
        )
    }

    static func server(
        tunnel: ETWireTunnel,
        firstPacket: ETPacket,
        localPeerID: UInt32,
        networkName: String,
        networkSecret: String,
        secretDigest: Data,
        keyPair: ETNoiseKeyPair,
        algorithm: String,
        sessions: ETSecureSessionStore? = nil,
        trustedPublicKeys: Set<Data> = []
    ) throws -> ETSecureHandshakeResult {
        let useCredentialMode = networkSecret.isEmpty && !trustedPublicKeys.isEmpty
        guard !networkSecret.isEmpty || useCredentialMode else {
            throw ETWireError.handshakeRejected("secure mode 需要 network secret 或 trustedPeerPublicKeys")
        }
        let remotePeerID = firstPacket.header.from
        guard remotePeerID != 0, remotePeerID != localPeerID else {
            throw ETWireError.handshakeRejected("secure mode 对端 peer id 非法")
        }
        let handshake = ETNoiseXXHandshake(role: .responder, keyPair: keyPair)
        let msg1 = try ETProto.PeerConnNoiseMsg1.decode(
            handshake.readMessage(firstPacket.payload)
        )
        guard msg1.version == 1 else {
            throw ETWireError.handshakeRejected("Noise msg1 version 不支持：\(msg1.version)")
        }
        if !useCredentialMode {
            guard msg1.networkName == networkName else {
                throw ETWireError.handshakeRejected(
                    "secure mode 只支持同名网络（对端 network=\(msg1.networkName)）"
                )
            }
        }

        let hashAfterMsg1 = handshake.hash
        let serverConnID = ETProto.UUIDParts.random()
        let prepared: ETSecureSessionStore.PreparedNoiseXXResponder?
        let msg2Action: UInt32
        let msg2Generation: UInt32
        let msg2RootKey: Data?
        let msg2InitialEpoch: UInt32
        if let sessions {
            let prep = try sessions.prepareNoiseXXResponder(
                peerID: remotePeerID,
                aGeneration: msg1.sessionGeneration,
                sendAlgorithm: algorithm,
                recvAlgorithm: msg1.encryptionAlgorithm
            )
            prepared = prep
            msg2Action = prep.action.rawValue
            msg2Generation = prep.generation
            msg2RootKey = prep.rootKey
            msg2InitialEpoch = prep.initialEpoch
        } else {
            prepared = nil
            msg2Action = ETSessionAction.create.rawValue
            msg2Generation = 1
            msg2RootKey = ETSecureSession.randomRootKey()
            msg2InitialEpoch = 0
        }

        let msg2 = ETProto.PeerConnNoiseMsg2(
            networkName: networkName,
            roleHint: useCredentialMode ? 2 : 1,
            action: msg2Action,
            sessionGeneration: msg2Generation,
            rootKey: msg2RootKey,
            initialEpoch: msg2InitialEpoch,
            connID: serverConnID,
            connIDEcho: msg1.connID,
            secretProof: useCredentialMode ? nil : ETHMAC.secretProof(
                networkSecret: networkSecret,
                challenge: hashAfterMsg1
            ),
            encryptionAlgorithm: algorithm
        )
        let wire2 = try handshake.writeMessage(payload: msg2.encode())
        let hashAfterMsg2 = handshake.hash
        try send(
            tunnel: tunnel,
            from: localPeerID,
            to: remotePeerID,
            type: ETPacketType.noiseHandshake2.rawValue,
            payload: wire2
        )

        let packet3 = try readPacket(tunnel: tunnel, expecting: .noiseHandshake3)
        let msg3 = try ETProto.PeerConnNoiseMsg3.decode(
            handshake.readMessage(packet3.payload)
        )
        guard msg3.connIDEcho == msg1.connID, msg3.remoteConnIDEcho == serverConnID else {
            throw ETWireError.handshakeRejected("Noise msg3 conn id 不匹配")
        }
        let remoteStatic = handshake.remoteStaticPublic ?? Data()
        if !trustedPublicKeys.isEmpty {
            guard remoteStatic.count == 32, trustedPublicKeys.contains(remoteStatic) else {
                throw ETWireError.handshakeRejected("客户端静态公钥不在 trustedPeerPublicKeys 白名单中")
            }
        }
        if !useCredentialMode {
            guard msg3.secretDigest == secretDigest else {
                throw ETWireError.handshakeRejected("Noise msg3 network secret digest 不匹配")
            }
            guard let clientProof = msg3.secretProof,
                  constantTimeEqual(
                    clientProof,
                    ETHMAC.secretProof(networkSecret: networkSecret, challenge: hashAfterMsg2)
                  ) else {
                throw ETWireError.handshakeRejected("客户端 network secret proof 校验失败")
            }
        }

        let finalSession: ETSecureSession
        if let sessions, let prepared {
            finalSession = try sessions.commitNoiseXXResponder(
                peerID: remotePeerID,
                prepared: prepared
            )
        } else {
            finalSession = ETSecureSession(
                rootKey: msg2RootKey ?? ETSecureSession.randomRootKey(),
                generation: msg2Generation,
                initialEpoch: msg2InitialEpoch,
                sendAlgorithm: algorithm,
                recvAlgorithm: msg1.encryptionAlgorithm
            )
        }

        return ETSecureHandshakeResult(
            remotePeerID: remotePeerID,
            session: finalSession,
            remoteStaticPublicKey: remoteStatic,
            handshakeHash: handshake.hash,
            remoteNetworkName: msg1.networkName
        )
    }

    // MARK: - 工具

    private static func send(
        tunnel: ETWireTunnel,
        from: UInt32,
        to: UInt32,
        type: UInt8,
        payload: Data
    ) throws {
        try tunnel.writePacket(ETPacket(
            header: ETPeerHeader(from: from, to: to, type: type, length: UInt32(payload.count)),
            payload: payload
        ))
    }

    private static func readPacket(
        tunnel: ETWireTunnel,
        expecting type: ETPacketType
    ) throws -> ETPacket {
        let packet = try tunnel.readPacket()
        guard packet.header.type == type.rawValue else {
            throw ETWireError.handshakeRejected(
                "期望 \(type) 报文，收到类型 \(packet.header.type)"
            )
        }
        return packet
    }

    private static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for index in 0..<lhs.count {
            difference |= lhs[lhs.startIndex + index] ^ rhs[rhs.startIndex + index]
        }
        return difference == 0
    }
}
