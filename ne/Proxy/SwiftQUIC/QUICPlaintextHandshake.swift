import Foundation

/// EasyTier `quic://` 的 plaintext 握手：没有 TLS，只交换裸 transport parameters。
///
/// 与 quinn-plaintext 0.3.0 的 `PlaintextSession` 对齐：
///   - 客户端在 Initial CRYPTO（level 0）写本端 TP；
///   - 服务端收到客户端 TP 后，在 Handshake CRYPTO（level 2）写本端 TP；
///   - 双方解析到对端 TP 即视为握手完成。
///
/// 包保护不走 `secretsHandler`：连接层在 plaintext 模式下直接用
/// `QUICPacketProtection.plaintext()`。
final class QUICPlaintextHandshakeProvider: QUICHandshakeProvider {
    enum Role {
        case client
        case server
    }

    var handshakeDataHandler: ((Int, Data) -> Void)?
    var flushHandler: (() -> Void)?
    var alertHandler: ((Int, UInt8) -> Void)?
    var sessionHandler: ((Data) -> Void)?
    var earlyDataRejectedHandler: (() -> Void)?
    var secretsHandler: ((Int, Data?, Data?, UInt16) -> Void)?

    private let role: Role
    private let localTransportParams: Data
    private var buffered = Data()
    private var peerParams = Data()
    private(set) var isHandshakeComplete = false

    init(role: Role, transportParams: Data) {
        self.role = role
        self.localTransportParams = transportParams
    }

    func start() throws {
        // quinn-plaintext 的客户端在第一次 write_handshake 写 TP；服务端要等
        // 读到客户端 TP 后才能写（见 provideHandshakeData）。
        guard role == .client else { return }
        handshakeDataHandler?(QUICEncryptionLevel.initial.rawValue, localTransportParams)
        flushHandler?()
    }

    func provideHandshakeData(_ data: Data, level: Int) throws {
        guard !isHandshakeComplete else { return }
        buffered.append(data)
        guard Self.transportParametersComplete(buffered) else { return }
        peerParams = buffered
        isHandshakeComplete = true
        guard role == .server else { return }
        handshakeDataHandler?(QUICEncryptionLevel.handshake.rawValue, localTransportParams)
        flushHandler?()
    }

    func processPostHandshake() throws {}

    func resetEarlyDataReject() throws {}

    func exportKeyingMaterial(label: Data, context: Data, length: Int) -> Data? { nil }

    var peerTransportParams: Data { peerParams }
    var negotiatedALPN: String { "" }
    var cipherID: UInt16 { 0 }
    var sessionBlob: Data? { nil }
    var isSessionReused: Bool { false }
    var isEarlyDataCapableSession: Bool { false }
    var isEarlyDataOffered: Bool { false }
    var isEarlyDataAccepted: Bool { false }
    var isEarlyDataRejected: Bool { false }

    /// 判断缓冲里的字节是否构成完整的 TP 序列（每个参数都是
    /// `id varint + length varint + value`）。quinn-plaintext 直接调用
    /// `TransportParameters::read`，那要求一次拿到完整数据；CRYPTO 分片时
    /// 这里先等齐再交给连接层解析。
    private static func transportParametersComplete(_ data: Data) -> Bool {
        var reader = QUICReader([UInt8](data))
        do {
            while !reader.isAtEnd {
                _ = try reader.readVarint()
                let length = try reader.readLength(Int64.max)
                _ = try reader.readBytes(length)
            }
            return true
        } catch {
            return false
        }
    }
}
