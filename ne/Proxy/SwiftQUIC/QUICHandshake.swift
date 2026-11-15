import Foundation

/// 一次 QUIC 握手需要的输入。
///
/// `transportParams` 是本端 QUIC transport parameters 的线格式，握手提供者必须
/// 原样放进 TLS 的 `quic_transport_parameters` 扩展；对端的同类扩展由提供者
/// 解析后交回 `peerTransportParams`。
struct QUICHandshakeParameters {
    var serverName: String?
    var alpn: [String]
    var insecure: Bool
    var transportParams: Data
    var session: Data?
    var enableEarlyData: Bool
    /// 客户端证书链（leaf 在前，DER）。空表示不做客户端认证。
    var clientCertificateChainDER: [Data] = []
    /// 客户端私钥（SEC1 或 PKCS#8 DER），必须与 leaf 证书匹配。
    var clientPrivateKeyDER: Data?
    /// 固定服务端 leaf 证书的 SPKI（DER）。非空时握手完成后必须逐字节一致。
    var pinnedServerPublicKeyDER: Data?
}

/// QUIC 的 TLS 握手提供者。
///
/// 职责边界与 BoringSSL 的 `SSL_QUIC_METHOD` 一致：
///   - 提供者产出/消费的是**握手消息字节**，不是 TLS 记录；
///   - 每次派生 traffic secret 时把 read/write secret 与 cipher id 交给
///     连接层，由连接层按 RFC 9001 派生 QUIC 的 key/iv/hp；
///   - 加密级别固定为 0=Initial、1=0-RTT、2=Handshake、3=1-RTT。
///
/// 所有方法都在 `SwiftQUICConnection` 的串行队列上调用。
protocol QUICHandshakeProvider: AnyObject {
    /// 某一级别待发送的 CRYPTO 数据（按调用顺序追加）。
    var handshakeDataHandler: ((Int, Data) -> Void)? { get set }
    /// 当前 flight 结束。连接层在每次驱动后统一发包，这里只保留接口对称。
    var flushHandler: (() -> Void)? { get set }
    var alertHandler: ((Int, UInt8) -> Void)? { get set }
    /// NewSessionTicket 的持久化 blob。
    var sessionHandler: ((Data) -> Void)? { get set }
    var earlyDataRejectedHandler: (() -> Void)? { get set }
    /// read/write secret 某一侧尚未派生时传 nil。cipherID 是 TLS cipher
    /// suite 的 16 位编码（0x1301/0x1302/0x1303）。
    var secretsHandler: ((Int, Data?, Data?, UInt16) -> Void)? { get set }

    func start() throws
    func provideHandshakeData(_ data: Data, level: Int) throws
    func processPostHandshake() throws
    func resetEarlyDataReject() throws
    func exportKeyingMaterial(label: Data, context: Data, length: Int) -> Data?

    var isHandshakeComplete: Bool { get }
    var peerTransportParams: Data { get }
    var negotiatedALPN: String { get }
    var cipherID: UInt16 { get }
    var sessionBlob: Data? { get }
    var isSessionReused: Bool { get }
    var isEarlyDataCapableSession: Bool { get }
    var isEarlyDataOffered: Bool { get }
    var isEarlyDataAccepted: Bool { get }
    var isEarlyDataRejected: Bool { get }
}

/// 默认提供者：BoringSSL 的 SSL_set_quic_method。
final class QUICBoringSSLHandshakeProvider: QUICHandshakeProvider {
    private let client: QUICTLSClient

    init(parameters: QUICHandshakeParameters) throws {
        client = try QUICTLSClient(
            serverName: parameters.serverName,
            alpn: parameters.alpn,
            insecure: parameters.insecure,
            transportParams: parameters.transportParams,
            session: parameters.session,
            enableEarlyData: parameters.enableEarlyData,
            clientCertificateChain: parameters.clientCertificateChainDER,
            clientPrivateKey: parameters.clientPrivateKeyDER,
            pinnedServerPublicKey: parameters.pinnedServerPublicKeyDER)
    }

    var handshakeDataHandler: ((Int, Data) -> Void)? {
        get { client.handshakeDataHandler }
        set { client.handshakeDataHandler = newValue }
    }

    var flushHandler: (() -> Void)? {
        get { client.flushHandler }
        set { client.flushHandler = newValue }
    }

    var alertHandler: ((Int, UInt8) -> Void)? {
        get { client.alertHandler }
        set { client.alertHandler = newValue }
    }

    var sessionHandler: ((Data) -> Void)? {
        get { client.sessionHandler }
        set { client.sessionHandler = newValue }
    }

    var earlyDataRejectedHandler: (() -> Void)? {
        get { client.earlyDataRejectedHandler }
        set { client.earlyDataRejectedHandler = newValue }
    }

    var secretsHandler: ((Int, Data?, Data?, UInt16) -> Void)? {
        get { client.secretsHandler }
        set { client.secretsHandler = newValue }
    }

    func start() throws { try client.start() }

    func provideHandshakeData(_ data: Data, level: Int) throws {
        try client.provideHandshakeData(data, level: level)
    }

    func processPostHandshake() throws { try client.processPostHandshake() }

    func resetEarlyDataReject() throws { try client.resetEarlyDataReject() }

    func exportKeyingMaterial(label: Data, context: Data, length: Int) -> Data? {
        client.exportKeyingMaterial(withLabel: label, context: context,
                                    length: UInt(length))
    }

    var isHandshakeComplete: Bool { client.isHandshakeComplete }
    var peerTransportParams: Data { client.peerTransportParams }
    var negotiatedALPN: String { client.negotiatedALPN }
    var cipherID: UInt16 { client.cipherID }
    var sessionBlob: Data? { client.sessionBlob }
    var isSessionReused: Bool { client.isSessionReused }
    var isEarlyDataCapableSession: Bool { client.isEarlyDataCapableSession }
    var isEarlyDataOffered: Bool { client.isEarlyDataOffered }
    var isEarlyDataAccepted: Bool { client.isEarlyDataAccepted }
    var isEarlyDataRejected: Bool { client.isEarlyDataRejected }
}
