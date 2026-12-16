import CryptoKit
import Foundation
import Network
import Security

/// `wss://` 需要的 TLS 1.3/1.2 字节流。
///
/// 官方 `tunnel/websocket.rs` 的语义：
///   - 服务端用 **运行时生成的自签 localhost 证书**（rustls + rcgen）；
///   - 客户端**不校验证书链**（`SkipServerVerification`），SNI 用域名，没有
///     域名时用 `localhost`。
///
/// 这里用 Network.framework 的 `NWProtocolTLS` 复刻同样的行为：服务端
/// 现场生成一张自签 P-256 证书并转成 `SecIdentity`，客户端跳过校验。
final class ETTLSStream: ETByteStream, @unchecked Sendable {
    let remoteDescription: String
    let localPort: UInt16
    private let connection: ManagedNWConnection
    private let queue: DispatchQueue
    private let condition = NSCondition()
    private var inbox = Data()
    private var failure: Error?
    private var eof = false
    private var closed = false
    private let sendLock = NSLock()

    init(connection: ManagedNWConnection, queue: DispatchQueue, remoteDescription: String) {
        self.connection = connection
        self.queue = queue
        self.remoteDescription = remoteDescription
        self.localPort = 0
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .failed(let error):
                self.condition.lock()
                self.failure = error
                self.condition.broadcast()
                self.condition.unlock()
            case .cancelled:
                self.condition.lock()
                self.eof = true
                self.condition.broadcast()
                self.condition.unlock()
            default:
                break
            }
        }
        connection.start(queue: queue)
        startReceive()
    }

    /// 所有 `wss://` TLS 连接共用一条专用队列，避免每次拨号新建 DispatchQueue。
    private static let sharedQueue = DispatchQueue(label: "com.alick.flame.easytier.wss.tls")

    static func connect(host: String, port: UInt16, timeout: TimeInterval = 5) throws -> ETTLSStream {
        let queue = sharedQueue
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_verify_block(
            tls.securityProtocolOptions,
            { _, _, complete in complete(true) },
            queue
        )
        // 官方客户端：host 为域名时用作 SNI（兼容反代/CDN），裸 IP 时用 "localhost"。
        let sni = Self.isIPLiteral(host) ? "localhost" : host
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, sni)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        if host != "127.0.0.1" && host != "::1" && host.lowercased() != "localhost",
           let iface = PhysicalPath.shared.interface {
            parameters.requiredInterface = iface
        }
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host(host),
            port: NWEndpoint.Port(rawValue: port)!
        )
        let connection = ManagedNWConnection(to: endpoint, using: parameters)
        let semaphore = DispatchSemaphore(value: 0)
        let stateBox = ETNWStateBox()
        connection.stateUpdateHandler = { state in
            stateBox.handle(state, semaphore: semaphore)
        }
        connection.start(queue: queue)
        guard stateBox.wait(semaphore: semaphore, timeout: timeout) else {
            connection.close()
            throw ETWireError.timeout
        }
        if let error = stateBox.error {
            connection.close()
            throw ETWireError.socketFailure("wss TLS 握手失败：\(error)")
        }
        return ETTLSStream(
            connection: connection,
            queue: queue,
            remoteDescription: "wss://\(host):\(port)"
        )
    }

    private static func isIPLiteral(_ host: String) -> Bool {
        let trimmed = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        var v4 = in_addr()
        if trimmed.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 { return true }
        var v6 = in6_addr()
        if trimmed.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 { return true }
        return false
    }

    // MARK: - ETByteStream

    func readSome(maximum: Int) throws -> Data {
        condition.lock()
        defer { condition.unlock() }
        while inbox.isEmpty {
            if let failure { throw ETWireError.socketFailure("wss 读取失败：\(failure)") }
            if eof || closed { return Data() }
            condition.wait()
        }
        let chunk = Data(inbox.prefix(maximum))
        inbox.removeFirst(chunk.count)
        return chunk
    }

    func write(_ data: Data) throws {
        sendLock.lock()
        defer { sendLock.unlock() }
        guard !closed else { throw ETWireError.connectionClosed }
        let semaphore = DispatchSemaphore(value: 0)
        let errorBox = ETNWErrorBox()
        connection.send(content: data, completion: .contentProcessed { error in
            errorBox.set(error)
            semaphore.signal()
        })
        semaphore.wait()
        if let error = errorBox.get() {
            throw ETWireError.socketFailure("wss 写入失败：\(error)")
        }
    }

    func close() {
        condition.lock()
        if closed {
            condition.unlock()
            return
        }
        closed = true
        condition.broadcast()
        condition.unlock()
        connection.close()
    }

    // MARK: - 接收

    private func startReceive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) {
            [weak self] data, _, isComplete, error in
            guard let self else { return }
            self.condition.lock()
            if let data, !data.isEmpty {
                self.inbox.append(data)
            }
            if let error {
                self.failure = error
            }
            if isComplete {
                self.eof = true
            }
            self.condition.broadcast()
            let shouldContinue = !isComplete && error == nil
            self.condition.unlock()
            if shouldContinue {
                self.startReceive()
            }
        }
    }
}

/// 监听 `wss://`。`NWListener` 负责 TCP + TLS，`accept()` 阻塞到有新连接。
final class ETTLSListener: @unchecked Sendable {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "com.alick.flame.easytier.wss.listener")
    private let condition = NSCondition()
    private var pending: [ManagedNWConnection] = []
    private var failure: Error?
    private var closed = false
    private(set) var localPort: UInt16 = 0

    init(host: String, port: UInt16) throws {
        guard let identity = ETTLSIdentityFactory.shared else {
            throw ETWireError.socketFailure("wss 无法生成自签证书")
        }
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(
            tls.securityProtocolOptions,
            sec_identity_create(identity)!
        )
        sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv12)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        // 与官方一致：监听地址按端口绑定；具体 host 过滤留给上层（本仓库
        // 的 wss 监听都写成 0.0.0.0）。
        let listener = try NWListener(using: parameters, on: NWEndpoint.Port(rawValue: port)!)
        self.listener = listener
        listener.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.condition.lock()
                self.localPort = listener.port?.rawValue ?? port
                self.condition.broadcast()
                self.condition.unlock()
            case .failed(let error):
                self.condition.lock()
                self.failure = error
                self.condition.broadcast()
                self.condition.unlock()
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self] rawConnection in
            guard let self else {
                rawConnection.cancel()
                return
            }
            let connection = ManagedNWConnection(rawConnection)
            connection.stateUpdateHandler = { [weak self, weak connection] state in
                guard let self, let connection else { return }
                switch state {
                case .failed, .cancelled:
                    self.condition.lock()
                    self.pending.removeAll { $0 === connection }
                    self.condition.broadcast()
                    self.condition.unlock()
                    connection.close()
                default:
                    break
                }
            }
            connection.start(queue: self.queue)
            self.condition.lock()
            self.pending.append(connection)
            self.condition.broadcast()
            self.condition.unlock()
        }
        listener.start(queue: queue)

        condition.lock()
        let deadline = Date().addingTimeInterval(5)
        while localPort == 0 && failure == nil {
            if !condition.wait(until: deadline) { break }
        }
        let startFailure = failure
        condition.unlock()
        if let startFailure {
            listener.cancel()
            throw ETWireError.socketFailure("wss 监听失败：\(startFailure)")
        }
        guard localPort != 0 else {
            listener.cancel()
            throw ETWireError.timeout
        }
    }

    func accept() throws -> ETTLSStream {
        condition.lock()
        while pending.isEmpty {
            if let failure { condition.unlock(); throw ETWireError.socketFailure("wss 监听失败：\(failure)") }
            if closed { condition.unlock(); throw ETWireError.connectionClosed }
            condition.wait()
        }
        let connection = pending.removeFirst()
        condition.unlock()
        return ETTLSStream(
            connection: connection,
            queue: queue,
            remoteDescription: "wss (inbound)"
        )
    }

    func close() {
        condition.lock()
        closed = true
        let abandoned = pending
        pending.removeAll()
        condition.broadcast()
        condition.unlock()
        for connection in abandoned { connection.close() }
        listener.cancel()
    }
}

/// NWConnection 握手状态的一次性等待盒。
private final class ETNWStateBox: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var error: Error?
    private var done = false

    func handle(_ state: NWConnection.State, semaphore: DispatchSemaphore) {
        switch state {
        case .ready:
            finish(nil, semaphore: semaphore)
        case .failed(let error):
            finish(error, semaphore: semaphore)
        case .cancelled:
            finish(ETWireError.connectionClosed, semaphore: semaphore)
        default:
            break
        }
    }

    func wait(semaphore: DispatchSemaphore, timeout: TimeInterval) -> Bool {
        let result = semaphore.wait(timeout: .now() + timeout)
        lock.lock()
        defer { lock.unlock() }
        return result == .success || done
    }

    private func finish(_ error: Error?, semaphore: DispatchSemaphore) {
        lock.lock()
        guard !done else {
            lock.unlock()
            return
        }
        done = true
        self.error = error
        lock.unlock()
        semaphore.signal()
    }
}

private final class ETNWErrorBox: @unchecked Sendable {
    private let lock = NSLock()
    private var error: Error?

    func set(_ error: Error?) {
        lock.lock()
        self.error = error
        lock.unlock()
    }

    func get() -> Error? {
        lock.lock()
        defer { lock.unlock() }
        return error
    }
}

/// 官方 wss 服务端的自签证书：运行时生成 P-256 key + X.509 自签证书。
///
/// 证书没有任何信任价值（官方客户端显式跳过校验），只是为了满足 TLS 握手。
enum ETTLSIdentityFactory {
    private static let lock = NSLock()
    private nonisolated(unsafe) static var cached: SecIdentity?
    private nonisolated(unsafe) static var attempted = false

    static var shared: SecIdentity? {
        lock.lock()
        defer { lock.unlock() }
        if !attempted {
            attempted = true
            cached = try? makeIdentity()
        }
        return cached
    }

    private static func makeIdentity() throws -> SecIdentity {
        var error: Unmanaged<CFError>?
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrIsPermanent as String: false,
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw ETWireError.socketFailure("生成 TLS 私钥失败")
        }
        guard let publicKey = SecKeyCopyPublicKey(key),
              let publicData = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw ETWireError.socketFailure("导出 TLS 公钥失败")
        }
        let der = try SelfCertificate.makeSelfSignedCertificate(publicKey: publicData, key: key)
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            throw ETWireError.socketFailure("自签证书 DER 非法")
        }
        guard let identity = SecIdentityCreate(kCFAllocatorDefault, certificate, key) else {
            throw ETWireError.socketFailure("SecIdentityCreate 失败")
        }
        return identity
    }
}

/// 最小 X.509 自签证书（DER）。只包含 TLS 服务端握手必需的字段。
private enum SelfCertificate {
    static func makeSelfSignedCertificate(publicKey: Data, key: SecKey) throws -> Data {
        let signatureAlgorithm = sequence(
            oid([1, 2, 840, 10045, 4, 3, 2]) // ecdsa-with-SHA256
        )
        let name = sequence(
            set(sequence(oid([2, 5, 4, 3]) + utf8("localhost"))) // CN=localhost
        )
        let now = Date()
        let notBefore = now.addingTimeInterval(-24 * 3600)
        let notAfter = now.addingTimeInterval(10 * 365 * 24 * 3600)

        let subjectPublicKeyInfo = sequence(
            sequence(
                oid([1, 2, 840, 10045, 2, 1]) // id-ecPublicKey
                    + oid([1, 2, 840, 10045, 3, 1, 7]) // prime256v1
            ) + bitString(publicKey)
        )

        let extensions = sequence(
            // basicConstraints: CA=false（critical）
            sequence(oid([2, 5, 29, 19]) + boolean(true) + octetString(sequence(Data())))
                // keyUsage: digitalSignature（critical）
                + sequence(
                    oid([2, 5, 29, 15])
                        + boolean(true)
                        + octetString(bitString(Data([0x80]), unusedBits: 7))
                )
                // extKeyUsage: serverAuth
                + sequence(
                    oid([2, 5, 29, 37])
                        + octetString(sequence(oid([1, 3, 6, 1, 5, 5, 7, 3, 1])))
                )
                // subjectAltName: DNS:localhost, IP:127.0.0.1
                + sequence(
                    oid([2, 5, 29, 17])
                        + octetString(sequence(
                            Data([0x82, 9]) + Data("localhost".utf8) // [2] IA5String
                                + Data([0x87, 4, 127, 0, 0, 1]) // [7] IP
                        ))
                )
        )

        let tbs = sequence(
            Data([0xA0, 0x03, 0x02, 0x01, 0x02]) // version v3
                + integer(Data([0x01]))
                + signatureAlgorithm
                + name
                + sequence(utcTime(notBefore) + utcTime(notAfter))
                + name
                + subjectPublicKeyInfo
                + Data([0xA3]) + derLength(extensions.count) + extensions
        )
        guard let signature = SecKeyCreateSignature(
            key,
            .ecdsaSignatureMessageX962SHA256,
            tbs as CFData,
            nil
        ) as Data? else {
            throw ETWireError.socketFailure("自签证书签名失败")
        }
        return sequence(tbs + signatureAlgorithm + bitString(signature))
    }

    // MARK: - DER

    private static func derLength(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        var value = length
        var bytes: [UInt8] = []
        while value > 0 {
            bytes.insert(UInt8(value & 0xFF), at: 0)
            value >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    private static func tlv(_ tag: UInt8, _ content: Data) -> Data {
        Data([tag]) + derLength(content.count) + content
    }

    private static func sequence(_ content: Data) -> Data { tlv(0x30, content) }
    private static func set(_ content: Data) -> Data { tlv(0x31, content) }
    private static func octetString(_ content: Data) -> Data { tlv(0x04, content) }
    private static func utf8(_ string: String) -> Data { tlv(0x0C, Data(string.utf8)) }
    private static func boolean(_ value: Bool) -> Data { tlv(0x01, Data([value ? 0xFF : 0x00])) }

    private static func integer(_ content: Data) -> Data {
        var bytes = content
        if let first = bytes.first, first & 0x80 != 0 {
            bytes = Data([0]) + bytes
        }
        return tlv(0x02, bytes)
    }

    private static func bitString(_ content: Data, unusedBits: UInt8 = 0) -> Data {
        tlv(0x03, Data([unusedBits]) + content)
    }

    private static func oid(_ values: [Int]) -> Data {
        var content = Data()
        content.append(UInt8(values[0] * 40 + values[1]))
        for value in values.dropFirst(2) {
            var encoded: [UInt8] = [UInt8(value & 0x7F)]
            var remaining = value >> 7
            while remaining > 0 {
                encoded.insert(UInt8(remaining & 0x7F) | 0x80, at: 0)
                remaining >>= 7
            }
            content.append(contentsOf: encoded)
        }
        return tlv(0x06, content)
    }

    private static func utcTime(_ date: Date) -> Data {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyMMddHHmmss'Z'"
        return tlv(0x17, Data(formatter.string(from: date).utf8))
    }
}
