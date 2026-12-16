import Foundation
import Network
import CryptoKit

private enum SnellLog {
    static func log(_ s: String) { Diag.log("snell", s) }
}

/// Snell 原生客户端（v1–v5 plain / v6 unshaped）。
///
/// 线上格式（与 mihomo 的 `transport/snell` 对齐）：
///
///   v1–v3（shadowaead 流）：
///     [salt 16][AEAD(u16 长度)][AEAD(payload)]...
///     v1 ChaCha20-Poly1305（32B key），v2/v3 AES-128-GCM（16B key）
///
///   v4/v5/v6-unshaped（AEAD 帧）：
///     [salt 16][AEAD(header 7B)][padding + AEAD(payload)]...
///     header = [4][0][0][paddingLen u16be][payloadLen u16be]
///     AES-128-GCM
///
///   key = Argon2id(PSK, salt, t=3, m=8 KiB, p=1, 32)[:keySize]
///   nonce 是 12 字节小端计数器，每加密一块自增。
///
/// 首帧 payload 是请求头 `[1][cmd][0][hostLen][host][port u16be]`：
/// v2 用 cmd=5（ConnectV2），其余用 cmd=1。服务端首帧首字节 0 表示成功，
/// 非 0 为错误码/消息。
///
/// UDP（CommandUDP）走同一条 TCP 连接的 AEAD 记录：每个记录就是一个
/// 数据报（见文件末尾的 SnellUDPTransport）。v1/v2 没有 UDP 命令，v3+ 才有。
///
/// v1–v3 的 simple-obfs（http / tls）在 SnellObfs 里实现；`obfs-opts.mode=restls`
/// / `jls` 用 Core 的 RestlsStream / JLSStream 取代外层 TLS（与 shadow-tls 同层，
/// 三者互斥；restls/jls 的 UDP 帧仍走同一条 TCP 连接）。v6 shaped 及其它
/// 未实现的变体由 `SnellDialer.supports` 明确拒绝并记录错误，不静默降级。
enum SnellError: LocalizedError {
    case config(String)
    case transport(String)
    case protocolError(String)
    case eof

    var errorDescription: String? {
        switch self {
        case .config(let s): return "snell 配置无效：\(s)"
        case .transport(let s): return "snell 连接失败：\(s)"
        case .protocolError(let s): return "snell 协议错误：\(s)"
        case .eof: return "snell 对端已关闭"
        }
    }
}

struct SnellConfig {
    let server: String
    let port: UInt16
    let psk: [UInt8]
    let version: Int
    /// v1–v3 的 simple-obfs："" / "http" / "tls"
    let obfs: String
    let obfsHost: String

    init(server: String, port: UInt16, psk: [UInt8], version: Int,
         obfs: String = "", obfsHost: String = "bing.com") {
        self.server = server
        self.port = port
        self.psk = psk
        self.version = version
        self.obfs = obfs
        self.obfsHost = obfsHost
    }

    var legacy: Bool { version < 4 }
    var unshaped: Bool { version >= 6 }
    var keyLength: Int { version == 1 ? 32 : 16 }
    var initialPadding: Int { unshaped ? 0 : 0x100 }
}

// MARK: - AEAD 封装

private enum SnellAEAD {
    case aes(SymmetricKey)
    case chacha(SymmetricKey)

    static func make(config: SnellConfig, salt: [UInt8]) throws -> SnellAEAD {
        let keyBytes = try SnellArgon2id.derive(
            password: config.psk, salt: salt,
            iterations: 3, memoryKiB: 8, parallelism: 1, length: 32)
        let key = SymmetricKey(data: Data(keyBytes.prefix(config.keyLength)))
        if config.version == 1 {
            return .chacha(key)
        }
        return .aes(key)
    }

    func seal(_ plaintext: Data, nonce: [UInt8]) throws -> Data {
        var out = Data(capacity: plaintext.count + 16)
        try sealInto(plaintext, nonce: nonce, into: &out)
        return out
    }

    func sealInto<D: DataProtocol>(_ plaintext: D, nonce: [UInt8], into out: inout Data) throws {
        switch self {
        case .aes(let key):
            let box = try AES.GCM.seal(plaintext, using: key,
                                       nonce: try AES.GCM.Nonce(data: nonce))
            out.append(box.ciphertext)
            out.append(box.tag)
        case .chacha(let key):
            let box = try ChaChaPoly.seal(plaintext, using: key,
                                          nonce: try ChaChaPoly.Nonce(data: nonce))
            out.append(box.ciphertext)
            out.append(box.tag)
        }
    }

    func open(_ ciphertext: Data, nonce: [UInt8]) throws -> Data {
        guard ciphertext.count >= 16 else {
            throw SnellError.protocolError("AEAD 块过短")
        }
        let split = ciphertext.endIndex - 16
        let body = ciphertext[ciphertext.startIndex..<split]
        let tag = ciphertext[split..<ciphertext.endIndex]
        switch self {
        case .aes(let key):
            let box = try AES.GCM.SealedBox(
                nonce: try AES.GCM.Nonce(data: nonce),
                ciphertext: body, tag: tag)
            return try AES.GCM.open(box, using: key)
        case .chacha(let key):
            let box = try ChaChaPoly.SealedBox(
                nonce: try ChaChaPoly.Nonce(data: nonce),
                ciphertext: body, tag: tag)
            return try ChaChaPoly.open(box, using: key)
        }
    }
}

private func snellRandomBytes(_ count: Int) -> Data {
    var bytes = [UInt8](repeating: 0, count: count)
    let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
    if status != errSecSuccess {
        // 随机数失败没有安全的替代；用 fatalError 暴露，而不是发可预测的 salt。
        fatalError("SecRandomCopyBytes failed: \(status)")
    }
    return Data(bytes)
}

private func snellSwapPadding(_ padding: inout Data, _ payloadCipher: inout Data) {
    let count = min(padding.count, payloadCipher.count)
    var i = 0
    while i < count {
        let tmp = padding[i]
        padding[i] = payloadCipher[i]
        payloadCipher[i] = tmp
        i += 2
    }
}

// MARK: - simple-obfs（v1–v3 的 http / tls）

/// Snell 底层字节流：ManagedNWConnection 或 ShadowTLSStream 都适配成这个接口。
/// Snell 的 AEAD/帧逻辑只依赖 send/receive/finishSend/cancel，不关心
/// 底层是 TCP 还是 ShadowTLS。
protocol SnellTransport: AnyObject {
    func send(_ data: Data, completion: @escaping (Error?) -> Void)
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void)
    func finishSend()
    func cancel()
}

extension ManagedNWConnection: SnellTransport {
    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        send(content: data, completion: .contentProcessed { completion($0) })
    }
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        receive(minimumIncompleteLength: 1, maximumLength: maximumLength) {
            data, _, complete, error in
            completion(data, complete, error)
        }
    }
    func finishSend() {
        send(content: nil, contentContext: .finalMessage, isComplete: true,
             completion: .contentProcessed { _ in })
    }
    func cancel() {
        close()
    }
}

private final class SnellProxyTransport: SnellTransport {
    private let stream: ProxyStream
    init(_ stream: ProxyStream) { self.stream = stream }
    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        stream.send(data, completion: completion)
    }
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        stream.receive(maximumLength: maximumLength, completion: completion)
    }
    func finishSend() { stream.finishSend() }
    func cancel() { stream.cancel() }
}

/// Snell v1–v3 的混淆层（simple-obfs，与 open-snell 的 components/simple-obfs 对齐）。
///
/// - http：首次写入包成一个 `GET http://host/` 请求（Body 就是首块数据），
///   之后是裸字节；首次读取先吃掉服务端的 HTTP 101 响应头。
/// - tls：首次写入是一个假 ClientHello，首块数据塞在 session ticket 扩展里；
///   之后每块写成 `17 03 03 len` 记录。首次读取跳过服务端 105 字节假
///   ServerHello，之后每条记录去掉 5 字节头。
private final class SnellObfs {
    enum Mode { case http, tls }

    private let conn: SnellTransport
    private let mode: Mode
    private let host: String
    private let port: UInt16
    private var firstWrite = true
    private var firstRead = true
    private var inbound = Data()
    private var inboundOffset = 0
    private var firstResponseHeader = Data()

    init(mode: Mode, host: String, port: UInt16, conn: SnellTransport) {
        self.mode = mode
        self.host = host
        self.port = port
        self.conn = conn
    }

    func write(_ data: Data) throws {
        if firstWrite {
            firstWrite = false
            switch mode {
            case .http: try writeRaw(httpRequest(body: data))
            case .tls: try writeRaw(tlsClientHello(data: data))
            }
            return
        }
        switch mode {
        case .http:
            try writeRaw(data)
        case .tls:
            let chunks = (data.count + 16 * 1024 - 1) / (16 * 1024)
            var out = Data()
            out.reserveCapacity(data.count + chunks * 5)
            var offset = 0
            while offset < data.count {
                let end = min(data.count, offset + 16 * 1024)
                let length = UInt16(end - offset)
                out.append(contentsOf: [0x17, 0x03, 0x03, UInt8(length >> 8), UInt8(length & 0xff)])
                let start = data.startIndex + offset
                out.append(data[start..<(start + (end - offset))])
                offset = end
            }
            try writeRaw(out)
        }
    }

    func read(max: Int) throws -> Data {
        while inboundOffset == inbound.count {
            if firstRead {
                firstRead = false
                try readFirstResponse()
            } else {
                try readNextRecord()
            }
        }
        let avail = inbound.count - inboundOffset
        if inboundOffset == 0 && avail <= max {
            let out = inbound
            inbound = Data()
            return out
        }
        let take = min(max, avail)
        let start = inbound.startIndex + inboundOffset
        let out = Data(inbound[start..<(start + take)])
        inboundOffset += take
        if inboundOffset == inbound.count {
            inbound.removeAll(keepingCapacity: true)
            inboundOffset = 0
        } else if inboundOffset >= 65536 && inboundOffset * 2 >= inbound.count {
            inbound.removeFirst(inboundOffset)
            inboundOffset = 0
        }
        return out
    }

    private func appendInbound(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        if inboundOffset == inbound.count {
            inbound = chunk
            inboundOffset = 0
        } else {
            inbound.append(chunk)
        }
    }

    private func readFirstResponse() throws {
        switch mode {
        case .http:
            while true {
                let chunk = try readRaw(max: 4096)
                firstResponseHeader.append(chunk)
                if let range = firstResponseHeader.range(of: Data("\r\n\r\n".utf8)) {
                    let tail = Data(firstResponseHeader.suffix(from: range.upperBound))
                    firstResponseHeader.removeAll(keepingCapacity: false)
                    appendInbound(tail)
                    return
                }
                if firstResponseHeader.count > 64 * 1024 {
                    throw SnellError.protocolError("obfs http 响应头过长")
                }
            }
        case .tls:
            _ = try readExactlyRaw(105)          // 假 ServerHello
            let length = try readLengthPrefix()
            appendInbound(try readExactlyRaw(length))
        }
    }

    private func readNextRecord() throws {
        switch mode {
        case .http:
            appendInbound(try readRaw(max: 256 * 1024))
        case .tls:
            let header = try readExactlyRaw(3)
            guard header.count == 3, header[header.startIndex] == 0x17,
                  header[header.startIndex + 1] == 0x03 else {
                throw SnellError.protocolError("obfs tls 记录头无效")
            }
            let length = try readLengthPrefix()
            appendInbound(try readExactlyRaw(length))
        }
    }

    private func readLengthPrefix() throws -> Int {
        let data = try readExactlyRaw(2)
        return Int(data[data.startIndex]) << 8 | Int(data[data.startIndex + 1])
    }

    private func httpRequest(body: Data) -> Data {
        let key = snellRandomBytes(16).base64EncodedString()
        var out = Data()
        out.append(contentsOf: "GET / HTTP/1.1\r\n".utf8)
        let hostHeader = port == 80 ? host : "\(host):\(port)"
        out.append(contentsOf: "Host: \(hostHeader)\r\n".utf8)
        out.append(contentsOf: "User-Agent: curl/7.\(Int.random(in: 0...53)).\(Int.random(in: 0...1))\r\n".utf8)
        out.append(contentsOf: "Upgrade: websocket\r\n".utf8)
        out.append(contentsOf: "Connection: Upgrade\r\n".utf8)
        out.append(contentsOf: "Sec-WebSocket-Key: \(key)\r\n".utf8)
        out.append(contentsOf: "Content-Length: \(body.count)\r\n".utf8)
        out.append(contentsOf: "\r\n".utf8)
        out.append(body)
        return out
    }

    /// 与 open-snell 的 makeClientHelloMsg 字节一致（首块数据放在
    /// session ticket 扩展；服务端按固定偏移跳过前面的 ClientHello）。
    private func tlsClientHello(data: Data) -> Data {
        let random = snellRandomBytes(28)
        let sessionID = snellRandomBytes(32)
        let serverName = Array(host.utf8)
        var out = Data()
        out.append(contentsOf: [22, 0x03, 0x01])
        let recordLength = 212 + data.count + serverName.count
        out.append(UInt8((recordLength >> 8) & 0xff))
        out.append(UInt8(recordLength & 0xff))
        out.append(contentsOf: [1, 0])
        let handshakeLength = 208 + data.count + serverName.count
        out.append(UInt8((handshakeLength >> 8) & 0xff))
        out.append(UInt8(handshakeLength & 0xff))
        out.append(contentsOf: [0x03, 0x03])
        var timestamp = UInt32(Date().timeIntervalSince1970).bigEndian
        withUnsafeBytes(of: &timestamp) { out.append(contentsOf: $0) }
        out.append(random)
        out.append(32)
        out.append(sessionID)
        out.append(contentsOf: [0x00, 0x38])
        out.append(contentsOf: [
            0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b,
            0xc0, 0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27,
            0x00, 0x67, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33,
            0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
        ])
        out.append(contentsOf: [0x01, 0x00])
        let extensionsLength = 79 + data.count + serverName.count
        out.append(UInt8((extensionsLength >> 8) & 0xff))
        out.append(UInt8(extensionsLength & 0xff))
        out.append(contentsOf: [0x00, 0x23])
        out.append(UInt8((data.count >> 8) & 0xff))
        out.append(UInt8(data.count & 0xff))
        out.append(data)
        out.append(contentsOf: [0x00, 0x00])
        let sniLength = serverName.count + 5
        out.append(UInt8((sniLength >> 8) & 0xff))
        out.append(UInt8(sniLength & 0xff))
        let listLength = serverName.count + 3
        out.append(UInt8((listLength >> 8) & 0xff))
        out.append(UInt8(listLength & 0xff))
        out.append(0)
        out.append(UInt8((serverName.count >> 8) & 0xff))
        out.append(UInt8(serverName.count & 0xff))
        out.append(contentsOf: serverName)
        out.append(contentsOf: [0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02])
        out.append(contentsOf: [0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08,
                                0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18])
        out.append(contentsOf: [0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e])
        out.append(contentsOf: [
            0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01,
            0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02,
            0x02, 0x03,
        ])
        out.append(contentsOf: [0x00, 0x16, 0x00, 0x00])
        out.append(contentsOf: [0x00, 0x17, 0x00, 0x00])
        return out
    }

    // MARK: 原始收发

    private func writeRaw(_ data: Data) throws {
        guard !data.isEmpty else { return }
        let semaphore = DispatchSemaphore(value: 0)
        let box = SnellBox<Error?>(nil)
        conn.send(data) { error in
            box.value = error
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 30) == .timedOut {
            throw SnellError.transport("obfs 发送超时")
        }
        if let error = box.value {
            throw SnellError.transport(error.localizedDescription)
        }
    }

    private func readRaw(max: Int) throws -> Data {
        let semaphore = DispatchSemaphore(value: 0)
        let box = SnellBox<(Data?, Bool, Error?)>((nil, false, nil))
        conn.receive(maximumLength: max) { data, complete, error in
            box.value = (data, complete, error)
            semaphore.signal()
        }
        semaphore.wait()
        let (data, complete, error) = box.value
        // macOS NWConnection 可能在最后一次回调同时返回末尾数据与 ECONNRESET/complete；
        // 先交付已读到的字节，避免尾部数据被错误覆盖丢弃。
        if let data, !data.isEmpty { return data }
        if let error { throw SnellError.transport(error.localizedDescription) }
        if complete { throw SnellError.eof }
        return Data()
    }

    private func readExactlyRaw(_ count: Int) throws -> Data {
        var out = Data()
        while out.count < count {
            let chunk = try readRaw(max: count - out.count)
            if chunk.isEmpty { continue }
            out.append(chunk)
        }
        return out
    }
}

// MARK: - 连接

/// 一条 Snell TCP 连接：负责请求头、加解密帧和收发缓冲。
/// 对上层暴露 ProxyStream 语义（send/receive/finishSend/cancel）。
final class SnellConnection: @unchecked Sendable {
    private let config: SnellConfig
    private let conn: SnellTransport
    private let connQueue = DispatchQueue(label: "com.alick.flame.snell.conn")
    private let readQueue = DispatchQueue(label: "com.alick.flame.snell.read")
    private let sendQueue = DispatchQueue(label: "com.alick.flame.snell.send")

    private let lock = NSLock()
    private var rx = Data()
    private var rxOffset = 0
    private var rawRx = Data()
    private var rawRxOffset = 0
    private var rawRxEOF = false
    private var eof = false
    private var failure: Error?
    private var pendingRead: ((Data?, Bool, Error?) -> Void)?
    private var pendingMax = 0
    private var failureHandler: ((Error) -> Void)?
    private var closed = false

    private var sendAEAD: SnellAEAD?
    private var recvAEAD: SnellAEAD?
    private var sendNonce = [UInt8](repeating: 0, count: 12)
    private var recvNonce = [UInt8](repeating: 0, count: 12)
    private var saltSent = false
    private var sendSalt = Data()
    private var firstResponse = true
    /// UDP-over-TCP 模式：读循环把每个记录当成一个数据报交给 datagramHandler，
    /// 不拼接成字节流（Snell 的 UDP 帧边界就是一个 AEAD 记录）。
    private let datagramMode: Bool
    private let datagramHandler: ((Data) -> Void)?
    private let obfs: SnellObfs?

    var onFailure: ((Error) -> Void)? {
        get {
            lock.lock(); defer { lock.unlock() }
            return failureHandler
        }
        set {
            lock.lock()
            failureHandler = newValue
            let alreadyFailed = failure
            let deliver = (pendingRead == nil)
            lock.unlock()
            if let alreadyFailed, deliver, let newValue {
                newValue(alreadyFailed)
            }
        }
    }

    private init(config: SnellConfig, conn: SnellTransport, datagramMode: Bool = false,
                 datagramHandler: ((Data) -> Void)? = nil) {
        self.config = config
        self.conn = conn
        self.datagramMode = datagramMode
        self.datagramHandler = datagramHandler
        if config.obfs == "http" {
            self.obfs = SnellObfs(mode: .http, host: config.obfsHost,
                                  port: config.port, conn: conn)
        } else if config.obfs == "tls" {
            self.obfs = SnellObfs(mode: .tls, host: config.obfsHost,
                                  port: config.port, conn: conn)
        } else {
            self.obfs = nil
        }
    }

    static func connect(config: SnellConfig, host: String, port: UInt16,
                        timeout: TimeInterval) throws -> SnellConnection {
        let conn = try openTCP(config: config, timeout: timeout)
        let connection = SnellConnection(config: config, conn: conn)
        do {
            try connection.sendRequest(host: host, port: port)
        } catch {
            connection.cancel()
            throw error
        }
        connection.startReadLoop()
        return connection
    }

#if !SHADOWTLS_DISABLED
    /// 在 ShadowTLS 之上承载 Snell。Snell 的 AEAD/帧逻辑不变，只把底层字节流
    /// 从 NWConnection 换成 ShadowTLSStream。
    static func connectShadowTLS(config: SnellConfig, pluginHost: String,
                                 pluginPassword: String, version: Int,
                                 skipVerify: Bool,
                                 host: String, port: UInt16,
                                 timeout: TimeInterval) throws -> SnellConnection {
        let semaphore = DispatchSemaphore(value: 0)
        let box = SnellBox<(ProxyStream?, Error?)>((nil, nil))
        ShadowTLSStream.connect(
            host: config.server, port: config.port,
            sni: pluginHost, password: pluginPassword,
            version: version, skipVerify: skipVerify,
            queue: DispatchQueue(label: "com.alick.flame.snell.shadowtls"),
            completion: { result in
                switch result {
                case .success(let stream): box.value = (stream, nil)
                case .failure(let error): box.value = (nil, error)
                }
                semaphore.signal()
            })
        if semaphore.wait(timeout: .now() + timeout) == .timedOut {
            throw SnellError.transport("ShadowTLS 连接超时")
        }
        let (stream, error) = box.value
        if let error { throw SnellError.transport("ShadowTLS: \(error.localizedDescription)") }
        guard let stream else { throw SnellError.transport("ShadowTLS 连接失败") }
        let connection = SnellConnection(config: config, conn: SnellProxyTransport(stream))
        try connection.sendRequest(host: host, port: port)
        connection.startReadLoop()
        return connection
    }

#endif

    /// 建立一条 restls / jls 外层流。
    ///
    /// 两个 Stream 都自己开裸 socket 做 TLS 1.3 握手并异步回调；SnellConnection
    /// 的建链是同步的，所以这里用信号量转换（与 connectShadowTLS 同一形态）。
#if RESTLS_JLS_DISABLED
    fileprivate static func openObfsTLSStream(config: SnellConfig, obfsTLS: SnellObfsTLS,
                                  timeout: TimeInterval) throws -> ProxyStream {
        // 该自检构建没有链接 Restls/JLS（与 SHADOWTLS_DISABLED 同理）。
        throw SnellError.config("该自检构建未包含 Restls/JLS")
    }
#else
    fileprivate static func openObfsTLSStream(config: SnellConfig, obfsTLS: SnellObfsTLS,
                                  timeout: TimeInterval) throws -> ProxyStream {
        let semaphore = DispatchSemaphore(value: 0)
        let box = SnellBox<(ProxyStream?, Error?)>((nil, nil))
        let label: String
        switch obfsTLS {
        case .restls(let host, let options, let skipVerify):
            label = "Restls"
            RestlsStream(host: config.server, port: config.port, sni: host,
                         options: options, alpn: [], skipVerify: skipVerify,
                         queue: DispatchQueue(label: "com.alick.flame.snell.restls"),
                         completion: { result in
                switch result {
                case .success(let stream): box.value = (stream, nil)
                case .failure(let error): box.value = (nil, error)
                }
                semaphore.signal()
            })
        case .jls(let host, let username, let password, let alpn):
            label = "JLS"
            JLSStream(host: config.server, port: config.port, sni: host,
                      username: username, password: password,
                      alpn: alpn.isEmpty ? ["h2", "http/1.1"] : alpn,
                      completion: { result in
                switch result {
                case .success(let stream): box.value = (stream, nil)
                case .failure(let error): box.value = (nil, error)
                }
                semaphore.signal()
            })
        }
        if semaphore.wait(timeout: .now() + timeout) == .timedOut {
            throw SnellError.transport("\(label) 连接超时")
        }
        let (stream, error) = box.value
        if let error { throw SnellError.transport("\(label): \(error.localizedDescription)") }
        guard let stream else { throw SnellError.transport("\(label) 连接失败") }
        return stream
    }
#endif

    /// 在已有代理流上建 Snell 会话（dialer-proxy / underlying-proxy 链式拨号）。
    /// 与直连路径的区别只是底层字节流：AEAD/帧/obfs 逻辑完全复用。
    static func connectOver(stream: ProxyStream, config: SnellConfig,
                            host: String, port: UInt16) throws -> SnellConnection {
        let connection = SnellConnection(config: config,
                                         conn: SnellProxyTransport(stream))
        try connection.sendRequest(host: host, port: port)
        connection.startReadLoop()
        return connection
    }

    /// 建立一条 UDP-over-TCP（CommandUDP）会话。服务端先回 ResponseReady（1 字节 0）。
    static func connectUDP(config: SnellConfig, timeout: TimeInterval,
                           onDatagram: @escaping (Data) -> Void,
                           autoStartRead: Bool = true) throws -> SnellConnection {
        try connectUDP(config: config,
                       openTransport: { try openTCP(config: config, timeout: timeout) },
                       onDatagram: onDatagram,
                       autoStartRead: autoStartRead)
    }

    /// 在指定底层字节流上建 UDP-over-TCP 会话：Snell 的 UDP 帧就跑在同一条
    /// TCP 连接里，所以 restls/jls/shadow-tls 这类外层包装对 UDP 同样适用。
    static func connectUDP(config: SnellConfig,
                           openTransport: () throws -> SnellTransport,
                           onDatagram: @escaping (Data) -> Void,
                           autoStartRead: Bool = true) throws -> SnellConnection {
        guard config.version >= 3 else {
            throw SnellError.config("Snell UDP 需要 version >= 3")
        }
        let connection = SnellConnection(config: config, conn: try openTransport(),
                                         datagramMode: true,
                                         datagramHandler: onDatagram)
        try connection.sendUDPRequest()
        if autoStartRead {
            connection.startReadLoop()
        }
        return connection
    }

    func startUDPReadLoop() {
        startReadLoop()
    }

    /// Snell 所有 TCP 拨号共用一条专用启动队列，禁止每次连接新建 DispatchQueue。
    private static let startQueue = DispatchQueue(label: "com.alick.flame.snell.start")

    private static func openTCP(config: SnellConfig, timeout: TimeInterval) throws -> ManagedNWConnection {
        guard let nwPort = NWEndpoint.Port(rawValue: config.port) else {
            throw SnellError.config("端口无效")
        }
        let params = NWParameters.tcp
        if let tcp = params.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options {
            tcp.noDelay = true
        }
        ProxyTransport.applyDefaultPhysicalInterface(to: params, host: config.server)
        let conn = ManagedNWConnection(host: NWEndpoint.Host(config.server),
                                       port: nwPort, using: params)
        try waitReady(conn: conn, timeout: timeout)
        return conn
    }

    private static func waitReady(conn: ManagedNWConnection, timeout: TimeInterval) throws {
        let semaphore = DispatchSemaphore(value: 0)
        let settled = SnellBox(false)
        let startError = SnellBox<Error?>(nil)
        conn.stateUpdateHandler = { [weak conn] state in
            var first = false
            switch state {
            case .ready:
                first = !settled.value
                settled.value = true
            case .failed(let error):
                first = !settled.value
                settled.value = true
                startError.value = error
            case .cancelled:
                first = !settled.value
                settled.value = true
                startError.value = SnellError.transport("连接被取消")
            default:
                break
            }
            if first { semaphore.signal() }
            _ = conn
        }
        conn.start(queue: startQueue)
        if semaphore.wait(timeout: .now() + timeout) == .timedOut {
            conn.close()
            throw SnellError.transport("TCP 连接超时")
        }
        if let error = startError.value {
            conn.close()
            throw SnellError.transport(error.localizedDescription)
        }
    }

    /// 写请求头。salt 与首帧一起发，避免两次系统调用之间被 RST。
    private func sendRequest(host: String, port: UInt16) throws {
        guard host.utf8.count <= 255 else {
            throw SnellError.config("目标域名过长")
        }
        let salt = snellRandomBytes(16)
        let aead = try SnellAEAD.make(config: config, salt: [UInt8](salt))
        sendSalt = salt
        sendAEAD = aead

        var request = Data()
        request.append(1)  // version
        if config.version == 2 {
            request.append(5)  // CommandConnectV2
        } else {
            request.append(1)  // CommandConnect
        }
        request.append(0)  // clientID 长度
        request.append(UInt8(host.utf8.count))
        request.append(contentsOf: host.utf8)
        request.append(UInt8(port >> 8))
        request.append(UInt8(port & 0xff))

        let frame: Data
        if config.legacy {
            if config.version == 1 || config.version == 2 || config.version == 3 {
                // legacyConn 的 salt 是单独写出的，第一块是请求头。
                var bytes = Data()
                bytes.append(salt)
                bytes.append(try legacySealed(request))
                frame = bytes
            } else {
                frame = Data()
            }
        } else {
            let padding = config.initialPadding > 0
                ? config.initialPadding + Int(salt.first ?? 0) : 0
            frame = try v4Frame(payload: request, padding: padding, includeSalt: true)
        }
        try sendRaw(frame)
        saltSent = true
    }

    /// UDP 会话的请求头：version=1 / cmd=UDP(6) / clientID 长度 0。
    private func sendUDPRequest() throws {
        let salt = snellRandomBytes(16)
        let aead = try SnellAEAD.make(config: config, salt: [UInt8](salt))
        sendSalt = salt
        sendAEAD = aead
        let request = Data([1, 6, 0])
        let frame: Data
        if config.legacy {
            frame = salt + (try legacySealed(request))
        } else {
            let padding = config.initialPadding > 0
                ? config.initialPadding + Int(salt.first ?? 0) : 0
            frame = try v4Frame(payload: request, padding: padding, includeSalt: true)
        }
        try sendRaw(frame)
        saltSent = true
    }

    /// 发一个 UDP 数据报（一个 AEAD 记录）。载荷上限由 0x3fff 的单帧限制决定。
    func sendDatagram(_ payload: Data, completion: @escaping (Error?) -> Void) {
        sendQueue.async { [self] in
            do {
                guard !closed else { throw SnellError.eof }
                guard payload.count <= 0x3fff else {
                    throw SnellError.protocolError("Snell UDP 载荷超过单帧上限")
                }
                let frame: Data
                if config.legacy {
                    frame = try legacySealed(payload)
                } else {
                    frame = try v4Frame(payload: payload, padding: 0, includeSalt: false)
                }
                try sendRaw(frame)
                completion(nil)
            } catch {
                completion(error)
            }
        }
    }

    // MARK: 发送

    private func sendRaw(_ data: Data) throws {
        guard !data.isEmpty else { return }
        if let obfs {
            try obfs.write(data)
            return
        }
        let semaphore = DispatchSemaphore(value: 0)
        let box = SnellBox<Error?>(nil)
        conn.send(data) { error in
            box.value = error
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 30) == .timedOut {
            throw SnellError.transport("发送超时")
        }
        if let error = box.value { throw SnellError.transport(error.localizedDescription) }
    }

    private func v4Frame(payload: Data, padding: Int, includeSalt: Bool) throws -> Data {
        guard let aead = sendAEAD else { throw SnellError.transport("尚未初始化发送密钥") }
        if padding == 0 && !includeSalt {
            var body = Data(capacity: 23 + (payload.isEmpty ? 0 : payload.count + 16))
            try appendV4FrameUnpadded(payload: payload, aead: aead, into: &body)
            return body
        }
        var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            4, 0, 0,
            UInt8((padding >> 8) & 0xff), UInt8(padding & 0xff),
            UInt8((payload.count >> 8) & 0xff), UInt8(payload.count & 0xff)
        )
        let headerCipher: Data = try withUnsafeBytes(of: &hdr) { raw in
            var tmp = Data(capacity: 23)
            try aead.sealInto(raw, nonce: sendNonce, into: &tmp)
            return tmp
        }
        snellIncrementNonce(&sendNonce)

        var payloadCipher = Data()
        if !payload.isEmpty {
            payloadCipher = try aead.seal(payload, nonce: sendNonce)
            snellIncrementNonce(&sendNonce)
        }

        var body = Data(capacity: (includeSalt ? sendSalt.count : 0) + headerCipher.count + padding + payloadCipher.count)
        if includeSalt {
            body.append(sendSalt)
        }
        body.append(headerCipher)
        if padding > 0 {
            var pad = snellRandomBytes(padding)
            snellSwapPadding(&pad, &payloadCipher)
            body.append(pad)
        }
        body.append(payloadCipher)
        return body
    }

    /// 无 padding 数据帧快路径：栈上 7B 帧头 + 直接写入目标缓冲，零中间 Data 拷贝。
    private func appendV4FrameUnpadded(payload: Data, aead: SnellAEAD, into out: inout Data) throws {
        var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            4, 0, 0, 0, 0,
            UInt8((payload.count >> 8) & 0xff), UInt8(payload.count & 0xff)
        )
        try withUnsafeBytes(of: &hdr) { raw in
            try aead.sealInto(raw, nonce: sendNonce, into: &out)
        }
        snellIncrementNonce(&sendNonce)
        if !payload.isEmpty {
            try aead.sealInto(payload, nonce: sendNonce, into: &out)
            snellIncrementNonce(&sendNonce)
        }
    }

    private func legacySealed(_ payload: Data) throws -> Data {
        guard !payload.isEmpty else { return Data() }
        guard let aead = sendAEAD else { throw SnellError.transport("尚未初始化发送密钥") }
        let chunks = (payload.count + 0x3fff - 1) / 0x3fff
        var out = Data(capacity: payload.count + chunks * 34)
        var offset = 0
        while offset < payload.count {
            let take = min(payload.count - offset, 0x3fff)
            var len2: (UInt8, UInt8) = (UInt8((take >> 8) & 0xff), UInt8(take & 0xff))
            try withUnsafeBytes(of: &len2) { raw in
                try aead.sealInto(raw, nonce: sendNonce, into: &out)
            }
            snellIncrementNonce(&sendNonce)
            let start = payload.startIndex + offset
            let slice = payload[start..<(start + take)]
            try aead.sealInto(slice, nonce: sendNonce, into: &out)
            snellIncrementNonce(&sendNonce)
            offset += take
        }
        return out
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        let payload = data
        guard !payload.isEmpty else { completion(nil); return }
        sendQueue.async { [self] in
            do {
                guard !closed else { throw SnellError.eof }
                if config.legacy {
                    try sendRaw(legacySealed(payload))
                } else {
                    guard let aead = sendAEAD else { throw SnellError.transport("尚未初始化发送密钥") }
                    var offset = 0
                    let chunkLimit = config.unshaped ? 0xffff : 0x3fff
                    let frames = (payload.count + chunkLimit - 1) / chunkLimit
                    var out = Data(capacity: payload.count + frames * 39)
                    while offset < payload.count {
                        let take = min(payload.count - offset, chunkLimit)
                        let start = payload.startIndex + offset
                        let slice = payload[start..<(start + take)]
                        try appendV4FrameUnpadded(payload: slice, aead: aead, into: &out)
                        offset += take
                    }
                    try sendRaw(out)
                }
                completion(nil)
            } catch {
                completion(error)
            }
        }
    }

    func finishSend() {
        sendQueue.async { [self] in
            guard !closed else { return }
            do {
                // 仅对已协商 CommandConnectV2（version == 2，reuse）的连接发送 zero chunk；
                // 普通 CommandConnect(1) 连接只做底层半关闭（C-2）。
                if config.version == 2 {
                    guard let aead = sendAEAD else { return }
                    var out = Data()
                    let zero = [UInt8](repeating: 0, count: 2)
                    out.append(try aead.seal(Data(zero), nonce: sendNonce))
                    snellIncrementNonce(&sendNonce)
                    try sendRaw(out)
                }
                conn.finishSend()
            } catch {
                fail(error)
            }
        }
    }

    // MARK: 接收

    private func startReadLoop() {
        readQueue.async { [weak self] in
            guard let self else { return }
            do {
                if self.config.legacy {
                    try self.readLegacyLoop()
                } else {
                    try self.readV4Loop()
                }
                self.markEOF()
            } catch SnellError.eof {
                self.markEOF()
            } catch {
                self.fail(error)
            }
        }
    }

    private func fillRawRx(atLeast count: Int) throws {
        while rawRx.count - rawRxOffset < count {
            if rawRxEOF { throw SnellError.eof }
            let need = count - (rawRx.count - rawRxOffset)
            let semaphore = DispatchSemaphore(value: 0)
            let box = SnellBox<(Data?, Bool, Error?)>((nil, false, nil))
            conn.receive(maximumLength: max(256 * 1024, need)) { data, complete, error in
                box.value = (data, complete, error)
                semaphore.signal()
            }
            semaphore.wait()
            let (data, complete, error) = box.value
            if let data, !data.isEmpty {
                if rawRxOffset == rawRx.count {
                    rawRx = data
                    rawRxOffset = 0
                } else {
                    rawRx.append(data)
                }
            }
            if complete {
                rawRxEOF = true
            }
            if let error {
                if rawRx.count - rawRxOffset >= count { break }
                throw SnellError.transport(error.localizedDescription)
            }
            if rawRxEOF && rawRx.count - rawRxOffset < count {
                throw SnellError.eof
            }
        }
    }

    private func advanceRawRx(_ count: Int) {
        rawRxOffset += count
        if rawRxOffset == rawRx.count {
            rawRx = Data()
            rawRxOffset = 0
        } else if rawRxOffset >= 65536 && rawRxOffset * 2 >= rawRx.count {
            rawRx.removeFirst(rawRxOffset)
            rawRxOffset = 0
        }
    }

    /// 零拷贝消费 `count` 字节原始密文并交由闭包即时解密（obfs 模式回退到 receiveExactly）。
    private func withRawSlice<T>(_ count: Int, _ body: (Data) throws -> T) throws -> T {
        if obfs != nil {
            return try body(try receiveExactly(count))
        }
        try fillRawRx(atLeast: count)
        let start = rawRx.startIndex + rawRxOffset
        let slice = rawRx[start..<(start + count)]
        let value = try body(slice)
        advanceRawRx(count)
        return value
    }

    private func receiveExactly(_ count: Int) throws -> Data {
        if let obfs {
            var out = Data(capacity: count)
            while out.count < count {
                let chunk = try obfs.read(max: count - out.count)
                if chunk.isEmpty { throw SnellError.eof }
                out.append(chunk)
            }
            return out
        }
        try fillRawRx(atLeast: count)
        let start = rawRx.startIndex + rawRxOffset
        let result = Data(rawRx[start..<(start + count)])
        advanceRawRx(count)
        return result
    }

    private func readV4Loop() throws {
        let salt = try receiveExactly(16)
        let aead = try SnellAEAD.make(config: config, salt: [UInt8](salt))
        recvAEAD = aead
        while true {
            let header = try withRawSlice(23) { slice in
                try aead.open(slice, nonce: recvNonce)
            }
            snellIncrementNonce(&recvNonce)
            guard header.count == 7, header[header.startIndex] == 4 else {
                throw SnellError.protocolError("v4 帧头无效")
            }
            let padding = Int(header[header.startIndex + 3]) << 8
                | Int(header[header.startIndex + 4])
            let length = Int(header[header.startIndex + 5]) << 8
                | Int(header[header.startIndex + 6])
            if length == 0 {
                if padding != 0 {
                    throw SnellError.protocolError("零长度帧带 padding")
                }
                return
            }
            // v4/v5 的载荷上限是 0x3fff；v6 unshaped 的同一字段放宽到
            // 0xffff（mihomo 的 v6MaxPayload），且不允许 padding。
            let maxLength = config.unshaped ? 0xffff : 0x3fff
            guard padding <= maxLength, length <= maxLength else {
                throw SnellError.protocolError("v4 帧过大")
            }
            if config.unshaped && padding != 0 {
                throw SnellError.protocolError("v6 unshaped 帧不允许 padding")
            }
            let payload: Data
            if padding == 0 {
                payload = try withRawSlice(length + 16) { slice in
                    try aead.open(slice, nonce: recvNonce)
                }
            } else {
                let rest = try receiveExactly(padding + length + 16)
                var pad = Data(rest.prefix(padding))
                var payloadCipher = Data(rest.dropFirst(padding))
                snellSwapPadding(&pad, &payloadCipher)
                payload = try aead.open(payloadCipher, nonce: recvNonce)
            }
            snellIncrementNonce(&recvNonce)
            if datagramMode {
                deliverDatagram(payload)
            } else {
                try deliverIncoming(payload)
            }
        }
    }

    private func readLegacyLoop() throws {
        let salt = try receiveExactly(16)
        let aead = try SnellAEAD.make(config: config, salt: [UInt8](salt))
        recvAEAD = aead
        while true {
            let lengthPlain = try withRawSlice(18) { slice in
                try aead.open(slice, nonce: recvNonce)
            }
            snellIncrementNonce(&recvNonce)
            guard lengthPlain.count == 2 else {
                throw SnellError.protocolError("长度块无效")
            }
            let length = Int(lengthPlain[lengthPlain.startIndex]) << 8
                | Int(lengthPlain[lengthPlain.startIndex + 1])
            if length == 0 { return }
            guard length <= 0x3fff else {
                throw SnellError.protocolError("legacy 帧过大")
            }
            let payload = try withRawSlice(length + 16) { slice in
                try aead.open(slice, nonce: recvNonce)
            }
            snellIncrementNonce(&recvNonce)
            if datagramMode {
                deliverDatagram(payload)
            } else {
                try deliverIncoming(payload)
            }
        }
    }

    /// UDP 模式下每个记录就是服务端的一帧（含 ResponseReady）。
    private func deliverDatagram(_ payload: Data) {
        datagramHandler?(payload)
    }

    /// 首帧首字节是服务端的命令（0=成功），从数据里去掉。
    private func deliverIncoming(_ payload: Data) throws {
        var body = payload
        if firstResponse {
            firstResponse = false
            guard let command = body.first, command == 0 else {
                // 首帧非 0：服务端错误帧是 [CommandError=2][code][len][message]
                // （transport/snell/snell.go 的 CommandError）。把 code 与原因
                // 都带出来，否则只剩「服务端返回错误 (code=2)」没法排障。
                let bytes = [UInt8](body)
                if bytes.count >= 3, bytes[0] == 2 {
                    let code = bytes[1]
                    let length = Int(bytes[2])
                    let message = bytes.count >= 3 + length
                        ? String(decoding: bytes[3..<(3 + length)], as: UTF8.self)
                        : ""
                    throw SnellError.protocolError(
                        "服务端返回错误 (code=\(code)"
                        + "\(message.isEmpty ? "" : "，\(message)"))")
                }
                throw SnellError.protocolError(
                    "服务端返回错误 (code=\(bytes.first ?? 0xff))")
            }
            body = Data(body.dropFirst())
        }
        if body.isEmpty { return }
        lock.lock()
        if rxOffset == rx.count {
            rx = body
            rxOffset = 0
        } else {
            rx.append(body)
        }
        takePendingReadLocked()
        lock.unlock()
    }

    // MARK: 读缓冲 / 失败

    private func consumeRxLocked(maximumLength: Int) -> (Data, Bool) {
        let avail = rx.count - rxOffset
        let take = min(maximumLength, avail)
        if rxOffset == 0 && take == rx.count {
            let whole = rx
            rx = Data()
            return (whole, eof)
        }
        let start = rx.startIndex + rxOffset
        let data = Data(rx[start..<(start + take)])
        rxOffset += take
        if rxOffset == rx.count {
            rx = Data()
            rxOffset = 0
        } else if rxOffset >= 65536 && rxOffset * 2 >= rx.count {
            rx.removeFirst(rxOffset)
            rxOffset = 0
        }
        return (data, rx.count == rxOffset && eof)
    }

    private func takePendingReadLocked() {
        guard let completion = pendingRead else { return }
        let maximum = pendingMax
        pendingRead = nil
        pendingMax = 0
        if rx.count == rxOffset {
            let done = eof
            let err = failure
            lock.unlock()
            completion(nil, done, err)
            lock.lock()
            return
        }
        let (data, finished) = consumeRxLocked(maximumLength: maximum)
        lock.unlock()
        completion(data, finished, nil)
        lock.lock()
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if rx.count > rxOffset {
            let (data, finished) = consumeRxLocked(maximumLength: maximumLength)
            lock.unlock()
            completion(data, finished, nil)
            return
        }
        if let failure {
            lock.unlock()
            completion(nil, true, failure)
            return
        }
        if eof {
            lock.unlock()
            completion(nil, true, nil)
            return
        }
        guard pendingRead == nil else {
            lock.unlock()
            completion(nil, true, SnellError.protocolError("另一个 receive 还在途"))
            return
        }
        pendingRead = completion
        pendingMax = maximumLength
        lock.unlock()
    }

    private func markEOF() {
        lock.lock()
        eof = true
        takePendingReadLocked()
        lock.unlock()
    }

    private func fail(_ error: Error) {
        lock.lock()
        if failure != nil {
            lock.unlock()
            return
        }
        failure = error
        eof = true
        let hadPending = pendingRead != nil
        takePendingReadLocked()
        let handler = failureHandler
        lock.unlock()
        if !hadPending, let handler {
            handler(error)
        }
        conn.cancel()
    }

    func cancel() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        let handler = failureHandler
        failureHandler = nil
        let hadPending = pendingRead != nil
        failure = SnellError.eof
        eof = true
        takePendingReadLocked()
        lock.unlock()
        _ = handler
        _ = hadPending
        conn.cancel()
    }
}

/// 与 `OnceFlag` 同类的单值盒子，避免捕获 var 的并发警告。
final class SnellBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: T
    init(_ value: T) { storage = value }
    var value: T {
        get { lock.lock(); defer { lock.unlock() }; return storage }
        set { lock.lock(); storage = newValue; lock.unlock() }
    }
}

// MARK: - UDP-over-TCP（CommandUDP）

/// Snell 的 UDP 帧格式（与 icpz/open-snell 的 handleUDPRequest 对齐）：
///
///     请求：[0x01][hlen][host][port][payload]（hlen=0 时后跟 0x04/0x06 + IP）
///     响应：[0x04|0x06][IP][port][payload]（只回 IP，域名响应服务端不生成）
///
/// 地址格式是 Snell 自己的一套，不是 SOCKS5。
enum SnellUDPFrame {
    static func encode(host: String, port: UInt16, payload: Data) -> Data? {
        var v4 = in_addr()
        var v6 = in6_addr()
        var out: Data
        if inet_pton(AF_INET, host, &v4) == 1 {
            let total = 9 + payload.count
            guard total <= 0x3fff else { return nil }
            out = Data(capacity: total)
            out.append(0x01)
            out.append(0x00)
            out.append(0x04)
            withUnsafeBytes(of: &v4) { out.append(contentsOf: $0) }
        } else if inet_pton(AF_INET6, host, &v6) == 1 {
            let total = 21 + payload.count
            guard total <= 0x3fff else { return nil }
            out = Data(capacity: total)
            out.append(0x01)
            out.append(0x00)
            out.append(0x06)
            withUnsafeBytes(of: &v6) { out.append(contentsOf: $0) }
        } else {
            let hostUTF8 = host.utf8
            let hostLen = hostUTF8.count
            guard hostLen > 0, hostLen <= 255 else { return nil }
            let total = 4 + hostLen + payload.count
            guard total <= 0x3fff else { return nil }
            out = Data(capacity: total)
            out.append(0x01)
            out.append(UInt8(hostLen))
            out.append(contentsOf: hostUTF8)
        }
        out.append(UInt8(port >> 8))
        out.append(UInt8(port & 0xff))
        out.append(payload)
        return out
    }

    static func decode(_ frame: Data) -> (payload: Data, address: String)? {
        guard frame.count >= 3 else { return nil }
        let b = frame.startIndex
        let first = frame[b]
        let offset: Int
        let address: String
        switch first {
        case 4:
            guard frame.count >= 1 + 4 + 2 else { return nil }
            let port = UInt16(frame[b + 5]) << 8 | UInt16(frame[b + 6])
            address = "\(frame[b + 1]).\(frame[b + 2]).\(frame[b + 3]).\(frame[b + 4]):\(port)"
            offset = 7
        case 6:
            guard frame.count >= 1 + 16 + 2 else { return nil }
            var addr = in6_addr()
            frame.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                _ = withUnsafeMutableBytes(of: &addr) { dst in
                    memcpy(dst.baseAddress!, base.advanced(by: 1), 16)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return nil
            }
            let host = String(cString: buf)
            let port = UInt16(frame[b + 17]) << 8 | UInt16(frame[b + 18])
            address = "[\(host)]:\(port)"
            offset = 19
        default:
            return nil
        }
        return (Data(frame[(b + offset)...]), address)
    }
}

/// 把一条 Snell UDP-over-TCP（CommandUDP）会话包装成 UDPFlowTransport。
final class SnellUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private static let maxQueuedReplies = 1024

    private let connection: SnellConnection
    private let lock = NSCondition()
    private var replies: [(payload: Data, address: String)] = []
    private var repliesHead = 0
    private var readyReceived = false
    private var readyOK = false
    private var failure: Error?
    private var closed = false

    private init(connection: SnellConnection) {
        self.connection = connection
        connection.onFailure = { [weak self] error in self?.fail(error) }
    }

    static func make(config: SnellConfig, timeout: TimeInterval) -> SnellUDPTransport? {
        install(timeout: timeout) { handler in
            try SnellConnection.connectUDP(config: config, timeout: timeout,
                                           onDatagram: handler,
                                           autoStartRead: false)
        }
    }

    /// 外层包装（restls/jls）上的 UDP-over-TCP 会话。
    static func make(config: SnellConfig, timeout: TimeInterval,
                     openTransport: @escaping () throws -> SnellTransport) -> SnellUDPTransport? {
        install(timeout: timeout) { handler in
            try SnellConnection.connectUDP(config: config,
                                           openTransport: openTransport,
                                           onDatagram: handler,
                                           autoStartRead: false)
        }
    }

    private static func install(
        timeout: TimeInterval,
        connect: (@escaping (Data) -> Void) throws -> SnellConnection
    ) -> SnellUDPTransport? {
        let box = TransportBox()
        do {
            let connection = try connect { frame in
                box.transport?.handle(frame)
            }
            let transport = SnellUDPTransport(connection: connection)
            box.transport = transport
            // 先绑定 box.transport 与 onFailure，再启动读循环，消除首帧到达竞态。
            connection.startUDPReadLoop()
            guard transport.waitReady(timeout: timeout) else {
                transport.close()
                return nil
            }
            return transport
        } catch {
            SnellLog.log("snell UDP 会话失败：\(error)")
            return nil
        }
    }

    private func waitReady(timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(max(timeout, 1))
        lock.lock()
        while !readyReceived && failure == nil && !closed {
            if !lock.wait(until: deadline) {
                lock.unlock()
                SnellLog.log("snell UDP 等待 ResponseReady 超时")
                return false
            }
        }
        let ok = readyOK && failure == nil && !closed
        lock.unlock()
        return ok
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if isClosed { return nil }
        guard let frame = SnellUDPFrame.encode(host: host, port: port, payload: payload) else {
            return DialerError.badConfig("snell UDP 目标地址或载荷过大")
        }
        let semaphore = DispatchSemaphore(value: 0)
        let result = SnellBox<Error?>(nil)
        connection.sendDatagram(frame) { error in
            result.value = error
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 10) == .timedOut {
            return DialerError.transport("snell UDP 发送超时")
        }
        return result.value
    }

    func receive() -> (payload: Data, address: String)? {
        lock.lock()
        while repliesHead == replies.count && failure == nil && !closed {
            lock.wait()
        }
        if repliesHead == replies.count {
            lock.unlock()
            return nil
        }
        let reply = replies[repliesHead]
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        lock.unlock()
        return reply
    }

    func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        lock.broadcast()
        lock.unlock()
        connection.cancel()
    }

    private func enqueueReplyLocked(_ reply: (payload: Data, address: String)) {
        if replies.count - repliesHead >= Self.maxQueuedReplies {
            repliesHead += 1
        }
        replies.append(reply)
        if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
    }

    private func handle(_ frame: Data) {
        lock.lock()
        if !readyReceived {
            readyReceived = true
            guard let first = frame.first, first == 0x00 else {
                let bytes = [UInt8](frame)
                let error: Error
                if bytes.count >= 3, bytes[0] == 2 {
                    let code = bytes[1]
                    let len = Int(bytes[2])
                    let msg = bytes.count >= 3 + len
                        ? String(decoding: bytes[3..<(3 + len)], as: UTF8.self)
                        : ""
                    error = SnellError.protocolError(
                        "snell UDP 服务端返回错误 (code=\(code)\(msg.isEmpty ? "" : "，\(msg)"))")
                } else {
                    error = SnellError.protocolError(
                        "snell UDP 首帧非 ResponseReady (code=\(bytes.first ?? 0xff))")
                }
                failure = error
                lock.broadcast()
                lock.unlock()
                SnellLog.log("\(error)")
                close()
                return
            }
            readyOK = true
            if frame.count > 1, let reply = SnellUDPFrame.decode(frame.dropFirst()) {
                enqueueReplyLocked(reply)
            }
            lock.broadcast()
            lock.unlock()
            return
        }
        lock.unlock()
        guard let reply = SnellUDPFrame.decode(frame) else { return }
        lock.lock()
        enqueueReplyLocked(reply)
        lock.signal()
        lock.unlock()
    }

    private func fail(_ error: Error) {
        lock.lock()
        failure = error
        closed = true
        lock.broadcast()
        lock.unlock()
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private final class TransportBox: @unchecked Sendable {
        weak var transport: SnellUDPTransport?
    }
}

// MARK: - Dialer / ProxyStream

/// snell `obfs-opts.mode=restls/jls` 的外层 TLS 替代（mihomo snell outbound
/// 与 ss outbound 用同一套 restlsOption/jlsOption，字段都写在 obfs-opts 里）。
///
/// 两者都自己开裸 socket 做 TLS 1.3 握手，所以和 shadow-tls 一样是「外层传输」：
/// 与 simple-obfs（http/tls）、shadow-tls 互斥，且不能叠在链式流上。
#if RESTLS_JLS_DISABLED
/// 独立自检构建不链接 Restls/JLS（与 SHADOWTLS_DISABLED 同理）：占位类型，
/// 解析阶段直接拒绝 restls/jls 配置，相关代码在编译期消失。
enum SnellObfsTLS {
    case disabled
}
#else
enum SnellObfsTLS {
    case restls(host: String, options: RestlsClientOptions, skipVerify: Bool)
    case jls(host: String, username: String, password: String, alpn: [String])
}
#endif

final class SnellDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["snell"] }

    private struct ShadowTLSConfig {
        let host: String
        let password: String
        let version: Int
        let skipVerify: Bool
    }

    private let config: SnellConfig?
    private let shadowTLS: ShadowTLSConfig?
    /// `obfs-opts.mode=restls/jls`（nil = 直连 / simple-obfs / shadow-tls）。
    private let obfsTLS: SnellObfsTLS?
    private let configError: String?

    /// `obfs-opts.mode` + 平铺 `obfs` 字段的解析。
    ///
    /// snell 的 simple-obfs 与 restls/jls 共用 `obfs-opts`：mihomo 的
    /// `obfs-opts.mode` 取 http/tls/shadow-tls/restls/jls。本实现把
    /// shadow-tls 放在 `shadow-tls-opts`（与其它协议的修饰器一致），
    /// restls/jls 的参数就在 obfs-opts 里（host/password/version-hint 或
    /// host/username/password/alpn），与 mihomo docs 的 snell-restls /
    /// snell-jls 示例一致。
    private static func parseObfs(
        config: [String: String], maps: [String: [String: String]]
    ) -> (obfs: String, tls: SnellObfsTLS?, error: String?) {
        let opts = maps["obfs-opts"] ?? [:]
        let mode = (opts["mode"] ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        let flat = (config["obfs"] ?? "").trimmingCharacters(in: .whitespaces).lowercased()

        // 旧写法（`shadow-tls-opts` / `restls-opts` / `jls-opts`）里的 restls/jls
        // 不是 mihomo snell 字段；明确拒绝而不是静默当普通 snell 连。
        for key in ["restls-opts", "jls-opts"] where !(maps[key] ?? [:]).isEmpty {
            return ("", nil, "snell 的 \(key) 不支持；Restls/JLS 请用 obfs-opts.mode="
                + "\(key == "restls-opts" ? "restls" : "jls")（mihomo 语义）")
        }

        guard mode == "restls" || mode == "jls" else {
            if flat == "restls" || flat == "jls" {
                return ("", nil, "snell 的 \(flat) 只能写在 obfs-opts.mode"
                    + "（平铺 obfs 字段没有 host/password 等参数）")
            }
            if mode == "shadow-tls" {
                // 兼容 mihomo 标准 `obfs-opts: { mode: shadow-tls, host, password, version }`；
                // 若同时填写了 shadow-tls-opts 则视为冲突。
                if !(maps["shadow-tls-opts"] ?? [:]).isEmpty {
                    return ("", nil, "snell obfs-opts.mode=shadow-tls 与 shadow-tls-opts 不能同时配置")
                }
                return ("", nil, nil)
            }
            var obfs = flat.isEmpty ? mode : flat
            if obfs == "none" || obfs == "off" { obfs = "" }
            guard ["", "http", "tls"].contains(obfs) else {
                return ("", nil, "snell 原生不支持 obfs=\(obfs)")
            }
            return (obfs, nil, nil)
        }

#if RESTLS_JLS_DISABLED
        return ("", nil, "snell \(mode)：该自检构建未包含 Restls/JLS，请用完整 SDPNE target")
#else
        if !flat.isEmpty, flat != mode {
            return ("", nil, "snell obfs=\(flat) 与 obfs-opts.mode=\(mode) 冲突")
        }
        if !(maps["shadow-tls-opts"] ?? [:]).isEmpty {
            return ("", nil, "snell \(mode) 与 shadow-tls 互斥（都取代外层 TLS）")
        }
        // client-fingerprint 是 mihomo 给 utls 的指纹；本实现的 ClientHello 是
        // 固定的 Chrome 形态，配了指纹也产生不了对应流量，必须拒绝。
        if !(config["client-fingerprint"] ?? "").isEmpty {
            return ("", nil, "snell \(mode) 的 client-fingerprint 尚未实现")
        }
        let host = (opts["host"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !host.isEmpty else {
            return ("", nil, "snell \(mode) 需要 obfs-opts.host（伪装站点的 SNI）")
        }
        if mode == "restls" {
            let allowed: Set<String> = ["mode", "host", "password", "version-hint",
                                        "restls-script", "skip-cert-verify"]
            if let unknown = opts.keys.first(where: { !allowed.contains($0) }) {
                return ("", nil, "snell restls obfs-opts 不支持字段「\(unknown)」"
                    + "（支持 \(allowed.sorted().joined(separator: "/"))）")
            }
            // 把 obfs-opts 当作 restls-opts 交给 Core：version-hint / password /
            // restls-script 的校验与默认脚本都在那里。
            let parsed = RestlsClientOptions.parse(
                config: config, maps: ["restls-opts": opts])
            if let error = parsed.error {
                return ("", nil, "snell restls：\(error)")
            }
            guard let options = parsed.options else {
                return ("", nil, "snell restls 需要 obfs-opts.password 与 version-hint=tls13")
            }
            return ("", .restls(host: host, options: options,
                                skipVerify: opts.bool("skip-cert-verify")), nil)
        }
        let allowed: Set<String> = ["mode", "host", "username", "password", "alpn"]
        if let unknown = opts.keys.first(where: { !allowed.contains($0) }) {
            return ("", nil, "snell jls obfs-opts 不支持字段「\(unknown)」"
                + "（支持 \(allowed.sorted().joined(separator: "/"))）")
        }
        let parsed = JLSClientOptions.parse(
            config: config,
            maps: ["jls-opts": ["username": opts["username"] ?? "",
                                "password": opts["password"] ?? ""]])
        if let error = parsed.error {
            return ("", nil, "snell jls：\(error)")
        }
        guard let credentials = parsed.options else {
            return ("", nil, "snell jls 需要 obfs-opts.username 与 password")
        }
        let alpn = (opts["alpn"] ?? "").split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        return ("", .jls(host: host, username: credentials.username,
                         password: credentials.password, alpn: alpn), nil)
#endif
    }

    /// shadow-tls-opts 校验；返回错误说明，nil 表示可用。
    ///
    /// `obfsTLS` 非 nil 表示配了 restls/jls（与 shadow-tls 互斥，parseObfs 已
    /// 拒绝叠加）；`obfs` 是 simple-obfs（http/tls）。
    private static func effectiveShadowTLSOpts(maps: [String: [String: String]]) -> [String: String] {
        let obfsOpts = maps["obfs-opts"] ?? [:]
        if (obfsOpts["mode"] ?? "").trimmingCharacters(in: .whitespaces).lowercased() == "shadow-tls" {
            return obfsOpts
        }
        return maps["shadow-tls-opts"] ?? [:]
    }

    private static func shadowTLSError(config: [String: String],
                                       maps: [String: [String: String]],
                                       obfs: String,
                                       obfsTLS: SnellObfsTLS?) -> String? {
        let opts = effectiveShadowTLSOpts(maps: maps)
        guard !opts.isEmpty else { return nil }
        if obfsTLS != nil {
            return "snell restls/jls 与 shadow-tls 互斥（都取代外层 TLS）"
        }
        if !obfs.isEmpty { return "snell shadow-tls 不能与 simple-obfs 叠加" }
        let versionText = (opts["version"] ?? "2").trimmingCharacters(in: .whitespaces)
        guard let version = Int(versionText), (1...3).contains(version) else {
            return "snell shadow-tls version=\(versionText.isEmpty ? "?" : versionText)（只支持 v1/v2/v3）"
        }
        let host = (opts["host"] ?? opts["sni"] ?? "").trimmingCharacters(in: .whitespaces)
        let password = opts["password"] ?? ""
        guard !host.isEmpty, (version == 1 || !password.isEmpty) else {
            return version == 1
                ? "snell shadow-tls 需要 host"
                : "snell shadow-tls v\(version) 需要 host 与 password"
        }
        // skip=false 时 ShadowTLS plain TLS 会校验证书链 + SNI 主机名。
        return nil
    }

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
        let psk = config["psk"] ?? config["password"] ?? ""
        let version = Int(config["version"] ?? "") ?? 1
        let mode = (config["mode"] ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        let obfsOptions = maps["obfs-opts"] ?? [:]
        let parsedObfs = Self.parseObfs(config: config, maps: maps)
        let obfs = parsedObfs.obfs
        let obfsTLS = parsedObfs.tls
        var obfsHost = (config["obfs-host"] ?? obfsOptions["host"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if obfsHost.isEmpty { obfsHost = "bing.com" }

        let shadowOpts = Self.effectiveShadowTLSOpts(maps: maps)
        let shadowError = Self.shadowTLSError(config: config, maps: maps,
                                              obfs: obfs, obfsTLS: obfsTLS)
        let shadow: ShadowTLSConfig? = {
            guard shadowError == nil, !shadowOpts.isEmpty else { return nil }
            let host = (shadowOpts["host"] ?? shadowOpts["sni"] ?? "")
                .trimmingCharacters(in: .whitespaces)
            let password = shadowOpts["password"] ?? ""
            let version = Int((shadowOpts["version"] ?? "2")
                .trimmingCharacters(in: .whitespaces)) ?? 2
            return ShadowTLSConfig(host: host, password: password, version: version,
                                   skipVerify: shadowOpts.bool("skip-cert-verify"))
        }()

        var error: String?
        if let smuxErr = UnsupportedSmux.error(maps: maps, protocolName: "snell") {
            error = smuxErr
        } else if server.isEmpty || port == 0 {
            error = "snell 需要 server 与 port"
        } else if psk.isEmpty {
            error = "snell 需要 psk"
        } else if !(1...6).contains(version) {
            error = "snell 只支持 version=1..6，收到 \(version)"
        } else if let obfsError = parsedObfs.error {
            error = obfsError
        } else if version == 6 && !obfs.isEmpty {
            error = "snell v6 不支持 simple-obfs（restls/jls 可以）"
        } else if version == 6 && mode != "unshaped" {
            error = "snell v6 原生只支持 mode=unshaped，收到 \(mode.isEmpty ? "default" : mode)"
        } else if version == 6 && !(12...255).contains(psk.utf8.count) {
            error = "snell v6 的 psk 长度必须在 12..255 字节，收到 \(psk.utf8.count)"
        } else if let shadowError {
            error = shadowError
        }

        if let error {
            self.configError = error
            self.config = nil
            self.shadowTLS = nil
            self.obfsTLS = nil
        } else {
            self.configError = nil
            self.config = SnellConfig(server: server, port: port,
                                      psk: Array(psk.utf8), version: version,
                                      obfs: obfs, obfsHost: obfsHost)
            self.shadowTLS = shadow
            self.obfsTLS = obfsTLS
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        if UnsupportedSmux.isEnabled(maps: maps) { return false }
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !server.isEmpty,
              let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)),
              port > 0,
              !(config["psk"] ?? config["password"] ?? "").isEmpty else { return false }
        let version = Int(config["version"] ?? "") ?? 1
        guard (1...6).contains(version) else { return false }
        let parsedObfs = Self.parseObfs(config: config, maps: maps)
        if parsedObfs.error != nil { return false }
        if version == 6 && !parsedObfs.obfs.isEmpty { return false }
        let mode = (config["mode"] ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        if version == 6 && mode != "unshaped" { return false }
        if version == 6 && !(12...255).contains(
            (config["psk"] ?? config["password"] ?? "").utf8.count) { return false }
        if Self.shadowTLSError(config: config, maps: maps,
                               obfs: parsedObfs.obfs,
                               obfsTLS: parsedObfs.tls) != nil { return false }
        return true
    }

    /// UDP：v3+ 才支持 CommandUDP（UDP 帧跑在同一条 TCP 连接里，所以
    /// restls/jls 这类外层包装对 UDP 同样有效）。每条 UDP 5-tuple 会话一条 TCP。
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard let config, config.version >= 3 else { return nil }
        if let obfsTLS {
            return SnellUDPTransport.make(config: config, timeout: 10) {
                SnellProxyTransport(try SnellConnection.openObfsTLSStream(
                    config: config, obfsTLS: obfsTLS, timeout: 10))
            }
        }
        guard shadowTLS == nil else { return nil }
        return SnellUDPTransport.make(config: config, timeout: 10)
    }

    var upstreamServer: (host: String, port: UInt16)? {
        guard let config else { return nil }
        return (config.server, config.port)
    }

    /// ShadowTLS / Restls / JLS 都是自己开连接的外层传输，没法叠在已有流上；
    /// 其余形态（包括 simple-obfs，它就是字节流上的首包伪装）都可以链式。
    var supportsChaining: Bool { config != nil && shadowTLS == nil && obfsTLS == nil }

    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let config else {
            base.cancel()
            completion(.failure(SnellError.config(configError ?? "snell 配置无效")))
            return
        }
        guard shadowTLS == nil, obfsTLS == nil else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "snell 的 ShadowTLS / Restls / JLS 传输不支持链式拨号")))
            return
        }
        let targetHost = host
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let connection = try SnellConnection.connectOver(
                    stream: base, config: config,
                    host: targetHost, port: targetPort)
                let stream = SnellProxyStream(connection: connection, queue: queue)
                queue.async { completion(.success(stream)) }
            } catch {
                base.cancel()
                queue.async {
                    completion(.failure(DialerError.transport(
                        "snell 链式拨号: \(error.localizedDescription)")))
                }
            }
        }
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let config else {
            completion(.failure(SnellError.config(configError ?? "snell 配置无效")))
            return
        }
        let targetHost = host
        let targetPort = port
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let connection: SnellConnection
                if let obfsTLS = self.obfsTLS {
                    // restls/jls 与 shadow-tls 同层：TLS 1.3 握手在
                    // SnellConnection 之外完成，Snell 的 AEAD/帧逻辑不变。
                    let stream = try SnellConnection.openObfsTLSStream(
                        config: config, obfsTLS: obfsTLS, timeout: 15)
                    connection = try SnellConnection.connectOver(
                        stream: stream, config: config,
                        host: targetHost, port: targetPort)
                } else {
#if SHADOWTLS_DISABLED
                    connection = try SnellConnection.connect(
                        config: config, host: targetHost, port: targetPort, timeout: 15)
#else
                    if let shadowTLS = self.shadowTLS {
                        connection = try SnellConnection.connectShadowTLS(
                            config: config, pluginHost: shadowTLS.host,
                            pluginPassword: shadowTLS.password,
                            version: shadowTLS.version,
                            skipVerify: shadowTLS.skipVerify,
                            host: targetHost, port: targetPort, timeout: 15)
                    } else {
                        connection = try SnellConnection.connect(
                            config: config, host: targetHost, port: targetPort, timeout: 15)
                    }
#endif
                }
                let stream = SnellProxyStream(connection: connection, queue: queue)
                SnellLog.log("snell ok \(targetHost):\(targetPort) v\(config.version)")
                queue.async { completion(.success(stream)) }
            } catch {
                SnellLog.log("snell fail \(targetHost):\(targetPort) err=\(error)")
                queue.async {
                    completion(.failure(DialerError.transport("snell: \(error.localizedDescription)")))
                }
            }
        }
    }
}

final class SnellProxyStream: ProxyStream, @unchecked Sendable {
    private let connection: SnellConnection
    private let queue: DispatchQueue
    private let recvQueue = DispatchQueue(label: "com.alick.flame.snell.recv")

    var onFailure: ((Error) -> Void)? {
        didSet {
            connection.onFailure = onFailure
        }
    }

    init(connection: SnellConnection, queue: DispatchQueue) {
        self.connection = connection
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        connection.send(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        recvQueue.async { [connection, queue] in
            connection.receive(maximumLength: maximumLength) { data, eof, error in
                queue.async { completion(data, eof, error) }
            }
        }
    }

    func finishSend() {
        connection.finishSend()
    }

    func cancel() {
        connection.cancel()
    }
}
