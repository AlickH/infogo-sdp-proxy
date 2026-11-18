import CommonCrypto
import Foundation
import Network

/// Trojan 客户端。
///
/// 协议（Trojan 规范）：先与服务器做 TLS，然后发
///
///     hex(SHA224(password)) CRLF  CMD ATYP DST.ADDR DST.PORT  CRLF  payload…
///
/// CMD 0x01 = CONNECT。服务器不回应握手，首字节即载荷，所以发完头就算连上。
///
/// `network` 支持 tcp / ws / grpc / h2 / quic：ws/grpc/h2 走 TransportLayer
/// 的 TLS 传输层（h2 是 v2ray 的 HTTP/2：ALPN h2、PUT 到 path、裸字节载荷），
/// quic 是 v2ray 的 QUIC 传输（ALPN h3，每条连接一条双向流）。
/// `client-fingerprint` 不实现：系统 TLS 无法定制 ClientHello。
final class TrojanDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["trojan"] }

    /// tcp / ws / grpc / h2 / quic 都有原生传输层；其它 network 交回 Go。
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        return network == "tcp" || network.isEmpty || network == "ws"
            || network == "grpc" || network == "h2" || network == "quic"
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let network: String
    private let config: [String: String]
    private let maps: [String: [String: String]]
    private let quicCore: QUICTransportCore?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.maps = maps
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.password = config["password"] ?? ""
        self.network = (config["network"] ?? "tcp").lowercased()
        if self.network == "quic" {
            let alpn = (config["alpn"] ?? "h3")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            self.quicCore = QUICTransportCore(host: self.server, port: self.port,
                                              alpn: alpn.isEmpty ? ["h3"] : alpn,
                                              skipVerify: config.bool("skip-cert-verify"))
        } else {
            self.quicCore = nil
        }
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    /// 在已有底层流上做 Trojan：先 TLS，再发密码头和 CONNECT 目标。
    /// ws/grpc/h2 需要额外的传输层，暂不支持链式。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard network == "tcp" || network.isEmpty else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan network=\(network) 暂不支持链式拨号")))
            return
        }
        guard !password.isEmpty else {
            base.cancel()
            completion(.failure(DialerError.badConfig("trojan 需要 password")))
            return
        }
        guard let addr = SOCKS5Address.encode(host: host, port: targetPort) else {
            base.cancel()
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        var headerBytes = passwordHeader()
        headerBytes.append(0x01)
        headerBytes.append(contentsOf: addr)
        headerBytes.append(contentsOf: [0x0D, 0x0A])
        let headerData = Data(headerBytes)
        let tls = ProxyTLS.from(config: config, server: server)
        TLSOverStream.connect(base: base, serverName: tls.serverName,
                              skipVerify: tls.skipVerify, alpn: tls.alpn,
                              queue: queue) { result in
            switch result {
            case .failure(let e):
                base.cancel()
                completion(.failure(e))
            case .success(let stream):
                stream.send(headerData) { error in
                    if let error {
                        stream.cancel()
                        completion(.failure(error))
                    } else {
                        completion(.success(stream))
                    }
                }
            }
        }
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        connect(host: host, port: targetPort, queue: queue,
                timing: nil, completion: completion)
    }

    func connectTimed(host: String, port: UInt16, queue: DispatchQueue,
                      timing: @escaping @Sendable (Int) -> Void,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        connect(host: host, port: port, queue: queue,
                timing: timing, completion: completion)
    }

    private func connect(host: String, port targetPort: UInt16,
                         queue: DispatchQueue,
                         timing: (@Sendable (Int) -> Void)?,
                         completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let addr = SOCKS5Address.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        var header = passwordHeader()
        header.append(0x01)
        header.append(contentsOf: addr)
        header.append(contentsOf: [0x0D, 0x0A])
        let started = Date()
        openStream(header: Data(header), queue: queue) { result in
            if case .success = result, let timing {
                timing(Int(Date().timeIntervalSince(started) * 1000))
            }
            completion(result)
        }
    }

    /// UDP associate：Trojan 的 UDP 包复用这条流，包内自带目标地址。
    private func openUDPAssociate(queue: DispatchQueue,
                                  completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        var header = passwordHeader()
        header.append(0x03)              // CMD = UDP ASSOCIATE
        header.append(contentsOf: [0x01, 0, 0, 0, 0, 0, 0]) // 0.0.0.0:0
        header.append(contentsOf: [0x0D, 0x0A])
        openStream(header: Data(header), queue: queue, completion: completion)
    }

    private final class StreamBox: @unchecked Sendable {
        var stream: ProxyStream?
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard !server.isEmpty, self.port > 0, !password.isEmpty else { return nil }
        let sem = DispatchSemaphore(value: 0)
        let box = StreamBox()
        openUDPAssociate(queue: queue) { result in
            if case .success(let stream) = result { box.stream = stream }
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 5) == .success, let stream = box.stream else {
            return nil
        }
        return TrojanUDPTransport(stream: stream, queue: queue)
    }

    private func passwordHeader() -> [UInt8] {
        var header = Array(Self.sha224Hex(password).utf8)
        header.append(contentsOf: [0x0D, 0x0A])
        return header
    }

    private func openStream(header: Data, queue: DispatchQueue,
                            completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("trojan 需要 server 与 port")))
            return
        }
        guard !password.isEmpty else {
            completion(.failure(DialerError.badConfig("trojan 需要 password")))
            return
        }
        guard network == "tcp" || network.isEmpty || network == "ws"
                || network == "grpc" || network == "h2" || network == "quic" else {
            completion(.failure(DialerError.badConfig("trojan 暂不支持 network=\(network)")))
            return
        }

        if network == "quic" {
            guard let core = quicCore else {
                completion(.failure(DialerError.badConfig("trojan quic 未初始化")))
                return
            }
            let payload = header
            Task {
                do {
                    let stream = try await core.openStream()
                    try await stream.send(payload)
                    let wrapped = QUICProxyStream(stream: stream, queue: queue)
                    queue.async { completion(.success(wrapped)) }
                } catch {
                    queue.async {
                        completion(.failure(DialerError.transport("trojan quic: \(error)")))
                    }
                }
            }
            return
        }

        var tls = ProxyTLS.from(config: config, server: server)
        if network == "grpc" || network == "h2" { tls.alpn = ["h2"] }
        let tlsOptions = tls
        ProxyTransport.connect(server: server, port: port, tls: tlsOptions, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                TransportLayer.wrap(conn: NWConnectionStream(conn),
                                    config: self.config, maps: self.maps,
                                    server: self.server, sni: tlsOptions.serverName,
                                    scheme: "https", queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        completion(.failure(e))
                    case .success(let inner):
                        inner.send(header) { err in
                            if let err { completion(.failure(err)); return }
                            completion(.success(inner))
                        }
                    }
                }
            }
        }
    }

    static func sha224Hex(_ s: String) -> String {
        let bytes = Array(s.utf8)
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA224_DIGEST_LENGTH))
        _ = bytes.withUnsafeBytes { buf in
            CC_SHA224(buf.baseAddress, CC_LONG(bytes.count), &digest)
        }
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
