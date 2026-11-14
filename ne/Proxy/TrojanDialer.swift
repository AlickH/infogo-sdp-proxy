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
/// 未实现：`network: ws/grpc` 的传输层（mihomo 有，这里遇到会明确报错，
/// 不静默降级）、`client-fingerprint`（系统 TLS 无法定制 ClientHello，
/// 见 NATIVE-PROXY.md 的可行边界）。
final class TrojanDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["trojan"] }

    /// ws / grpc 是另一套传输封装，目前没有原生实现，交给 Go。
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        return network == "tcp" || network.isEmpty || network == "ws" || network == "grpc"
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let network: String
    private let config: [String: String]
    private let maps: [String: [String: String]]

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.maps = maps
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.password = config["password"] ?? ""
        self.network = (config["network"] ?? "tcp").lowercased()
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("trojan 需要 server 与 port")))
            return
        }
        guard !password.isEmpty else {
            completion(.failure(DialerError.badConfig("trojan 需要 password")))
            return
        }
        // 只支持 TLS 直连、ws / grpc；其它是另一套封装，不能假装支持。
        guard network == "tcp" || network.isEmpty || network == "ws" || network == "grpc" else {
            completion(.failure(DialerError.badConfig("trojan 暂不支持 network=\(network)")))
            return
        }
        guard let addr = SOCKS5Address.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }

        var header: [UInt8] = []
        header += Array(Self.sha224Hex(password).utf8)
        header += [0x0D, 0x0A]          // 密码行结束
        header.append(0x01)              // CMD = CONNECT
        header += addr                    // ATYP + ADDR + PORT
        header += [0x0D, 0x0A]
        let requestHeader = Data(header)

        var tls = ProxyTLS.from(config: config, server: server)
        if network == "grpc" { tls.alpn = ["h2"] }
        let tlsOptions = tls
        ProxyTransport.connect(server: server, port: port, tls: tlsOptions, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                TransportLayer.wrap(conn: conn, config: self.config, maps: self.maps,
                                    server: self.server, sni: tlsOptions.serverName,
                                    scheme: "https", queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        completion(.failure(e))
                    case .success(let inner):
                        inner.send(requestHeader) { err in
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
