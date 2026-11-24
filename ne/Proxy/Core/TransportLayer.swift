import CryptoKit
import Foundation

/// 传输层选择：纯 TCP/TLS、WebSocket、gRPC 或 HTTP/2。
///
/// 这些协议复用同一层——trojan / vless / vmess 的 `network` 字段决定用哪个。
///
/// `conn` 是已经就绪的字节流：系统 TLS 时是 NWConnectionStream，REALITY 时是
/// RealityTLSProxyStream。外层 TLS 由谁实现与这里无关，ws/grpc 只往字节流里写。
enum TransportLayer {
    static func wrap(conn: ProxyStream, config: [String: String],
                     maps: [String: [String: String]], server: String, sni: String,
                     scheme: String, queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let network = (config["network"] ?? "tcp").lowercased()
        switch network {
        case "ws":
            let options = WebSocketOptions.make(config: config, maps: maps,
                                                server: server, sni: sni)
            WebSocket.open(conn: conn, options: options, queue: queue,
                           completion: completion)
        case "grpc":
            let options = GRPCOptions.make(config: config, maps: maps)
            if let rejection = options.rejection {
                conn.cancel()
                completion(.failure(DialerError.badConfig(rejection)))
                return
            }
            if options.poolingRequested {
                // 配了 gun 连接池却按单连接路径进来：说明该协议的拨号路径
                // 还没接上池（会静默丢掉复用/限流语义）。明确失败。
                conn.cancel()
                completion(.failure(DialerError.badConfig(
                    "gRPC 配置了连接池参数（max-connections/min-streams/"
                        + "max-streams），但该协议的拨号路径没有接入连接池")))
                return
            }
            GRPCStream.open(conn: conn, service: options.service,
                            host: sni.isEmpty ? server : sni, scheme: scheme,
                            userAgent: options.userAgent,
                            pingInterval: options.pingInterval,
                            queue: queue, completion: completion)
        case "h2":
            let options = H2Options.make(config: config, maps: maps,
                                         server: server, sni: sni)
            H2Stream.open(conn: conn, path: options.path, host: options.host,
                          scheme: scheme, queue: queue, completion: completion)
        default:
            completion(.success(conn))
        }
    }

    // MARK: - gun 连接池

    /// 该节点是否走 gRPC 连接池（配置了 pool 参数且参数合法）。
    static func grpcPoolingEnabled(config: [String: String],
                                   maps: [String: [String: String]]) -> Bool {
        let options = GRPCOptions.make(config: config, maps: maps)
        return options.poolingRequested && options.rejection == nil
    }

    /// 底层连接的池身份：相同 key 的底层连接可以共享。
    ///
    /// 包含 server/port 与 TLS 形态（SNI、skip-verify、ALPN、是否走 BoringSSL
    /// ——mTLS/ECH/pinning 等），避免同名地址但证书配置不同的节点互相串用。
    static func grpcBaseKey(server: String, port: UInt16, tls: ProxyTLS?) -> String {
        guard let tls else { return "\(server):\(port)|plain" }
        let alpn = tls.alpn.joined(separator: ",")
        let skip = tls.skipVerify
        let serverName = tls.serverName
        let boring = tls.needsBoringTLS
        let fingerprintText = tls.fingerprint
        let nameCert = tls.nameCertVerify
        let echDigest = tls.echConfigList.flatMap { $0.isEmpty ? nil : sha256Hex($0) } ?? "none"
        let certDigest = tls.clientCertificatePEM.isEmpty
            ? "none"
            : sha256Hex(Data(tls.clientCertificatePEM.utf8))
        return "\(server):\(port)|\(serverName)|skip=\(skip)|alpn=\(alpn)"
            + "|boring=\(boring)|fp=\(fingerprintText)|name=\(nameCert)"
            + "|ech=\(echDigest)|cert=\(certDigest)"
    }

    private static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static let grpcPoolLock = NSLock()
    private nonisolated(unsafe) static var grpcPools: [String: GRPCPool] = [:]

    /// 走池化路径打开一个 gRPC 代理流（每条代理连接 = 一条 H2 stream）。
    ///
    /// - Parameters:
    ///   - base: 建连工厂（调用方按自己的 TLS 形态实现；池决定何时调用它）。
    ///   - service/host/scheme/userAgent/pingInterval：来自 `GRPCOptions`/节点。
    static func openPooledGRPC(
        config: [String: String], maps: [String: [String: String]],
        server: String, sni: String, scheme: String,
        base: GRPCBaseFactory, queue: DispatchQueue,
        completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void
    ) {
        let options = GRPCOptions.make(config: config, maps: maps)
        if let rejection = options.rejection {
            completion(.failure(DialerError.badConfig(rejection)))
            return
        }
        guard options.poolingRequested else {
            completion(.failure(DialerError.badConfig(
                "节点没有配置 gRPC 连接池参数")))
            return
        }
        let host = sni.isEmpty ? server : sni
        let key = "\(base.key)|\(options.poolSignature)"
            + "|host=\(host)|scheme=\(scheme)"
        grpcPoolLock.lock()
        let pool: GRPCPool
        if let existing = grpcPools[key] {
            pool = existing
        } else {
            pool = GRPCPool(factory: base, service: options.service,
                            host: host, scheme: scheme,
                            userAgent: options.userAgent,
                            pingInterval: options.pingInterval,
                            maxConnections: options.maxConnections,
                            minStreams: options.minStreams,
                            maxStreams: options.maxStreams)
            grpcPools[key] = pool
        }
        grpcPoolLock.unlock()
        pool.openStream(callerQueue: queue, completion: completion)
    }

    /// 关闭所有池化连接（自检 / 进程退出用）。
    static func closeAllGRPCPools() {
        grpcPoolLock.lock()
        let pools = grpcPools.values
        grpcPools = [:]
        grpcPoolLock.unlock()
        for pool in pools { pool.close() }
    }
}

/// REALITY 作为 TLS 层时，握手请求的 ALPN 必须与应用层 transport 匹配：
/// ws/httpupgrade 说 HTTP/1.1，grpc/h2（含 xhttp）说 h2。REALITY 服务端通常
/// 不回 ALPN（xray 的 NextProtos 为 nil、sing-box 未配置 alpn 时不选），所以
/// 空值照常继续，只在服务端选了别的协议时报错。
///
/// VLESS 与 Trojan 共用这一份映射：两边都是「REALITY 取代 TLS、再叠传输层」，
/// ALPN 语义必须完全一致。
enum RealityTransportALPN {
    struct Resolution {
        /// 握手时请求的 ALPN 列表。
        let alpn: [String]
        /// 服务端必须协商到的协议；nil = 不校验（裸 tcp）。
        let required: String?
        /// 非 nil = 配置里的 alpn 与 network 矛盾，必须明确拒绝而不是静默忽略。
        let error: String?
    }

    static func resolve(config: [String: String], network: String) -> Resolution {
        let configured = (config["alpn"] ?? "").split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let required: String?
        switch network {
        case "ws", "httpupgrade": required = "http/1.1"
        case "grpc", "h2", "xhttp": required = "h2"
        default: required = nil
        }
        guard let required else {
            return Resolution(alpn: configured.isEmpty ? ["h2", "http/1.1"] : configured,
                              required: nil, error: nil)
        }
        if !configured.isEmpty, !configured.contains(required) {
            return Resolution(
                alpn: [required], required: required,
                error: "network \(network) 的 REALITY 需要 ALPN \(required)，"
                    + "配置里是 \(configured.joined(separator: ","))")
        }
        return Resolution(alpn: [required], required: required, error: nil)
    }
}
