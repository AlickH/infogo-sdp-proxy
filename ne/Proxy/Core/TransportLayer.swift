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
                // 配置里带了没实现的 gun 连接池参数：明确失败，不能静默按
                // 单流跑（多流复用/连接数上限就不是用户要的行为了）。
                conn.cancel()
                completion(.failure(DialerError.badConfig(rejection)))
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
}
