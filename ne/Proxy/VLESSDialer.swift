import Foundation
import Network

/// VLESS 客户端：TCP 命令，支持三种外层形态
///
///   1. 纯 TCP / 系统 TLS / WebSocket / gRPC（Network.framework）
///   2. **REALITY**（自写 TLS 1.3 + REALITY 认证，见 RealityTLS.mm）
///   3. REALITY + `flow: xtls-rprx-vision`（见 RealityVision.swift）
///
/// 请求头与响应头见 VLESSProtocol.swift。
///
/// UDP：本实现只有 TCP 命令。VLESS 的 UDP 需要 mux（XUDP）或 REALITY+vision
/// 的 mux 形态，没有实现，因此 `udpTransport` 返回 nil（引擎会明确打日志丢弃，
/// 不会静默走上别的路径）。
final class VLESSDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["vless"] }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        guard network == "tcp" || network.isEmpty || network == "ws" || network == "grpc" else {
            return false
        }
        guard let uuid = config["uuid"], VLESSUUID.bytes(uuid) != nil else { return false }
        if realityConfig(config: config, maps: maps) != nil {
            // REALITY 只做 TCP：ws/grpc 的 REALITY 不在原生范围
            guard network == "tcp" || network.isEmpty else { return false }
            guard maps["ws-opts"] == nil, maps["grpc-opts"] == nil else { return false }
            guard maps["reality-opts"] != nil || config.bool("reality") else { return false }
            let flow = (config["flow"] ?? "").lowercased()
            guard flow.isEmpty || flow == "xtls-rprx-vision" else { return false }
            return true
        }
        // 非 REALITY：保持原来的范围（无 flow、无 reality-opts）
        guard (config["flow"] ?? "").isEmpty else { return false }
        guard maps["reality-opts"] == nil, !config.bool("reality") else { return false }
        return true
    }

    /// 解析 REALITY 配置；不是 REALITY 节点时返回 nil。
    static func realityConfig(config: [String: String],
                              maps: [String: [String: String]]) -> RealityConfig? {
        guard let reality = maps["reality-opts"], !reality.isEmpty else { return nil }
        let publicKeyText = reality["public-key"] ?? reality["publicKey"] ?? ""
        guard let publicKey = base64URLDecode(publicKeyText), publicKey.count == 32 else {
            return nil
        }
        let shortIdText = reality["short-id"] ?? reality["shortId"] ?? ""
        let shortId = hexDecode(shortIdText) ?? []
        guard shortId.count <= 8 else { return nil }
        let serverName = (config["servername"] ?? config["sni"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        return RealityConfig(publicKey: publicKey, shortId: shortId,
                             serverName: serverName)
    }

    struct RealityConfig {
        let publicKey: [UInt8]
        let shortId: [UInt8]
        let serverName: String
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let uuid: String
    private let config: [String: String]
    private let maps: [String: [String: String]]
    private let reality: RealityConfig?
    private let flow: String

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.maps = maps
        self.server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        self.port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
        self.uuid = config["uuid"] ?? ""
        self.reality = Self.realityConfig(config: config, maps: maps)
        self.flow = (config["flow"] ?? "").lowercased()
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("vless 需要 server 与 port")))
            return
        }
        guard let uuidBytes = VLESSUUID.bytes(uuid) else {
            completion(.failure(DialerError.badConfig("vless 需要合法 UUID")))
            return
        }
        let addons: [UInt8]
        if reality != nil, flow == "xtls-rprx-vision" {
            addons = VLESSAddons.vision
        } else if flow.isEmpty {
            addons = VLESSAddons.none
        } else {
            completion(.failure(DialerError.badConfig(
                "vless flow \(flow) 没有原生实现（只支持 xtls-rprx-vision）")))
            return
        }
        guard let header = VLESSRequest.encode(uuid: uuidBytes, command: 0x01,
                                              host: host, port: targetPort,
                                              addons: addons) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        if let reality {
            connectReality(reality: reality, header: header, queue: queue,
                           completion: completion)
            return
        }
        connectLegacy(header: Data(header), queue: queue, completion: completion)
    }

    /// REALITY：自写 TLS 1.3 外层 + （可选）vision 封帧。
    private func connectReality(reality: RealityConfig, header: [UInt8],
                                queue: DispatchQueue,
                                completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let sni = reality.serverName.isEmpty ? server : reality.serverName
        var alpn = (config["alpn"] ?? "").split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        if alpn.isEmpty { alpn = ["h2", "http/1.1"] }
        let stream = RealityTLSStream(host: server, port: port, sni: sni,
                                      publicKey: Data(reality.publicKey),
                                      shortId: Data(reality.shortId),
                                      alpn: alpn)
        let adapter = RealityTLSProxyStream(stream: stream, queue: queue)
        let uuidBytes = VLESSUUID.bytes(uuid) ?? []
        let vision = (flow == "xtls-rprx-vision")
        // VLESS 响应头在 vision 解帧之前，所以顺序是：TLS → 剥响应头 → vision
        let stripped = VLESSStream(inner: adapter)
        let body: ProxyStream
        var visionLayer: RealityVision?
        if vision {
            let layer = RealityVision(inner: stripped, switcher: stream,
                                      uuid: uuidBytes, queue: queue)
            visionLayer = layer
            body = layer
        } else {
            body = stripped
        }
        // 请求头必须在握手完成后先发（RealityTLSStream 内部会把握手前的发送排队）
        stream.sendBytes(Data(header)) { error in
            if let error {
                stream.cancel()
                queue.async { completion(.failure(error)) }
                return
            }
            if let visionLayer {
                visionLayer.sendPrelude { error in
                    if let error {
                        stream.cancel()
                        queue.async { completion(.failure(error)) }
                        return
                    }
                    queue.async { completion(.success(body)) }
                }
            } else {
                queue.async { completion(.success(body)) }
            }
        }
    }

    /// 非 REALITY 的老路径：Network.framework TLS + 可选的 ws/grpc 封装。
    private func connectLegacy(header: Data, queue: DispatchQueue,
                               completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        var tls = config.bool("tls") ? ProxyTLS.from(config: config, server: server) : nil
        if (config["network"] ?? "").lowercased() == "grpc" { tls?.alpn = ["h2"] }
        let tlsOptions = tls
        ProxyTransport.connect(server: server, port: port, tls: tlsOptions, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                TransportLayer.wrap(conn: conn, config: self.config, maps: self.maps,
                                    server: self.server, sni: tlsOptions?.serverName ?? "",
                                    scheme: tlsOptions == nil ? "http" : "https",
                                    queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        completion(.failure(e))
                    case .success(let inner):
                        inner.send(header) { err in
                            if let err { completion(.failure(err)); return }
                            completion(.success(VLESSStream(inner: inner)))
                        }
                    }
                }
            }
        }
    }

    // MARK: - 配置解码

    static func base64URLDecode(_ text: String) -> [UInt8]? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var s = trimmed
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        guard let data = Data(base64Encoded: s) else { return nil }
        return [UInt8](data)
    }

    static func hexDecode(_ text: String) -> [UInt8]? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.count % 2 == 0 else { return nil }
        var out: [UInt8] = []
        var i = t.startIndex
        while i < t.endIndex {
            let j = t.index(i, offsetBy: 2)
            guard let byte = UInt8(t[i..<j], radix: 16) else { return nil }
            out.append(byte)
            i = j
        }
        return out
    }
}
