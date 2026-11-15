import Foundation
import Network

/// VLESS 客户端：TCP 命令，支持三种外层形态
///
///   1. 纯 TCP / 系统 TLS / WebSocket / gRPC（Network.framework）
///   2. **REALITY**（自写 TLS 1.3 + REALITY 认证，见 RealityTLS.mm）
///   3. REALITY + `flow: xtls-rprx-vision`（见 RealityVision.swift）
///
/// 请求头与响应头见 VLESSProtocol.swift；mux.cool 与 XUDP 见 VLESSMux.swift。
///
/// ── mux.cool ──────────────────────────────────────────────────────────────
///
/// `mux: true` 时不再每条目标连接拨一次上游，而是按「服务器 / 用户 / flow /
/// 传输」复用一条 VLESS cmd=mux 连接，逻辑流是 mux 帧里的 session。
/// 连接池见 `VLESSMuxPool`：并发上限由 `mux-concurrency`（默认 8）控制，
/// 满了再建第二条；除最后一条流 60 秒后关闭，空闲连接自动退出。
///
/// **与 vision 互斥**：`flow: xtls-rprx-vision` 的 Direct 是「识别内层 TLS 后
/// 停掉外层 TLS 直接搬字节」，而 mux 的载荷是帧、不是 TLS，两者不能叠在
/// 一起。`supports()` 对 mux + vision 返回 false（节点继续走 Go，保持现有
/// vision 行为）；直接构造时 `connect` 会明确报配置错误。
///
/// ── XUDP ──────────────────────────────────────────────────────────────────
///
/// `xudp: true` 时 UDP 走 mux 的 XUDP 关联（`VLESSXUDPTransport`）：首包以
/// New + UDP 目标 + 8 字节 GlobalID 打开关联，后续包是 Keep 帧；服务端按
/// GlobalID 做 NAT 复用。mux 也开着时挂在同一条复用连接上，否则为这个
/// 关联单独拨一条 mux 连接（与 mihomo/xray 的 xudp 用法一致）。
/// XUDP 没有实现时的老路径不变：没有 xudp 的节点 UDP 仍然丢弃（引擎会打日志）。
final class VLESSDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["vless"] }

    struct MuxConfig {
        var enabled = false
        /// 每条上游连接上同时存在的逻辑流上限；0 表示不限制（与 xray 一致）。
        var concurrency = 8
        /// 配置文本非法时的说明。
        var error: String?
    }

    /// `mux: true` / `mux-concurrency: 8`，也接受订阅里 Xray JSON 风格的
    /// 嵌套写法 `mux: {enabled: true, concurrency: 8}`（会进 maps["mux"]）。
    static func muxConfig(config: [String: String],
                          maps: [String: [String: String]]) -> MuxConfig {
        let nested = maps["mux"]
        let enabled = nested.map { $0.bool("enabled") } ?? config.bool("mux")
        guard enabled else { return MuxConfig() }
        let text = (nested?["concurrency"] ?? config["mux-concurrency"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return MuxConfig(enabled: true) }
        guard let concurrency = Int(text) else {
            return MuxConfig(enabled: true,
                             error: "mux-concurrency 不是整数：\(text)")
        }
        return MuxConfig(enabled: true, concurrency: concurrency)
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        guard network == "tcp" || network.isEmpty || network == "ws" || network == "grpc" else {
            return false
        }
        guard let uuid = config["uuid"], VLESSUUID.bytes(uuid) != nil else { return false }
        let flow = (config["flow"] ?? "").lowercased()
        // mux 与 vision 的 Direct 互斥：mux 帧不是内层 TLS，不能进 Direct 路径。
        if muxConfig(config: config, maps: maps).enabled, flow == "xtls-rprx-vision" {
            return false
        }
        if realityConfig(config: config, maps: maps) != nil {
            // REALITY 只做 TCP：ws/grpc 的 REALITY 不在原生范围
            guard network == "tcp" || network.isEmpty else { return false }
            guard maps["ws-opts"] == nil, maps["grpc-opts"] == nil else { return false }
            guard maps["reality-opts"] != nil || config.bool("reality") else { return false }
            guard flow.isEmpty || flow == "xtls-rprx-vision" else { return false }
            return true
        }
        // 非 REALITY：保持原来的范围（无 flow、无 reality-opts）
        guard flow.isEmpty else { return false }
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
    private let muxEnabled: Bool
    private let muxConcurrency: Int
    private let xudpEnabled: Bool
    private let muxConfigError: String?

    private let muxPoolLock = NSLock()
    private var muxPoolStorage: VLESSMuxPool?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.maps = maps
        self.server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        self.port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
        self.uuid = config["uuid"] ?? ""
        self.reality = Self.realityConfig(config: config, maps: maps)
        let flow = (config["flow"] ?? "").lowercased()
        self.flow = flow
        let mux = Self.muxConfig(config: config, maps: maps)
        self.muxEnabled = mux.enabled
        self.muxConcurrency = mux.concurrency
        self.xudpEnabled = config.bool("xudp")
        if mux.enabled, flow == "xtls-rprx-vision" {
            self.muxConfigError = "mux 与 flow=xtls-rprx-vision 互斥（vision 的 Direct 切换要识别内层 TLS）"
        } else {
            self.muxConfigError = mux.error
        }
    }

    /// 会话池按需创建：只有真正要拨 mux 时才建，避免给不用 mux 的节点留线程/队列。
    private var muxPool: VLESSMuxPool? {
        guard muxEnabled, muxConfigError == nil else { return nil }
        muxPoolLock.lock()
        defer { muxPoolLock.unlock() }
        if let muxPoolStorage { return muxPoolStorage }
        let pool = VLESSMuxPool(maxConcurrency: muxConcurrency, idleTimeout: 60) {
            [weak self] queue, completion in
            guard let self else {
                completion(.failure(DialerError.transport("vless dialer 已释放")))
                return
            }
            self.openMuxConnection(queue: queue, completion: completion)
        }
        muxPoolStorage = pool
        return pool
    }

    /// mux 会话池计数（自检/诊断用）。
    var muxStats: VLESSMuxPool.Stats? { muxPool?.stats() }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("vless 需要 server 与 port")))
            return
        }
        guard VLESSUUID.bytes(uuid) != nil else {
            completion(.failure(DialerError.badConfig("vless 需要合法 UUID")))
            return
        }
        guard flow.isEmpty || flow == "xtls-rprx-vision" else {
            completion(.failure(DialerError.badConfig(
                "vless flow \(flow) 没有原生实现（只支持 xtls-rprx-vision）")))
            return
        }
        if muxEnabled {
            if let muxConfigError {
                completion(.failure(DialerError.badConfig(muxConfigError)))
                return
            }
            guard let pool = muxPool else {
                completion(.failure(DialerError.badConfig("mux 会话池不可用")))
                return
            }
            pool.openStream(host: host, port: targetPort, queue: queue,
                            completion: completion)
            return
        }
        let addons = flow == "xtls-rprx-vision" ? VLESSAddons.vision : VLESSAddons.none
        guard let header = VLESSRequest.encode(uuid: VLESSUUID.bytes(uuid) ?? [],
                                              command: 0x01, host: host, port: targetPort,
                                              addons: addons) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        openConnection(header: header, queue: queue, completion: completion)
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard xudpEnabled, !server.isEmpty, port > 0 else { return nil }
        guard muxConfigError == nil else { return nil }
        // vision 链路不走 mux（见类注释），没有别的 UDP 形态。
        guard flow.isEmpty else { return nil }
        guard VLESSUUID.bytes(uuid) != nil else { return nil }

        let semaphore = DispatchSemaphore(value: 0)
        let box = TransportBox()
        if let pool = muxPool {
            pool.openXUDP(host: host, port: port, queue: queue) { result in
                if case .success(let transport) = result { box.transport = transport }
                semaphore.signal()
            }
        } else {
            // 只开了 xudp、没开 mux：这条 UDP 关联独占一条 mux 连接。
            let muxQueue = DispatchQueue(label: "vless.xudp")
            openMuxConnection(queue: muxQueue) { [box] result in
                switch result {
                case .success(let inner):
                    let session = VLESSMuxSession(inner: inner, queue: muxQueue,
                                                  maxConcurrency: 1, idleTimeout: 60)
                    session.start()
                    if let transport = session.openXUDP(host: host, port: port,
                                                        ownsSession: true) {
                        box.transport = transport
                    } else {
                        inner.cancel()
                    }
                case .failure:
                    break
                }
                semaphore.signal()
            }
        }
        guard semaphore.wait(timeout: .now() + 8) == .success,
              let transport = box.transport else {
            return nil
        }
        return transport
    }

    private final class TransportBox: @unchecked Sendable {
        var transport: UDPFlowTransport?
    }

    /// mux 连接：VLESS 请求头用 cmd=0x03，**不带地址**——Xray 服务端对 mux
    /// 命令按固定目标 v1.mux.cool 分发，多写的地址字节会被当成 mux 帧头。
    private func openMuxConnection(queue: DispatchQueue,
                                   completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("vless 需要 server 与 port")))
            return
        }
        guard let uuidBytes = VLESSUUID.bytes(uuid) else {
            completion(.failure(DialerError.badConfig("vless 需要合法 UUID")))
            return
        }
        guard let header = VLESSRequest.encodeMux(uuid: uuidBytes,
                                                 addons: VLESSAddons.none) else {
            completion(.failure(DialerError.badConfig("mux 请求头编码失败")))
            return
        }
        openConnection(header: header, queue: queue, completion: completion)
    }

    /// 拨一条 VLESS 连接、发请求头，返回其上的字节流（响应头由 VLESSStream 剥）。
    private func openConnection(header: [UInt8], queue: DispatchQueue,
                                completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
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
