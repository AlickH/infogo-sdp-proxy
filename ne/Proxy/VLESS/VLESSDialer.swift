import Foundation
import Network

/// VLESS 客户端：TCP 命令，支持三种外层形态
///
///   1. 纯 TCP / 系统 TLS / WebSocket / gRPC（Network.framework）
///   2. **REALITY**（自写 TLS 1.3 + REALITY 认证，见 RealityTLS.mm），之上可以是
///      裸 VLESS、vision，或 ws / grpc
///   3. REALITY + `flow: xtls-rprx-vision`（见 RealityVision.swift）
///
/// ws / grpc 只是叠在外层字节流上的封装（WebSocket.swift / GRPCTransport.swift），
/// 所以 REALITY 与非 REALITY 走同一份传输代码，差别只在字节流是谁实现的
/// （NWConnectionStream vs RealityTLSProxyStream）。
///
/// **ALPN**：ws 只会说 HTTP/1.1、grpc 是 HTTP/2，握手前按 network 选一个；
/// xray 的 REALITY 服务端 NextProtos 为 nil，实测不返回 ALPN（服务端按自己的
/// network 处理字节流），所以空值照常继续，只在服务端选了别的协议时明确报错。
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
/// 一起。`supports()` 对 mux + vision 返回 false（节点注册失败）；
/// 直接构造时 `connect` 会明确报配置错误。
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

    /// 当前 VLESS 没有实现的 TLS/传输修饰器。这些字段若被静默忽略，
    /// 节点会按普通 VLESS/TLS 连接，行为是错的；`supports()` 必须拒绝。
    static func unsupportedModifier(config: [String: String],
                                    maps: [String: [String: String]]) -> String? {
        let mapKeys = ["shadow-tls-opts", "restls-opts", "jls-opts",
                       "ech-opts", "tlsmirror-opts", "mkcp-opts",
                       "mekya-opts", "kcp-opts", "xhttp-opts"]
        for key in mapKeys {
            if let value = maps[key], !value.isEmpty { return key }
        }
        let flatKeys = ["shadow-tls", "restls", "jls", "tlsmirror", "ech",
                        "mekya", "mkcp"]
        for key in flatKeys where config.bool(key) { return key }
        return nil
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        let allowed = ["", "tcp", "ws", "grpc", "h2", "httpupgrade"]
        guard allowed.contains(network) else {
            // xhttp 等未实现 transport 由 StreamProxyEngine 的注册失败日志报告，
            // 这里不要依赖 NE 的 Diag，保持 standalone 自检可编译。
            return false
        }
        if unsupportedModifier(config: config, maps: maps) != nil {
            return false
        }
        guard let uuid = config["uuid"], VLESSUUID.bytes(uuid) != nil else { return false }
        let flow = (config["flow"] ?? "").lowercased()
        // mux 与 vision 的 Direct 互斥：mux 帧不是内层 TLS，不能进 Direct 路径。
        if muxConfig(config: config, maps: maps).enabled, flow == "xtls-rprx-vision" {
            return false
        }
        if realityConfig(config: config, maps: maps) != nil {
            // REALITY 的 ws / grpc / h2 / httpupgrade 与裸 tcp 都在原生范围。
            // vision 只对裸 tcp 有意义，这种组合交给 connect 明确报错。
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

    /// 外层传输；空字符串按 tcp 处理。
    private var network: String {
        let value = (config["network"] ?? "tcp").lowercased()
        return value.isEmpty ? "tcp" : value
    }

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
        let allowed = ["tcp", "ws", "grpc", "h2", "httpupgrade"]
        guard allowed.contains(network) else {
            completion(.failure(DialerError.badConfig(
                "vless network=\(network) 没有原生实现；支持 tcp/ws/grpc/h2/httpupgrade")))
            return
        }
        if let modifier = Self.unsupportedModifier(config: config, maps: maps) {
            completion(.failure(DialerError.badConfig(
                "vless 未支持的修饰器 \(modifier)")))
            return
        }
        guard flow.isEmpty || flow == "xtls-rprx-vision" else {
            completion(.failure(DialerError.badConfig(
                "vless flow \(flow) 没有原生实现（只支持 xtls-rprx-vision）")))
            return
        }
        if flow == "xtls-rprx-vision", network != "tcp" {
            completion(.failure(DialerError.badConfig(
                "flow=xtls-rprx-vision 只对裸 tcp 有效（xray 的 XTLS 只认直接接在"
                + " TLS/REALITY 后面的连接），network=\(network) 不支持")))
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

    /// REALITY：自写 TLS 1.3 外层，之上是裸 VLESS、vision，或 ws / grpc。
    private func connectReality(reality: RealityConfig, header: [UInt8],
                                queue: DispatchQueue,
                                completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let sni = reality.serverName.isEmpty ? server : reality.serverName
        let alpn: [String]
        let requiredALPN: String?
        do {
            (alpn, requiredALPN) = try Self.realityALPN(config: config, network: network)
        } catch {
            completion(.failure(error))
            return
        }
        let stream = RealityTLSStream(host: server, port: port, sni: sni,
                                      publicKey: Data(reality.publicKey),
                                      shortId: Data(reality.shortId),
                                      alpn: alpn)
        let adapter = RealityTLSProxyStream(stream: stream, queue: queue)
        // 握手失败与握手完成都会回调，completion 只能给一次
        let finish = ConnectCompletion(queue: queue, completion: completion)
        stream.whenReady { [weak self] error in
            if let error {
                finish(.failure(error))
                return
            }
            if let requiredALPN {
                let negotiated = stream.negotiatedALPN
                if !negotiated.isEmpty, negotiated != requiredALPN {
                    stream.cancel()
                    let network = self?.network ?? ""
                    finish(.failure(DialerError.badConfig(
                        "REALITY 服务端选中的 ALPN 是 \(negotiated)，network \(network) 需要 \(requiredALPN)")))
                    return
                }
            }
            guard let self else {
                stream.cancel()
                finish(.failure(DialerError.badConfig("vless dialer 已释放")))
                return
            }
            if self.network == "ws" || self.network == "grpc" || self.network == "h2" {
                TransportLayer.wrap(conn: adapter, config: self.config, maps: self.maps,
                                    server: self.server, sni: sni, scheme: "https",
                                    queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        stream.cancel()
                        finish(.failure(e))
                    case .success(let inner):
                        inner.send(Data(header)) { error in
                            if let error {
                                inner.cancel()
                                finish(.failure(error))
                                return
                            }
                            finish(.success(VLESSStream(inner: inner)))
                        }
                    }
                }
                return
            }
            if self.network == "httpupgrade" {
                let opts = VLESSHTTPUpgradeOptions.make(
                    config: self.config, maps: self.maps,
                    server: self.server, sni: sni)
                VLESSHTTPUpgrade.open(conn: adapter, path: opts.path, host: opts.host,
                                      header: Data(header), queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        stream.cancel()
                        finish(.failure(e))
                    case .success(let inner):
                        finish(.success(inner))
                    }
                }
                return
            }
            let uuidBytes = VLESSUUID.bytes(self.uuid) ?? []
            let vision = (self.flow == "xtls-rprx-vision")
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
            stream.sendBytes(Data(header)) { error in
                if let error {
                    stream.cancel()
                    finish(.failure(error))
                    return
                }
                if let visionLayer {
                    visionLayer.sendPrelude { error in
                        if let error {
                            stream.cancel()
                            finish(.failure(error))
                            return
                        }
                        finish(.success(body))
                    }
                } else {
                    finish(.success(body))
                }
            }
        }
    }

    /// REALITY 握手的 ALPN。
    ///
    /// ws 只会说 HTTP/1.1、grpc 是 HTTP/2，两者要求的应用协议不同；裸 tcp 没有
    /// 要求，沿用配置或 Chrome 的默认值。返回值第二项是「必须有」的协议，为空表示
    /// 不校验。ALPN 最终由服务端决定：xray 的 REALITY 服务端 NextProtos 是 nil，
    /// 实测不返回 ALPN（服务端按自己的 network 处理字节流），所以只在服务端回了
    /// 别的协议时报错。
    private static func realityALPN(config: [String: String],
                                    network: String) throws -> ([String], String?) {
        let configured = (config["alpn"] ?? "").split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let required: String?
        switch network {
        case "ws", "httpupgrade": required = "http/1.1"
        case "grpc", "h2": required = "h2"
        default: required = nil
        }
        guard let required else {
            return (configured.isEmpty ? ["h2", "http/1.1"] : configured, nil)
        }
        if !configured.isEmpty, !configured.contains(required) {
            throw DialerError.badConfig(
                "network \(network) 的 REALITY 需要 ALPN \(required)，配置里是 "
                + configured.joined(separator: ","))
        }
        return ([required], required)
    }

    /// 非 REALITY 的老路径：Network.framework TLS + 可选的 ws/grpc 封装。
    private func connectLegacy(header: Data, queue: DispatchQueue,
                               completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        var tls = config.bool("tls") ? ProxyTLS.from(config: config, server: server) : nil
        if network == "grpc" || network == "h2" { tls?.alpn = ["h2"] }
        if network == "httpupgrade" { tls?.alpn = ["http/1.1"] }
        let tlsOptions = tls
        ProxyTransport.connect(server: server, port: port, tls: tlsOptions, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                let base = NWConnectionStream(conn)
                if self.network == "httpupgrade" {
                    let opts = VLESSHTTPUpgradeOptions.make(
                        config: self.config, maps: self.maps,
                        server: self.server, sni: tlsOptions?.serverName ?? "")
                    VLESSHTTPUpgrade.open(conn: base, path: opts.path, host: opts.host,
                                          header: header, queue: queue,
                                          completion: completion)
                    return
                }
                TransportLayer.wrap(conn: base,
                                    config: self.config, maps: self.maps,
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

/// REALITY 握手完成后的回调出口：只回调一次，并切回调用方队列
/// （REALITY 的 whenReady 跑在它自己的私有串行队列上）。
private final class ConnectCompletion: @unchecked Sendable {
    private let once = OnceFlag()
    private let queue: DispatchQueue
    private let completion: @Sendable (Result<ProxyStream, Error>) -> Void

    init(queue: DispatchQueue,
         completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        self.queue = queue
        self.completion = completion
    }

    func callAsFunction(_ result: Result<ProxyStream, Error>) {
        guard once.fire() else { return }
        queue.async { self.completion(result) }
    }
}

// MARK: - HTTPUpgrade（VLESS）

/// `network: httpupgrade` 的路径/主机。Xray 的 `httpupgradeSettings` 与此对应；
/// 订阅里也可能写成平铺的 `httpupgrade-path` / `httpupgrade-host`。
struct VLESSHTTPUpgradeOptions {
    let path: String
    let host: String

    static func make(config: [String: String], maps: [String: [String: String]],
                     server: String, sni: String) -> VLESSHTTPUpgradeOptions {
        let options = maps["httpupgrade-opts"] ?? [:]
        var path = (options["path"] ?? config["httpupgrade-path"] ?? "/")
            .trimmingCharacters(in: .whitespaces)
        if path.isEmpty { path = "/" }
        if let comma = path.firstIndex(of: ",") { path = String(path[..<comma]) }
        if !path.hasPrefix("/") { path = "/" + path }

        var host = (options["host"] ?? config["httpupgrade-host"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if host.isEmpty { host = sni }
        if host.isEmpty { host = server }
        return VLESSHTTPUpgradeOptions(path: path, host: host)
    }
}

/// V2Ray HTTPUpgrade：GET + `Upgrade: websocket` / `Connection: Upgrade`，
/// 收到 101 之后直接搬原始字节，没有 WebSocket 帧。VLESS 请求头在 101 后发送。
enum VLESSHTTPUpgrade {
    static func open(conn: ProxyStream, path: String, host: String,
                     header: Data, queue: DispatchQueue,
                     completion: @escaping @Sendable
                     (Result<ProxyStream, Error>) -> Void) {
        let target = path.isEmpty ? "/" : path
        let request = "GET \(target) HTTP/1.1\r\n"
            + "Host: \(host)\r\n"
            + "Upgrade: websocket\r\n"
            + "Connection: Upgrade\r\n"
            + "User-Agent: SDP\r\n"
            + "\r\n"
        conn.send(Data(request.utf8)) { error in
            if let error { completion(.failure(error)); return }
            StreamRead.until(stream: conn, marker: Data("\r\n\r\n".utf8),
                             limit: 32 * 1024) { result in
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let (head, leftover)):
                    do {
                        try validate(head: head)
                        let buffered = VLESSBufferedStream(inner: conn,
                                                          prefix: leftover)
                        buffered.send(header) { error in
                            if let error {
                                buffered.cancel()
                                completion(.failure(error))
                                return
                            }
                            completion(.success(VLESSStream(inner: buffered)))
                        }
                    } catch {
                        completion(.failure(error))
                    }
                }
            }
        }
    }

    private static func validate(head: Data) throws {
        guard let text = String(data: head, encoding: .isoLatin1) else {
            throw DialerError.transport("vless httpupgrade 响应不是文本")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let status = lines.first else {
            throw DialerError.transport("vless httpupgrade 响应为空")
        }
        let parts = status.split(separator: " ")
        guard parts.count >= 2, Int(parts[1]) == 101 else {
            throw DialerError.rejected("vless httpupgrade 握手失败：\(status)")
        }
        var connection = ""
        var upgrade = ""
        for line in lines.dropFirst() {
            let pair = line.split(separator: ":", maxSplits: 1)
            guard pair.count == 2 else { continue }
            let name = pair[0].trimmingCharacters(in: .whitespaces).lowercased()
            let value = pair[1].trimmingCharacters(in: .whitespaces).lowercased()
            if name == "connection" { connection = value }
            if name == "upgrade" { upgrade = value }
        }
        guard connection.split(separator: ",")
            .map({ $0.trimmingCharacters(in: .whitespaces) })
            .contains("upgrade"), upgrade == "websocket" else {
            throw DialerError.rejected(
                "vless httpupgrade 响应缺少 Upgrade/Connection")
        }
    }
}

/// 已经消费过一段前缀字节的流；后续读写全部转发到 inner。
final class VLESSBufferedStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private var prefix: Data

    init(inner: ProxyStream, prefix: Data) {
        self.inner = inner
        self.prefix = prefix
    }

    var onFailure: ((Error) -> Void)? {
        get { inner.onFailure }
        set { inner.onFailure = newValue }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        inner.send(data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if !prefix.isEmpty {
            let n = min(max(1, maximumLength), prefix.count)
            let chunk = Data(prefix.prefix(n))
            prefix.removeFirst(n)
            completion(chunk, false, nil)
            return
        }
        inner.receive(maximumLength: maximumLength, completion: completion)
    }

    func finishSend() { inner.finishSend() }
    func cancel() { inner.cancel() }
}
