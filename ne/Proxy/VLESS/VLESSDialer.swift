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
                       "tlsmirror-opts", "mkcp-opts",
                       "mekya-opts", "kcp-opts"]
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
        let allowed = ["", "tcp", "ws", "grpc", "h2", "httpupgrade", "xhttp"]
        guard allowed.contains(network) else {
            // xhttp 等未实现 transport 由 StreamProxyEngine 的注册失败日志报告，
            // 这里不要依赖 NE 的 Diag，保持 standalone 自检可编译。
            return false
        }
        if unsupportedModifier(config: config, maps: maps) != nil {
            return false
        }
        // 通用 TLS 修饰器（mTLS / ECH / pinning / name-cert-verify）由
        // BoringTLSStream 实现；REALITY 用自写 TLS、明文节点没有 TLS 可修饰，
        // 这两种形态必须拒绝而不是静默忽略。
        let tlsModifiers = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                         maps: maps)
        if tlsModifiers.configError != nil { return false }
        if tlsModifiers.needsBoringTLS {
            if realityConfig(config: config, maps: maps) != nil { return false }
            if !config.bool("tls") { return false }
        }
        // early data 只在 ws 传输层实现；其它 network（tcp/h2/grpc/httpupgrade/
        // xhttp）上没有对应语义，配了就必须拒绝而不是静默忽略。
        let early = earlyData(config: config, maps: maps)
        if early.max < 0 { return false }
        if early.max > 0, network != "ws" { return false }
        if !early.headerName.isEmpty, early.max <= 0 { return false }
        // ws 的自定义 headers / early data 由传输层原生发送；取值不合法
        // （负数、超长、头名/头值含控制字符）必须拒绝而不是静默忽略。
        if network == "ws" {
            let wsOptions = WebSocketOptions.make(config: config, maps: maps,
                                                  server: config["server"] ?? "",
                                                  sni: config["sni"] ?? "")
            if wsOptions.validationError != nil { return false }
        }
        // gRPC gun 连接池：参数非法明确拒绝；REALITY 的自写 TLS 没有接入池
        // （池的建连工厂走 ProxyTransport，REALITY 是另一条 TLS 路径）。
        if network == "grpc" {
            let grpc = GRPCOptions.make(config: config, maps: maps)
            if grpc.rejection != nil { return false }
            if grpc.poolingRequested,
               realityConfig(config: config, maps: maps) != nil {
                return false
            }
        }
        guard let uuid = config["uuid"], VLESSUUID.bytes(uuid) != nil else { return false }
        let flow = (config["flow"] ?? "").lowercased()
        // mux 与 vision 的 Direct 互斥：mux 帧不是内层 TLS，不能进 Direct 路径。
        if muxConfig(config: config, maps: maps).enabled, flow == "xtls-rprx-vision" {
            return false
        }
        if network == "xhttp" {
            // 当前最小实现只做 stream-one（单请求双向 body）。Xray 默认
            // packet-up 需要多请求/包队列，不能假装支持。
            return xhttpUnsupportedReason(config: config, maps: maps) == nil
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

    struct XHTTPOptions {
        let path: String
        let host: String
        let method: String
        let noGRPCHeader: Bool
        let mode: String
    }

    /// XHTTP 的实际模式。空/auto 按 Xray 语义解析：
    /// REALITY 默认 stream-one，系统 TLS 默认 packet-up。
    static func xhttpMode(config: [String: String],
                          maps: [String: [String: String]],
                          reality: Bool) -> String {
        let opts = maps["xhttp-opts"] ?? [:]
        let raw = (opts["mode"] ?? config["xhttp-mode"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        if raw.isEmpty || raw == "auto" {
            return reality ? "stream-one" : "packet-up"
        }
        return raw
    }

    /// xhttp 支持的模式与前置条件；返回 nil 表示可用。
    static func xhttpUnsupportedReason(config: [String: String],
                                       maps: [String: [String: String]]) -> String? {
        let opts = maps["xhttp-opts"] ?? [:]
        let reality = maps["reality-opts"] != nil
        let mode = xhttpMode(config: config, maps: maps, reality: reality)
        if !["stream-one", "packet-up", "stream-up"].contains(mode) {
            return "vless xhttp 不支持 mode=\(mode)（支持 stream-one/packet-up/stream-up）"
        }
        if reality && mode != "stream-one" {
            return "vless xhttp 的 REALITY 目前只实现 stream-one，mode=\(mode) 未实现"
        }
        if !config.bool("tls") && !reality {
            return "vless xhttp 需要 TLS/REALITY；无 TLS 未实现"
        }
        // headers 在 Profile.maps 里是扁平编码（`headers.<Name>`）。
        if opts.keys.contains(where: { $0.hasPrefix("headers.") }) {
            return "vless xhttp 的 xhttp-opts.headers 未实现"
        }
        return nil
    }

    static func xhttpOptions(config: [String: String],
                             maps: [String: [String: String]],
                             server: String, sni: String,
                             reality: Bool) -> XHTTPOptions {
        let opts = maps["xhttp-opts"] ?? [:]
        let rawPath = (opts["path"] ?? config["xhttp-path"] ?? "/")
            .trimmingCharacters(in: .whitespaces)
        var path = rawPath
        var query = ""
        if let q = path.firstIndex(of: "?") {
            query = String(path[path.index(after: q)...])
            path = String(path[..<q])
        }
        if path.isEmpty { path = "/" }
        if !path.hasPrefix("/") { path = "/" + path }
        if !path.hasSuffix("/") { path += "/" }
        if !query.isEmpty { path += "?" + query }
        var host = (opts["host"] ?? config["xhttp-host"] ?? "").trimmingCharacters(in: .whitespaces)
        if host.isEmpty { host = sni }
        if host.isEmpty { host = server }
        let method = (opts["method"] ?? config["xhttp-method"] ?? "POST")
            .trimmingCharacters(in: .whitespaces).uppercased()
        let noGRPC = opts.bool("no-grpc-header") || config.bool("xhttp-no-grpc-header")
        return XHTTPOptions(path: path, host: host,
                            method: method.isEmpty ? "POST" : method,
                            noGRPCHeader: noGRPC,
                            mode: xhttpMode(config: config, maps: maps, reality: reality))
    }

    /// ws early data 配置。平铺字段与 `ws-opts` 内字段都接受（mihomo 语义）。
    static func earlyData(config: [String: String],
                          maps: [String: [String: String]]) -> (max: Int, headerName: String) {
        let ws = maps["ws-opts"] ?? [:]
        let rawMax = config["max-early-data"] ?? ws["max-early-data"] ?? ""
        let max = Int(rawMax.trimmingCharacters(in: .whitespaces)) ?? 0
        let header = (config["early-data-header-name"]
            ?? ws["early-data-header-name"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        return (max, header)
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
    /// 通用 TLS 修饰器与 REALITY/明文链路的组合错误（connect 时明确失败）。
    private let tlsModifiersError: String?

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
        let realityValue = Self.realityConfig(config: config, maps: maps)
        self.reality = realityValue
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
        let tlsModifiers = ProxyTLS.from(config: config, server: self.server, maps: maps)
        if let tlsError = tlsModifiers.configError {
            self.tlsModifiersError = "vless TLS 修饰器配置无效：\(tlsError)"
        } else if tlsModifiers.needsBoringTLS && realityValue != nil {
            self.tlsModifiersError = "vless REALITY 的 TLS 不支持 mTLS/ECH/pinning/name-cert-verify"
        } else if tlsModifiers.needsBoringTLS && !config.bool("tls") {
            self.tlsModifiersError = "vless 配置了 TLS 修饰器但没有 tls: true"
        } else {
            self.tlsModifiersError = nil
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
        if let tlsModifiersError {
            completion(.failure(DialerError.badConfig(tlsModifiersError)))
            return
        }
        let allowed = ["tcp", "ws", "grpc", "h2", "httpupgrade", "xhttp"]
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
        let early = Self.earlyData(config: config, maps: maps)
        if early.max < 0 {
            completion(.failure(DialerError.badConfig(
                "vless max-early-data 不能为负：\(early.max)")))
            return
        }
        if early.max > 0, network != "ws" {
            completion(.failure(DialerError.badConfig(
                "vless 的 early data 只在 network=ws 实现，当前 network=\(network)")))
            return
        }
        if !early.headerName.isEmpty, early.max <= 0 {
            completion(.failure(DialerError.badConfig(
                "vless 配了 early-data-header-name 但没有 max-early-data")))
            return
        }
        if network == "ws",
           let wsError = WebSocketOptions.make(config: config, maps: maps,
                                               server: server,
                                               sni: config["sni"] ?? "").validationError {
            completion(.failure(DialerError.badConfig(wsError)))
            return
        }
        if network == "grpc" {
            let grpc = GRPCOptions.make(config: config, maps: maps)
            if let rejection = grpc.rejection {
                completion(.failure(DialerError.badConfig(rejection)))
                return
            }
            if grpc.poolingRequested, reality != nil {
                completion(.failure(DialerError.badConfig(
                    "vless REALITY + gRPC 连接池未实现（池的建连工厂走"
                    + " ProxyTransport，REALITY 是自写 TLS 路径）")))
                return
            }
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

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    /// 能否在已有代理流上完成 VLESS 握手（dialer-proxy / underlying-proxy）。
    ///
    /// REALITY 是自写的 TLS 1.3，只能在裸 socket 上握手；vision 需要接管
    /// 内层 TLS 的字节；mux 走独立连接池——这三种都不支持叠加在别的流上。
    /// 其余 tcp/ws/grpc/h2 都可以在已有流上重新封装，明确支持。
    var supportsChaining: Bool {
        guard !muxEnabled, flow.isEmpty else { return false }
        guard reality == nil, tlsModifiersError == nil else { return false }
        guard ["tcp", "ws", "grpc", "h2"].contains(network) else { return false }
        // gun 连接池的底层连接由池创建/复用，没法接在「已有的前置流」上；
        // 这种组合明确不支持链式，而不是等到连接时才报错。
        if network == "grpc", TransportLayer.grpcPoolingEnabled(config: config,
                                                                maps: maps) {
            return false
        }
        return true
    }

    /// 在已有代理流上做 VLESS 握手。
    ///
    /// base 已经通过前置代理到达**本节点的服务器**；这里只做本节点自己的
    /// TLS（可选）+ ws/grpc/h2 传输封装 + VLESS 请求头，然后返回 VLESSStream。
    /// 不支持 REALITY / vision / mux / httpupgrade / xhttp：它们各自需要
    /// 裸 socket 或独立连接，明确报错而不是降级成别的形态。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        // 这两个闭包会被带进 @Sendable 的传输层回调里，必须显式 @Sendable。
        let reject: @Sendable (String) -> Void = { message in
            base.cancel()
            completion(.failure(DialerError.badConfig("vless 链式拨号：\(message)")))
        }
        guard supportsChaining else {
            reject("network=\(network) / reality / mux / vision 形态不支持")
            return
        }
        guard VLESSUUID.bytes(uuid) != nil else {
            reject("需要合法 UUID")
            return
        }
        guard let header = VLESSRequest.encode(uuid: VLESSUUID.bytes(uuid) ?? [],
                                              command: 0x01, host: host,
                                              port: targetPort,
                                              addons: VLESSAddons.none) else {
            reject("目标地址过长")
            return
        }
        var tlsOptions: ProxyTLS?
        if config.bool("tls") {
            tlsOptions = ProxyTLS.from(config: config, server: server, maps: maps)
            if network == "grpc" || network == "h2" {
                tlsOptions?.alpn = ["h2"]
            }
            if network == "ws",
               let hostHeader = WebSocketOptions.hostHeader(config: config, maps: maps) {
                tlsOptions?.serverName = hostHeader
            }
        }
        // TLS 之上的传输封装：与 connectLegacy 同一套，只是底层流来自前置代理。
        let request = Data(header)
        let config = self.config
        let maps = self.maps
        let server = self.server
        let sni = tlsOptions?.serverName ?? ""
        let scheme = tlsOptions == nil ? "http" : "https"
        let wrapAndSend: @Sendable (ProxyStream) -> Void = { stream in
            TransportLayer.wrap(conn: stream, config: config, maps: maps,
                                server: server, sni: sni, scheme: scheme,
                                queue: queue) { wrapped in
                switch wrapped {
                case .failure(let error):
                    reject(error.localizedDescription)
                case .success(let inner):
                    inner.send(request) { error in
                        if let error {
                            inner.cancel()
                            completion(.failure(error))
                        } else {
                            completion(.success(VLESSStream(inner: inner)))
                        }
                    }
                }
            }
        }
        guard let tlsOptions else {
            wrapAndSend(base)
            return
        }
        guard !tlsOptions.needsBoringTLS else {
            reject("mTLS / ECH / pinning / name-cert-verify 无法在链式流上执行")
            return
        }
        TLSOverStream.connect(base: base, serverName: tlsOptions.serverName,
                              skipVerify: tlsOptions.skipVerify,
                              alpn: tlsOptions.alpn, queue: queue) { result in
            switch result {
            case .failure(let error):
                reject(error.localizedDescription)
            case .success(let stream):
                wrapAndSend(stream)
            }
        }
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
        if let tlsModifiersError {
            completion(.failure(DialerError.badConfig(tlsModifiersError)))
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
                                      headers: opts.headers,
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
            if self.network == "xhttp" {
                self.openXHTTP(base: adapter, tls: nil, header: Data(header),
                               sni: sni, reality: true, queue: queue) { result in
                    if case .failure = result { stream.cancel() }
                    finish(result)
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
        case "xhttp": required = "h2"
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

    /// XHTTP：stream-one / stream-up / packet-up。
    ///
    /// stream-one 用一条 HTTP/2 请求双向承载；stream-up 用 GET 下载 + POST 上传；
    /// packet-up 用 GET 下载 + 多个带 seq 的 POST 上传。后两种在独立
    /// TLS/H2 连接上打开请求（协议允许跨连接共享 session）；先保证语义正确，
    /// 连接复用/xmux 后续再优化。
    private func openXHTTP(base: ProxyStream, tls: ProxyTLS?, header: Data,
                           sni: String, reality: Bool,
                           queue: DispatchQueue,
                           completion: @escaping @Sendable
                           (Result<ProxyStream, Error>) -> Void) {
        let opts = Self.xhttpOptions(config: config, maps: maps,
                                     server: server, sni: sni, reality: reality)
        if let reason = Self.xhttpUnsupportedReason(config: config, maps: maps) {
            completion(.failure(DialerError.badConfig(reason)))
            return
        }
        let baseHeaders = xhttpHeaders(opts: opts, upload: false)
        let uploadHeaders = xhttpHeaders(opts: opts, upload: true)

        switch opts.mode {
        case "stream-one":
            VLESSXHTTPH2Stream.open(conn: base, path: opts.path, host: opts.host,
                                    method: opts.method, headers: uploadHeaders,
                                    queue: queue) { result in
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let stream):
                    stream.send(header) { error in
                        if let error {
                            stream.cancel()
                            completion(.failure(error))
                        } else {
                            completion(.success(VLESSStream(inner: stream)))
                        }
                    }
                }
            }
        case "stream-up":
            openXHTTPStreamUp(base: base, tls: tls, header: header, opts: opts,
                              baseHeaders: baseHeaders, uploadHeaders: uploadHeaders,
                              queue: queue, completion: completion)
        case "packet-up":
            openXHTTPPacketUp(base: base, tls: tls, header: header, opts: opts,
                              baseHeaders: baseHeaders, uploadHeaders: uploadHeaders,
                              queue: queue, completion: completion)
        default:
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "vless xhttp 不支持 mode=\(opts.mode)")))
        }
    }

    private func xhttpHeaders(opts: XHTTPOptions,
                              upload: Bool) -> [(String, String)] {
        let padding = String(repeating: "X", count: 100)
        let separator = opts.path.contains("?") ? "&" : "?"
        var headers: [(String, String)] = [
            ("user-agent", "SDP"),
            ("referer", "https://\(opts.host)\(opts.path)\(separator)x_padding=\(padding)"),
        ]
        if upload && !opts.noGRPCHeader {
            headers.append(("content-type", "application/grpc"))
        }
        return headers
    }

    private func makeXHTTPUploadConnection(tls: ProxyTLS?,
                                          queue: DispatchQueue,
                                          completion: @escaping @Sendable
                                          (Result<ProxyStream, Error>) -> Void) {
        guard let tls else {
            completion(.failure(DialerError.badConfig(
                "vless xhttp upload 需要 TLS/REALITY 连接")))
            return
        }
        ProxyTransport.connectStream(server: server, port: port, tls: tls,
                                     queue: queue, completion: completion)
    }

    fileprivate static func xhttpSessionPath(_ base: String, session: String,
                                             seq: Int?) -> String {
        var path = base
        var query = ""
        if let q = path.firstIndex(of: "?") {
            query = String(path[path.index(after: q)...])
            path = String(path[..<q])
        }
        if !path.hasSuffix("/") { path += "/" }
        path += session
        if let seq { path += "/\(seq)" }
        if !query.isEmpty { path += "?" + query }
        return path
    }

    private func openXHTTPStreamUp(base: ProxyStream, tls: ProxyTLS?, header: Data,
                                   opts: XHTTPOptions,
                                   baseHeaders: [(String, String)],
                                   uploadHeaders: [(String, String)],
                                   queue: DispatchQueue,
                                   completion: @escaping @Sendable
                                   (Result<ProxyStream, Error>) -> Void) {
        let session = UUID().uuidString.lowercased()
        let getPath = Self.xhttpSessionPath(opts.path, session: session, seq: nil)
        VLESSXHTTPH2Stream.open(conn: base, path: getPath, host: opts.host,
                                method: "GET", headers: baseHeaders,
                                queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let download):
                download.finishSend()
                self.makeXHTTPUploadConnection(tls: tls, queue: queue) { up in
                    switch up {
                    case .failure(let error):
                        download.cancel(); completion(.failure(error))
                    case .success(let uploadConn):
                        let uploadPath = Self.xhttpSessionPath(
                            opts.path, session: session, seq: nil)
                        VLESSXHTTPH2Stream.open(
                            conn: uploadConn, path: uploadPath, host: opts.host,
                            method: opts.method, headers: uploadHeaders,
                            queue: queue
                        ) { upResult in
                            switch upResult {
                            case .failure(let error):
                                download.cancel(); completion(.failure(error))
                            case .success(let upload):
                                upload.send(header) { error in
                                    if let error {
                                        upload.cancel(); download.cancel()
                                        completion(.failure(error))
                                        return
                                    }
                                    completion(.success(VLESSXHTTPDuplexStream(
                                        upload: upload,
                                        download: VLESSStream(inner: download))))
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private func openXHTTPPacketUp(base: ProxyStream, tls: ProxyTLS?, header: Data,
                                   opts: XHTTPOptions,
                                   baseHeaders: [(String, String)],
                                   uploadHeaders: [(String, String)],
                                   queue: DispatchQueue,
                                   completion: @escaping @Sendable
                                   (Result<ProxyStream, Error>) -> Void) {
        let session = UUID().uuidString.lowercased()
        let getPath = Self.xhttpSessionPath(opts.path, session: session, seq: nil)
        VLESSXHTTPH2Stream.open(conn: base, path: getPath, host: opts.host,
                                method: "GET", headers: baseHeaders,
                                queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let download):
                download.finishSend()
                let openUpload: (@Sendable (@escaping @Sendable
                                 (Result<ProxyStream, Error>) -> Void) -> Void) = {
                    [self] done in
                    self.makeXHTTPUploadConnection(tls: tls, queue: queue, completion: done)
                }
                let packet = VLESSXHTTPPacketStream(
                    download: VLESSStream(inner: download),
                    opts: opts, session: session, queue: queue,
                    openUpload: openUpload)
                packet.send(header) { error in
                    if let error {
                        packet.cancel()
                        completion(.failure(error))
                    } else {
                        completion(.success(packet))
                    }
                }
            }
        }
    }

    /// 非 REALITY 路径：TLS（默认系统 TLS；带 mTLS/ECH/pinning 等修饰器时由
    /// connectStream 走 BoringTLS）+ 可选的 ws/grpc 封装。
    private func connectLegacy(header: Data, queue: DispatchQueue,
                               completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        var tls = config.bool("tls")
            ? ProxyTLS.from(config: config, server: server, maps: maps) : nil
        if network == "grpc" || network == "h2" { tls?.alpn = ["h2"] }
        // mihomo：没有显式 servername 时，ws headers 的 Host 是 TLS SNI 的默认值。
        if network == "ws", tls != nil,
           let hostHeader = WebSocketOptions.hostHeader(config: config, maps: maps) {
            tls?.serverName = hostHeader
        }
        if network == "xhttp" { tls?.alpn = ["h2"] }
        if network == "httpupgrade" { tls?.alpn = ["http/1.1"] }
        let tlsOptions = tls
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            // gun 连接池：底层连接由池按需创建/复用，这里只提供建连工厂。
            let base = GRPCBaseFactory(
                key: TransportLayer.grpcBaseKey(server: server, port: port,
                                                tls: tlsOptions),
                open: { [server, port, tlsOptions] baseQueue, done in
                    ProxyTransport.connectStream(server: server, port: port,
                                                 tls: tlsOptions, queue: baseQueue,
                                                 completion: done)
                })
            TransportLayer.openPooledGRPC(
                config: config, maps: maps, server: server,
                sni: tlsOptions?.serverName ?? "",
                scheme: tlsOptions == nil ? "http" : "https",
                base: base, queue: queue
            ) { wrapped in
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
            return
        }
        ProxyTransport.connectStream(server: server, port: port, tls: tlsOptions,
                                     queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let base):
                if self.network == "httpupgrade" {
                    let opts = VLESSHTTPUpgradeOptions.make(
                        config: self.config, maps: self.maps,
                        server: self.server, sni: tlsOptions?.serverName ?? "")
                    VLESSHTTPUpgrade.open(conn: base, path: opts.path, host: opts.host,
                                          headers: opts.headers,
                                          header: header, queue: queue,
                                          completion: completion)
                    return
                }
                if self.network == "xhttp" {
                    self.openXHTTP(base: base, tls: tlsOptions, header: header,
                                   sni: tlsOptions?.serverName ?? "",
                                   reality: false, queue: queue,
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
    /// ws-opts.headers 同样适用于 httpupgrade（mihomo 里两者共用 WSOpts）。
    let headers: [(String, String)]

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
        let ws = maps["ws-opts"] ?? [:]
        var headers: [(String, String)] = []
        for key in ws.keys.sorted() where key.hasPrefix("headers.") {
            let name = String(key.dropFirst("headers.".count))
            guard !name.isEmpty, name.lowercased() != "host" else { continue }
            headers.append((name, ws[key] ?? ""))
        }
        return VLESSHTTPUpgradeOptions(path: path, host: host, headers: headers)
    }
}

/// V2Ray HTTPUpgrade：GET + `Upgrade: websocket` / `Connection: Upgrade`，
/// 收到 101 之后直接搬原始字节，没有 WebSocket 帧。VLESS 请求头在 101 后发送。
enum VLESSHTTPUpgrade {
    static func open(conn: ProxyStream, path: String, host: String,
                     headers: [(String, String)] = [],
                     header: Data, queue: DispatchQueue,
                     completion: @escaping @Sendable
                     (Result<ProxyStream, Error>) -> Void) {
        let target = path.isEmpty ? "/" : path
        var extraHeaders = ""
        var hasUserAgent = false
        for (name, value) in headers {
            if name.lowercased() == "user-agent" { hasUserAgent = true }
            extraHeaders += "\(name): \(value)\r\n"
        }
        let userAgent = hasUserAgent ? "" : "User-Agent: SDP\r\n"
        let request = "GET \(target) HTTP/1.1\r\n"
            + "Host: \(host)\r\n"
            + "Upgrade: websocket\r\n"
            + "Connection: Upgrade\r\n"
            + userAgent
            + extraHeaders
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

/// VLESS XHTTP 的最小 HTTP/2 流。只做这一条 stream 需要的帧：
/// preface/SETTINGS、HEADERS、DATA、WINDOW_UPDATE、RST/GOAWAY。
/// HPACK 只发 literal（不压缩），但正确处理 >127 字节的字符串长度。
private final class VLESSXHTTPH2Stream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var sendQueue: [(Data, (Error?) -> Void)] = []
    private var connWindow = 65535 + 8 * 1024 * 1024
    private var streamWindow = 65535
    private var peerWindow = 65535
    private var maxFrame = 16384
    private var sendEof = false
    private var endSent = false
    private var inbound = Data()
    private var raw = Data()
    private var pending: ((Data?, Bool, Error?) -> Void)?
    private var pendingMax = 0
    private var reading = false
    private var eof = false
    private var failed: Error?
    private var closed = false
    private var onFailureStorage: ((Error) -> Void)?

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return onFailureStorage }
        set {
            lock.lock(); let err = failed; onFailureStorage = newValue; lock.unlock()
            if let err { newValue?(err) }
        }
    }

    private init(inner: ProxyStream, queue: DispatchQueue) {
        self.inner = inner
        self.queue = queue
        inner.onFailure = { [weak self] error in self?.fail(error) }
    }

    static func open(conn: ProxyStream, path: String, host: String,
                     method: String, headers: [(String, String)],
                     queue: DispatchQueue,
                     completion: @escaping @Sendable
                     (Result<ProxyStream, Error>) -> Void) {
        let stream = VLESSXHTTPH2Stream(inner: conn, queue: queue)
        var initial = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        initial.append(Self.frame(type: 0x4, flags: 0, stream: 0, payload: Data()))
        initial.append(Self.frame(type: 0x8, flags: 0, stream: 0,
                             payload: Self.uint32(8 * 1024 * 1024)))
        let fields: [(String, String)] = [
            (":method", method), (":scheme", "https"),
            (":path", path), (":authority", host),
        ] + headers
        initial.append(Self.frame(type: 0x1, flags: 0x4, stream: 1,
                             payload: headerBlock(fields)))
        conn.send(initial) { error in
            if let error { completion(.failure(error)); return }
            completion(.success(stream))
            queue.async { stream.pump() }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        if closed || failed != nil || sendEof {
            lock.unlock(); completion(DialerError.transport("vless xhttp H2 写侧已关闭")); return
        }
        guard !data.isEmpty else { lock.unlock(); completion(nil); return }
        sendQueue.append((data, completion))
        lock.unlock()
        flushSend()
    }

    func finishSend() {
        lock.lock(); sendEof = true; lock.unlock()
        flushSend()
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if !inbound.isEmpty {
            let n = min(max(1, maximumLength), inbound.count)
            let chunk = Data(inbound.prefix(n)); inbound.removeFirst(n)
            lock.unlock(); completion(chunk, false, nil); return
        }
        if let failed { lock.unlock(); completion(nil, false, failed); return }
        if eof { lock.unlock(); completion(nil, true, nil); return }
        if pending != nil {
            lock.unlock()
            completion(nil, false, DialerError.transport("vless xhttp H2 同时只允许一个 receive"))
            return
        }
        pending = completion; pendingMax = maximumLength
        lock.unlock()
        pump()
    }

    func cancel() {
        lock.lock(); if closed { lock.unlock(); return }; closed = true
        let q = sendQueue; sendQueue.removeAll(); lock.unlock()
        for (_, c) in q { c(DialerError.transport("vless xhttp H2 已取消")) }
        inner.send(Self.frame(type: 0x3, flags: 0, stream: 1, payload: Self.uint32(8)), completion: { _ in })
        inner.cancel()
    }

    private func flushSend() {
        lock.lock()
        guard failed == nil, !closed, !endSent else { lock.unlock(); return }
        while !sendQueue.isEmpty {
            let (data, completion) = sendQueue[0]
            let allowance = min(connWindow, streamWindow)
            let n = min(data.count, min(maxFrame, allowance))
            if n <= 0 { lock.unlock(); return }
            let chunk = Data(data.prefix(n))
            let last = n == data.count && sendEof
            connWindow -= n; streamWindow -= n
            if n == data.count { sendQueue.removeFirst() }
            else { sendQueue[0] = (Data(data.dropFirst(n)), completion) }
            let flags: UInt8 = last ? 0x1 : 0
            let f = Self.frame(type: 0x0, flags: flags, stream: 1, payload: chunk)
            if last { endSent = true }
            lock.unlock()
            inner.send(f) { [weak self] error in
                if let error { self?.fail(error); return }
                if n == data.count { completion(nil) }
            }
            lock.lock()
        }
        if sendEof && sendQueue.isEmpty && !endSent {
            endSent = true
            lock.unlock()
            inner.send(Self.frame(type: 0x0, flags: 0x1, stream: 1, payload: Data()), completion: { _ in })
            return
        }
        lock.unlock()
    }

    private func pump() {
        lock.lock()
        guard !closed, failed == nil, !reading else { lock.unlock(); return }
        if eof {
            // 对端已经关闭：不要再 read，否则底层可能立刻重复返回 done，
            // parseFrames → pump 形成忙循环。有 pending 且无缓冲时直接 EOF。
            let p = (pending != nil && inbound.isEmpty) ? pending : nil
            if p != nil { pending = nil }
            lock.unlock()
            p?(nil, true, nil)
            return
        }
        // 必须一直读控制帧（WINDOW_UPDATE/SETTINGS），不能只在 receive
        // 挂起时才读；否则 64KB 上传会在 65535 窗口处等不到窗口更新。
        if pending == nil && inbound.count >= 1024 * 1024 { lock.unlock(); return }
        reading = true
        lock.unlock()
        inner.receive(maximumLength: 64 * 1024) { [weak self] data, done, error in
            guard let self else { return }
            self.queue.async {
                self.lock.lock(); self.reading = false
                if let error { self.lock.unlock(); self.fail(error); return }
                if let data, !data.isEmpty { self.raw.append(data) }
                if done { self.eof = true }
                self.lock.unlock()
                self.parseFrames()
            }
        }
    }

    private func parseFrames() {
        lock.lock()
        guard failed == nil, !closed else { lock.unlock(); return }
        var frames: [(type: UInt8, flags: UInt8, stream: UInt32, payload: Data)] = []
        while raw.count >= 9 {
            let length = Int(raw[raw.startIndex]) << 16
                | Int(raw[raw.startIndex + 1]) << 8 | Int(raw[raw.startIndex + 2])
            guard length <= 16 * 1024 * 1024, raw.count >= 9 + length else { break }
            let type = raw[raw.startIndex + 3]
            let flags = raw[raw.startIndex + 4]
            let streamID = (UInt32(raw[raw.startIndex + 5]) << 24
                | UInt32(raw[raw.startIndex + 6]) << 16
                | UInt32(raw[raw.startIndex + 7]) << 8
                | UInt32(raw[raw.startIndex + 8])) & 0x7FFF_FFFF
            let payload = Data(raw[(raw.startIndex + 9)..<(raw.startIndex + 9 + length)])
            raw.removeFirst(9 + length)
            frames.append((type, flags, streamID, payload))
        }
        if eof && raw.isEmpty && inbound.isEmpty && pending != nil {
            let p = pending; pending = nil; lock.unlock(); p?(nil, true, nil); return
        }
        lock.unlock()
        for (type, flags, stream, payload) in frames {
            switch type {
            case 0x0: // DATA
                lock.lock()
                if !payload.isEmpty {
                    inbound.append(payload)
                    sendWindow(stream: 0, n: payload.count)
                    sendWindow(stream: 1, n: payload.count)
                }
                let end = flags & 0x1 != 0
                if end { eof = true }
                if let p = pending, !inbound.isEmpty {
                    let max = max(1, pendingMax)
                    let n = min(max, inbound.count)
                    let chunk = Data(inbound.prefix(n)); inbound.removeFirst(n)
                    pending = nil; lock.unlock()
                    p(chunk, false, nil)
                } else {
                    lock.unlock()
                    if end { deliverEOF() }
                }
            case 0x1: // HEADERS; 响应状态不解析（200 才发 DATA）
                if flags & 0x1 != 0 { lock.lock(); eof = true; lock.unlock(); deliverEOF() }
            case 0x4: // SETTINGS
                lock.lock()
                var i = payload.startIndex
                while i + 6 <= payload.endIndex {
                    let id = UInt16(payload[i]) << 8 | UInt16(payload[i + 1])
                    let v = Int(UInt32(payload[i+2]) << 24 | UInt32(payload[i+3]) << 16
                        | UInt32(payload[i+4]) << 8 | UInt32(payload[i+5]))
                    if id == 4 { streamWindow += v - peerWindow; peerWindow = v }
                    if id == 5 { maxFrame = max(16384, v) }
                    i += 6
                }
                lock.unlock()
                if flags & 0x1 == 0 { inner.send(Self.frame(type: 0x4, flags: 0x1, stream: 0, payload: Data()), completion: { _ in }) }
            case 0x6: // PING：必须回 ACK，否则服务端会在几秒后关闭连接
                if flags & 0x1 == 0 {
                    inner.send(Self.frame(type: 0x6, flags: 0x1, stream: 0,
                                          payload: payload), completion: { _ in })
                }
            case 0x8: // WINDOW_UPDATE
                lock.lock()
                if payload.count >= 4 {
                    let inc = Int(UInt32(payload[payload.startIndex] & 0x7f) << 24
                        | UInt32(payload[payload.startIndex+1]) << 16
                        | UInt32(payload[payload.startIndex+2]) << 8
                        | UInt32(payload[payload.startIndex+3]))
                    // WINDOW_UPDATE 必须按 stream ID 更新对应窗口：
                    // stream 0 是连接级，stream 1 是本请求流。把两者都加
                    // 会让发送量超过服务端真实窗口，1MB 传输时被 RST/EOF。
                    if inc > 0 {
                        if stream == 0 { connWindow += inc }
                        else if stream == 1 { streamWindow += inc }
                    }
                }
                lock.unlock()
                flushSend()
            case 0x3, 0x7:
                fail(DialerError.transport("vless xhttp H2 流被重置/GOAWAY"))
            default: break
            }
        }
        // 一次底层 read 只拿到 SETTINGS/少量帧时，必须继续读；否则
        // 后续 HEADERS/DATA 永远到不了（表现为 receive 超时）。
        pump()
    }

    private func deliverEOF() {
        lock.lock(); let p = pending; pending = nil; lock.unlock()
        p?(nil, true, nil)
    }

    private func fail(_ error: Error) {
        lock.lock()
        guard failed == nil else { lock.unlock(); return }
        failed = error; let p = pending; pending = nil; let handler = onFailureStorage
        let q = sendQueue; sendQueue.removeAll()
        lock.unlock()
        p?(nil, false, error)
        for (_, c) in q { c(error) }
        handler?(error)
        inner.cancel()
    }

    private func sendWindow(stream: UInt32, n: Int) {
        guard n > 0 else { return }
        inner.send(Self.frame(type: 0x8, flags: 0, stream: stream, payload: Self.uint32(n)), completion: { _ in })
    }

    private static func frame(type: UInt8, flags: UInt8, stream: UInt32,
                              payload: Data) -> Data {
        var out = Data()
        let n = payload.count
        out.append(UInt8((n >> 16) & 0xff)); out.append(UInt8((n >> 8) & 0xff))
        out.append(UInt8(n & 0xff)); out.append(type); out.append(flags)
        var s = stream.bigEndian
        withUnsafeBytes(of: &s) { out.append(contentsOf: $0) }
        out.append(payload)
        return out
    }

    private static func uint32(_ v: Int) -> Data {
        var x = UInt32(v).bigEndian
        return withUnsafeBytes(of: &x) { Data($0) }
    }

    private static func headerBlock(_ fields: [(String, String)]) -> Data {
        var out = Data()
        for (name, value) in fields {
            out.append(0x00) // literal without indexing, new name
            appendString(name, to: &out); appendString(value, to: &out)
        }
        return out
    }

    private static func appendString(_ text: String, to out: inout Data) {
        let bytes = Array(text.utf8)
        appendInteger(bytes.count, prefix: 7, first: 0x00, to: &out)
        out.append(contentsOf: bytes)
    }

    private static func appendInteger(_ value: Int, prefix: Int, first: UInt8,
                                      to out: inout Data) {
        let maxValue = (1 << prefix) - 1
        if value < maxValue { out.append(first | UInt8(value)); return }
        out.append(first | UInt8(maxValue))
        var v = value - maxValue
        while v >= 128 { out.append(UInt8((v & 0x7f) | 0x80)); v >>= 7 }
        out.append(UInt8(v))
    }
}

// MARK: - stream-up / packet-up 组合流

private final class VLESSResultBox<T>: @unchecked Sendable {
    var value: T?
}

/// stream-up：upload 走一条 POST 请求流，download 走 GET；VLESS 响应头由
/// 外层 `VLESSStream` 剥掉。
private final class VLESSXHTTPDuplexStream: ProxyStream, @unchecked Sendable {
    private let upload: ProxyStream
    private let download: ProxyStream
    private let lock = NSLock()
    private var closed = false
    private var failedStorage: Error?
    private var onFailureStorage: ((Error) -> Void)?

    init(upload: ProxyStream, download: ProxyStream) {
        self.upload = upload
        self.download = download
        upload.onFailure = { [weak self] error in self?.fail(error) }
        download.onFailure = { [weak self] error in self?.fail(error) }
    }

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return onFailureStorage }
        set {
            lock.lock(); let failed = failedStorage; onFailureStorage = newValue; lock.unlock()
            if let failed { newValue?(failed) }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock(); let failed = failedStorage; let isClosed = closed; lock.unlock()
        if let failed { completion(failed); return }
        if isClosed { completion(DialerError.transport("vless xhttp stream-up 已关闭")); return }
        upload.send(data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        download.receive(maximumLength: maximumLength, completion: completion)
    }

    func finishSend() { upload.finishSend() }

    func cancel() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let handler = onFailureStorage
        let failed = failedStorage
        lock.unlock()
        upload.cancel()
        download.cancel()
        _ = handler; _ = failed
    }

    private func fail(_ error: Error) {
        lock.lock()
        guard failedStorage == nil else { lock.unlock(); return }
        failedStorage = error
        let handler = onFailureStorage
        lock.unlock()
        upload.cancel()
        download.cancel()
        handler?(error)
    }
}

/// packet-up：download 是一条 GET 流，upload 是多个带 seq 的 POST。
/// 每个 POST 在独立 TLS/H2 连接上完成；先保证协议正确，后续再做连接复用。
private final class VLESSXHTTPPacketStream: ProxyStream, @unchecked Sendable {
    private let download: ProxyStream
    private let opts: VLESSDialer.XHTTPOptions
    private let session: String
    private let queue: DispatchQueue
    private let openUpload: (@Sendable (@escaping @Sendable
                              (Result<ProxyStream, Error>) -> Void) -> Void)
    private let uploadQueue = DispatchQueue(label: "vless.xhttp.packet.upload")
    private let callbackQueue = DispatchQueue(label: "vless.xhttp.packet.callback")
    private let lock = NSLock()
    private var jobs: [(Data, (Error?) -> Void)] = []
    private var draining = false
    private var finished = false
    private var closed = false
    private var failedStorage: Error?
    private var seq = 0
    private var onFailureStorage: ((Error) -> Void)?
    private static let chunkSize = 32 * 1024

    init(download: ProxyStream, opts: VLESSDialer.XHTTPOptions,
         session: String, queue: DispatchQueue,
         openUpload: @escaping @Sendable (@escaping @Sendable
                    (Result<ProxyStream, Error>) -> Void) -> Void) {
        self.download = download
        self.opts = opts
        self.session = session
        self.queue = queue
        self.openUpload = openUpload
        download.onFailure = { [weak self] error in self?.fail(error) }
    }

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return onFailureStorage }
        set {
            lock.lock(); let failed = failedStorage; onFailureStorage = newValue; lock.unlock()
            if let failed { newValue?(failed) }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        if let failedStorage { let e = failedStorage; lock.unlock(); completion(e); return }
        if closed || finished {
            lock.unlock(); completion(DialerError.transport("vless xhttp packet-up 写侧已关闭"))
            return
        }
        jobs.append((data, completion))
        lock.unlock()
        drain()
    }

    func finishSend() {
        lock.lock()
        if !finished { finished = true }
        lock.unlock()
        drain()
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        download.receive(maximumLength: maximumLength, completion: completion)
    }

    func cancel() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let jobs = self.jobs
        self.jobs.removeAll()
        lock.unlock()
        for (_, c) in jobs { c(DialerError.transport("vless xhttp packet-up 已取消")) }
        download.cancel()
    }

    private func drain() {
        lock.lock()
        guard !draining, !jobs.isEmpty else { lock.unlock(); return }
        draining = true
        lock.unlock()
        uploadQueue.async { [weak self] in self?.processNext() }
    }

    private func processNext() {
        lock.lock()
        if let failedStorage {
            let jobs = self.jobs; self.jobs.removeAll(); draining = false; lock.unlock()
            for (_, c) in jobs { c(failedStorage) }
            return
        }
        guard !jobs.isEmpty else { draining = false; lock.unlock(); return }
        let (data, completion) = jobs.removeFirst()
        lock.unlock()

        var error: Error?
        var offset = 0
        while offset < data.count {
            if isClosed || failedStorage != nil { break }
            let end = min(offset + Self.chunkSize, data.count)
            let chunk = Data(data[offset..<end])
            let seq: Int
            lock.lock(); seq = self.seq; self.seq += 1; lock.unlock()
            if let e = post(chunk: chunk, seq: seq) { error = e; break }
            offset = end
        }
        completion(error)
        if let error {
            fail(error)
            return
        }
        processNext()
    }

    private func post(chunk: Data, seq: Int) -> Error? {
        let connectSem = DispatchSemaphore(value: 0)
        let connectBox = VLESSResultBox<Result<ProxyStream, Error>>()
        openUpload { result in
            connectBox.value = result
            connectSem.signal()
        }
        guard connectSem.wait(timeout: .now() + 15) == .success,
              let connectResult = connectBox.value else {
            return DialerError.transport("vless xhttp packet-up 上传连接超时")
        }
        let conn: ProxyStream
        switch connectResult {
        case .failure(let error): return error
        case .success(let stream): conn = stream
        }
        let path = VLESSDialer.xhttpSessionPath(opts.path, session: session, seq: seq)
        var headers: [(String, String)] = [
            ("user-agent", "SDP"),
            ("referer", referer),
            ("content-length", "\(chunk.count)"),
        ]
        if !opts.noGRPCHeader { headers.append(("content-type", "application/grpc")) }
        let openSem = DispatchSemaphore(value: 0)
        let openedBox = VLESSResultBox<Result<ProxyStream, Error>>()
        VLESSXHTTPH2Stream.open(conn: conn, path: path, host: opts.host,
                                method: opts.method, headers: headers,
                                queue: callbackQueue) { result in
            openedBox.value = result
            openSem.signal()
        }
        guard openSem.wait(timeout: .now() + 15) == .success,
              let opened = openedBox.value else {
            conn.cancel()
            return DialerError.transport("vless xhttp packet-up POST 打开超时")
        }
        let request: ProxyStream
        switch opened {
        case .failure(let error): conn.cancel(); return error
        case .success(let stream): request = stream
        }
        let sendSem = DispatchSemaphore(value: 0)
        let sendBox = VLESSResultBox<Error>()
        request.send(chunk) { error in sendBox.value = error; sendSem.signal() }
        guard sendSem.wait(timeout: .now() + 15) == .success else {
            request.cancel(); return DialerError.transport("vless xhttp packet-up POST 发送超时")
        }
        if let sendError = sendBox.value { request.cancel(); return sendError }
        request.finishSend()
        let eofSem = DispatchSemaphore(value: 0)
        let eofBox = VLESSResultBox<Error>()
        request.receive(maximumLength: 1) { _, done, error in
            if error != nil || done { eofBox.value = error; eofSem.signal() }
        }
        guard eofSem.wait(timeout: .now() + 15) == .success else {
            request.cancel(); return DialerError.transport("vless xhttp packet-up POST 响应超时")
        }
        request.cancel()
        return eofBox.value
    }

    private var referer: String {
        let padding = String(repeating: "X", count: 100)
        let separator = opts.path.contains("?") ? "&" : "?"
        return "https://\(opts.host)\(opts.path)\(separator)x_padding=\(padding)"
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }; return closed
    }

    private func fail(_ error: Error) {
        lock.lock()
        guard failedStorage == nil else { lock.unlock(); return }
        failedStorage = error
        let jobs = self.jobs
        self.jobs.removeAll()
        let handler = onFailureStorage
        lock.unlock()
        download.cancel()
        for (_, c) in jobs { c(error) }
        handler?(error)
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
