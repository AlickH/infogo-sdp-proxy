import CryptoKit
import FlameShared
import Foundation
import Network

/// Shadowsocks（经典 AEAD，SIP004）。
///
/// 线上格式：
///
///     客户端 salt（key 长度）→ 每帧 = AES-GCM(2 字节大端长度) + AES-GCM(载荷)
///     （每帧的长度的加密和载荷的加密各用掉一个 nonce，nonce 是 12 字节小端计数器）
///     服务器回自己的 salt，之后同样格式
///
/// 子密钥 = HKDF-SHA1(masterKey, salt, info="ss-subkey")，
/// masterKey = EVP_BytesToKey(password)（MD5 链式派生）。
///
/// 只做 TCP。2022-* 需要 BLAKE3（CryptoKit 没有）；simple-obfs / v2ray-plugin
/// 走本文件的原生包装层，其它未实现 plugin 由 `supports(config:)` 明确拒绝。
/// 经典 AEAD 与 SS2022 都基于 ProxyStream：插件层（以及 kcptun / shadow-tls /
/// restls / jls）包在底层字节流外，SS 加密负责把地址与载荷写进这条流。
///
/// mihomo 的 SS outbound 用 `plugin: restls` / `plugin: jls` 取代外层 TLS
/// （`plugin-opts` 里是伪装站点 host / restls password 或 jls username+password），
/// 这里直接复用 Core 的 `RestlsStream` / `JLSStream`：两者都自己开裸 socket 做
/// TLS 1.3 握手，所以是插件级（与 shadow-tls 同层）而不是链式可叠加的字节流。
///
/// `plugin: kcptun`（或显式的 `kcptun-server`）时，SS 的 TCP 字节流改走本机
/// `KCPTunStream`：kcptun 客户端 → kcptun 服务端 → ss 服务端。此时
/// `server`/`port` 只是节点里的展示地址，真正的 UDP 目标是 `kcptun-server`。
/// SS 的 TCP 插件计划。simple-obfs / v2ray-plugin 都在 SS 字节流之外
/// 再加一层伪装；kcptun 是另一条 KCP 传输，不在这里展开。
enum SSPluginPlan: Equatable {
    case none
    case simpleObfs(mode: String, host: String)
    case v2ray(host: String, sni: String, path: String, tls: Bool, skipVerify: Bool,
               mux: Bool, headers: [String: String])
    case shadowTLS(host: String, password: String, version: Int, skipVerify: Bool)
#if !RESTLS_JLS_DISABLED
    /// `plugin: restls`（mihomo `adapter/outbound/shadowsocks.go` 的 restlsOption）。
    case restls(host: String, options: RestlsClientOptions, skipVerify: Bool)
    /// `plugin: jls`（mihomo 的 jlsOption）。
    case jls(host: String, username: String, password: String, alpn: [String])
#endif
    case kcptun
    case unsupported(String)
}

/// `udp-over-tcp`（sing-box UOT）配置。版本语义与 mihomo 一致：
/// 省略或 0 → legacy v1（`sp.udp-over-tcp.arpa`），显式 2 → v2
/// （`sp.v2.udp-over-tcp.arpa`）。`plugin == "kcptun"` 时自动启用 UoT。
struct SSUOTSettings {
    let enabled: Bool
    let version: Int
    let error: String?

    static func parse(config: [String: String]) -> SSUOTSettings {
        let isKCPTun = (config["plugin"] ?? "").lowercased() == "kcptun"
        guard config.bool("udp-over-tcp") || isKCPTun else {
            return SSUOTSettings(enabled: false, version: 1, error: nil)
        }
        let text = (config["udp-over-tcp-version"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if text.isEmpty {
            return SSUOTSettings(enabled: true, version: 1, error: nil)
        }
        guard let raw = Int(text) else {
            return SSUOTSettings(enabled: true, version: 1,
                                 error: "ss udp-over-tcp-version=\(text) 不是整数")
        }
        switch raw {
        case 0, 1:
            return SSUOTSettings(enabled: true, version: 1, error: nil)
        case 2:
            return SSUOTSettings(enabled: true, version: 2, error: nil)
        default:
            return SSUOTSettings(
                enabled: true, version: raw,
                error: "ss udp-over-tcp-version=\(raw) 不支持（只支持 1/2，省略或 0 为 v1）")
        }
    }
}

/// `connect()` 是回调式 API，`udpTransport` 是同步返回：用盒子在回调线程和
/// 等待线程之间传结果。回调在 `queue` 上、等待方是调用 udpTransport 的线程，
/// 两者不同才不会互相阻塞。
private final class UOTStreamBox: @unchecked Sendable {
    var stream: ProxyStream?
    var error: Error?
}

final class ShadowsocksDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["ss", "shadowsocks"] }

    /// 解析 `plugin` / `plugin-opts`。不认识的插件必须明确失败，不能按普通
    /// SS 连接（那会把服务器发来的插件包头当成 SS salt，行为完全错误）。
    static func pluginPlan(config: [String: String],
                           maps: [String: [String: String]]) -> SSPluginPlan {
        let plugin = (config["plugin"] ?? "").lowercased()
        if plugin.isEmpty { return .none }
        if plugin == "kcptun" { return .kcptun }
        let opts = maps["plugin-opts"] ?? [:]
        if plugin == "obfs" || plugin == "simple-obfs" {
            let mode = (opts["mode"] ?? config["obfs-mode"] ?? "").lowercased()
            guard mode == "http" || mode == "tls" else {
                return .unsupported("simple-obfs mode=\(mode.isEmpty ? "?" : mode)（只支持 http/tls）")
            }
            let host = (opts["host"] ?? config["obfs-host"] ?? "bing.com")
                .trimmingCharacters(in: .whitespaces)
            return .simpleObfs(mode: mode, host: host.isEmpty ? "bing.com" : host)
        }
        if plugin == "v2ray-plugin" {
            let mode = (opts["mode"] ?? "websocket").trimmingCharacters(in: .whitespaces).lowercased()
            guard mode == "websocket" else {
                return .unsupported("v2ray-plugin mode=\(mode)（只支持 websocket）")
            }
            // mihomo 的 v2ray-plugin 默认开启 mux；服务端默认也按 mux 解析，
            // 所以不配置时按 true 处理。`mux: false` 用于服务端显式关闭 mux。
            let mux = opts["mux"] == nil ? true : opts.bool("mux")
            if opts.bool("v2ray-http-upgrade") || opts.bool("v2ray-http-upgrade-fast-open") {
                return .unsupported("v2ray-plugin http-upgrade 尚未实现")
            }
            for modKey in ["fingerprint", "certificate", "private-key",
                           "name-cert-verify", "client-fingerprint"] {
                if !(opts[modKey] ?? "").isEmpty || !(config[modKey] ?? "").isEmpty {
                    return .unsupported("v2ray-plugin \(modKey) 尚未实现")
                }
            }
            if !(maps["ech-opts"] ?? [:]).isEmpty || !(opts["ech-opts"] ?? "").isEmpty {
                return .unsupported("v2ray-plugin ech-opts 尚未实现")
            }
            var headers: [String: String] = [:]
            var headerHost = ""
            for key in opts.keys.sorted() where key.hasPrefix("headers.") {
                let name = String(key.dropFirst("headers.".count))
                    .trimmingCharacters(in: .whitespaces)
                let val = (opts[key] ?? "").trimmingCharacters(in: .whitespaces)
                guard !name.isEmpty, !val.isEmpty else { continue }
                if name.lowercased() == "host" {
                    headerHost = val
                } else {
                    headers[name] = val
                }
            }
            let optHost = (opts["host"] ?? "").trimmingCharacters(in: .whitespaces)
            let resolvedHost = !headerHost.isEmpty ? headerHost
                : (!optHost.isEmpty ? optHost : "bing.com")
            let resolvedSNI = !headerHost.isEmpty ? headerHost : resolvedHost
            var path = (opts["path"] ?? "/").trimmingCharacters(in: .whitespaces)
            if path.isEmpty { path = "/" }
            if !path.hasPrefix("/") { path = "/" + path }
            return .v2ray(host: resolvedHost, sni: resolvedSNI, path: path,
                          tls: opts.bool("tls"),
                          skipVerify: opts.bool("skip-cert-verify"),
                          mux: mux, headers: headers)
        }
        if plugin == "shadow-tls" {
            let versionText = (opts["version"] ?? config["version"] ?? "2")
                .trimmingCharacters(in: .whitespaces)
            guard let version = Int(versionText), (1...3).contains(version) else {
                return .unsupported(
                    "shadow-tls version=\(versionText.isEmpty ? "?" : versionText)（只支持 v1/v2/v3）")
            }
            let host = (opts["host"] ?? opts["sni"] ?? "")
                .trimmingCharacters(in: .whitespaces)
            let password = opts["password"] ?? ""
            guard !host.isEmpty, (version == 1 || !password.isEmpty) else {
                return .unsupported(version == 1
                    ? "shadow-tls 需要 host"
                    : "shadow-tls v\(version) 需要 host 与 password")
            }
            // skip=false 时由 ShadowTLS 的 plain TLS 握手校验证书链 + SNI 主机名
            // （链用系统信任链、签名用证书公钥，见 RealityTLS.mm plain 模式）。
            let skip = opts.bool("skip-cert-verify") || config.bool("skip-cert-verify")
            // v1/v2 的握手对象是真实站点；skip=false 时同样走证书链/主机名校验。
            return .shadowTLS(host: host, password: password,
                              version: version, skipVerify: skip)
        }
        if plugin == "restls" || plugin == "jls" {
#if RESTLS_JLS_DISABLED
            // 独立自检构建不链接 Restls/JLS（与 SHADOWTLS_DISABLED 同理）。
            return .unsupported("\(plugin)：该自检构建未包含 Restls/JLS，请用完整 SDPNE target")
#else
            return obfsTLSPluginPlan(mode: plugin, opts: opts, config: config)
#endif
        }
        return .unsupported(plugin)
    }

#if !RESTLS_JLS_DISABLED
    /// `plugin: restls` / `plugin: jls` 的 `plugin-opts` 解析。
    ///
    /// 两者都是「取代外层 TLS」的插件：`host` 是伪装目标站点的 SNI（mihomo
    /// restlsOption/jlsOption 的 Host）。校验全部复用 Core 的选项解析，
    /// 只是把字段从 `plugin-opts` 搬进它们期望的 opts map。
    private static func obfsTLSPluginPlan(mode: String, opts: [String: String],
                                          config: [String: String]) -> SSPluginPlan {
        // client-fingerprint 是 mihomo 给 utls 的指纹；本实现的 ClientHello
        // 是固定的 Chrome 形态，配了指纹也产生不了对应流量，必须拒绝。
        if !(config["client-fingerprint"] ?? "").isEmpty {
            return .unsupported("\(mode) 的 client-fingerprint 尚未实现")
        }
        let allowed: Set<String>
        switch mode {
        case "restls":
            // fingerprint / name-cert-verify / force-tls12 是 mihomo 的
            // restlsOption 字段，本实现都没有；显式拒绝而不是静默忽略。
            allowed = ["host", "password", "version-hint",
                       "restls-script", "skip-cert-verify"]
        default:
            allowed = ["host", "username", "password", "alpn"]
        }
        if let unknown = opts.keys.first(where: { !allowed.contains($0) }) {
            return .unsupported("\(mode) plugin-opts 不支持字段「\(unknown)」"
                + "（支持 \(allowed.sorted().joined(separator: "/"))）")
        }
        let host = (opts["host"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !host.isEmpty else {
            return .unsupported("\(mode) 需要 plugin-opts.host（伪装站点的 SNI）")
        }
        if mode == "restls" {
            // 把 plugin-opts 当作 restls-opts 交给 Core：password /
            // version-hint / restls-script 的校验与默认脚本都在那里。
            let parsed = RestlsClientOptions.parse(
                config: config, maps: ["restls-opts": opts])
            if let error = parsed.error {
                return .unsupported("restls：\(error)")
            }
            guard let options = parsed.options else {
                return .unsupported("restls 需要 plugin-opts.password 与 version-hint=tls13")
            }
            return .restls(host: host, options: options,
                           skipVerify: opts.bool("skip-cert-verify"))
        }
        let parsed = JLSClientOptions.parse(
            config: config,
            maps: ["jls-opts": ["username": opts["username"] ?? "",
                                "password": opts["password"] ?? ""]])
        if let error = parsed.error {
            return .unsupported("jls：\(error)")
        }
        guard let credentials = parsed.options else {
            return .unsupported("jls 需要 plugin-opts.username 与 password")
        }
        return .jls(host: host, username: credentials.username,
                    password: credentials.password,
                    alpn: splitList(opts["alpn"]))
    }

    /// mihomo 的 `alpn: [h2, http/1.1]` 被 ProfileYAML 压成逗号串。
    private static func splitList(_ text: String?) -> [String] {
        (text ?? "").split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

#endif

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        if UnsupportedSmux.isEnabled(maps: maps) { return false }
        if NetOptions.parse(config: config).error != nil { return false }
        let plan = pluginPlan(config: config, maps: maps)
        if case .unsupported = plan { return false }
        let name = config["cipher"] ?? config["method"] ?? ""
        let password = config["password"] ?? ""
        guard !password.isEmpty else { return false }
        if let modern = Shadowsocks2022Method(name: name) {
            guard modern.decodePSKs(password) != nil else { return false }
            // SS2022 的字节流已经改成基于 ProxyStream：simple-obfs /
            // v2ray-plugin / kcptun / shadow-tls 这些「底层字节流包装层」可以
            // 直接叠在 SS2022 外面（客户端先插件握手，再写 SS2022 salt/头块）。
        } else if ShadowsocksMethod(name: name) == nil {
            return false
        }
        // `udp-over-tcp` 建在同一条 SS TCP 流上（目标换成 UOT magic 地址），
        // 因此 plugin / kcptun 包装层不冲突，SS2022 也走同一条加密 TCP 流。
        let uot = SSUOTSettings.parse(config: config)
        if uot.enabled, uot.error != nil { return false }
        // kcptun 既可能是 plugin: kcptun，也可能是界面的 kcptun-server 显式字段。
        // 必须在普通 SS 分支之前判断，否则显式 kcptun 会被当成直连 SS。
        if KCPTunOptions.isEnabled(config: config) {
            if KCPTunOptions.isExplicit(config: config) { return true }
            return KCPTunOptions.supportsSubscription(config: config, maps: maps)
        }
        if case .none = plan { return true }
        if case .kcptun = plan { return false }
        // simple-obfs / v2ray-plugin：服务器、端口必须存在；插件参数已校验。
        return !(config["server"] ?? "").isEmpty
            && (UInt16(config["port"] ?? "") ?? 0) > 0
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let classic: ShadowsocksMethod?
    private let modern: Shadowsocks2022Method?
    private let config: [String: String]
    private let maps: [String: [String: String]]
    private let kcptunEnabled: Bool
    private let pluginPlan: SSPluginPlan
    private let uot: SSUOTSettings
    private let net: NetOptions
    private let netConfigError: String?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.maps = maps
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.password = config["password"] ?? ""
        let methodName = config["cipher"] ?? config["method"] ?? ""
        self.classic = ShadowsocksMethod(name: methodName)
        self.modern = Shadowsocks2022Method(name: methodName)
        self.kcptunEnabled = KCPTunOptions.isEnabled(config: config)
        self.pluginPlan = Self.pluginPlan(config: config, maps: maps)
        self.uot = SSUOTSettings.parse(config: config)
        let netParsed = NetOptions.parse(config: config)
        self.net = netParsed.options
        self.netConfigError = netParsed.error
    }

#if !SHADOWTLS_DISABLED
    private func connectShadowTLS(host: String, pluginPassword: String,
                                  version: Int, skipVerify: Bool,
                                  targetHost: String, targetPort: UInt16,
                                  queue: DispatchQueue,
                                  completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("ss 需要 server 与 port")))
            return
        }
        ShadowTLSStream.connect(host: server, port: port, sni: host,
                                password: pluginPassword, version: version,
                                skipVerify: skipVerify,
                                queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let stream):
                self.startShadowsocks(over: stream, host: targetHost,
                                      port: targetPort, queue: queue,
                                      completion: completion)
            }
        }
    }

#endif

#if !RESTLS_JLS_DISABLED
    /// `plugin: restls`：RestlsStream 自己开裸 socket 与伪装站点做 TLS 1.3
    /// 握手（host = plugin-opts.host），握手后是 Restls 记录层，再在它上面做
    /// SS 握手。与 shadow-tls 同层，不能叠在链式流上。
    private func connectRestls(host: String, options: RestlsClientOptions,
                               skipVerify: Bool,
                               targetHost: String, targetPort: UInt16,
                               queue: DispatchQueue,
                               completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("ss 需要 server 与 port")))
            return
        }
        RestlsStream(host: server, port: port, sni: host, options: options,
                     alpn: [], skipVerify: skipVerify, queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let stream):
                self.startShadowsocks(over: stream, host: targetHost,
                                      port: targetPort, queue: queue,
                                      completion: completion)
            }
        }
    }

    /// `plugin: jls`：JLSStream 做 TLS 1.3 握手 + ClientHello/ServerHello.random
    /// 认证（host = plugin-opts.host，必须与服务端 jls-config.sni 一致）。
    /// mihomo 的 jls 客户端在未配置 alpn 时用 `DefaultALPN`。
    private func connectJLS(host: String, username: String, password: String,
                            alpn: [String],
                            targetHost: String, targetPort: UInt16,
                            queue: DispatchQueue,
                            completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("ss 需要 server 与 port")))
            return
        }
        JLSStream(host: server, port: port, sni: host,
                  username: username, password: password,
                  alpn: alpn.isEmpty ? ["h2", "http/1.1"] : alpn) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let stream):
                self.startShadowsocks(over: stream, host: targetHost,
                                      port: targetPort, queue: queue,
                                      completion: completion)
            }
        }
    }

#endif

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    /// 能在已有流上做 SS 握手（含 SS2022）。kcptun / simple-obfs /
    /// v2ray-plugin / ShadowTLS / Restls / JLS 这些外层传输都自己开连接，
    /// 无法叠在别的流上，因此这些变体明确不支持链式，注册阶段拒绝。
    var supportsChaining: Bool {
        guard !kcptunEnabled else { return false }
        if case .none = pluginPlan { } else { return false }
        return classic != nil || modern != nil
    }

    /// 在已有底层流上做 Shadowsocks 握手（Surge underlying-proxy）。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !kcptunEnabled else {
            base.cancel()
            completion(.failure(DialerError.badConfig("ss 的 kcptun 传输不支持链式拨号")))
            return
        }
        if case .none = pluginPlan {} else {
            base.cancel()
            completion(.failure(DialerError.badConfig("ss 的插件传输不支持链式拨号")))
            return
        }
        guard classic != nil || modern != nil else {
            base.cancel()
            completion(.failure(DialerError.badConfig("未知 ss 加密不支持链式拨号")))
            return
        }
        startShadowsocks(over: base, host: host, port: targetPort,
                         queue: queue, completion: completion)
    }

    /// 链式 UDP：base 到达 SS 服务器后，用同一套 SS 加密开一条到 UOT
    /// magic 目标的流，再交给 UOT 帧层。插件/kcptun 由 connectOver 拒绝。
    func udpTransportOver(base: ProxyStream, host: String, port targetPort: UInt16,
                          queue: DispatchQueue) -> UDPFlowTransport? {
        guard uot.enabled, uot.error == nil,
              let magic = ShadowsocksUOT.magicHost(version: uot.version) else {
            base.cancel(); return nil
        }
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var stream: ProxyStream? }
        let box = Box()
        connectOver(base: base, host: magic, port: 0, queue: queue) { result in
            if case .success(let stream) = result { box.stream = stream }
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 10) == .success,
              let stream = box.stream else { return nil }
        return ShadowsocksUOTTransport(stream: stream, version: uot.version,
                                       initialHost: host, initialPort: targetPort)
    }

    var supportsEndpointIndependentUDP: Bool {
        guard !server.isEmpty, self.port > 0, !password.isEmpty else { return false }
        if uot.enabled { return uot.error == nil }
        guard !kcptunEnabled else { return false }
        if case .none = pluginPlan {} else { return false }
        if let modern {
            if case .aesGCM = modern.cipher,
               let psks = modern.decodePSKs(password), psks.count == 1 {
                return true
            }
            return false
        }
        return classic != nil
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard !server.isEmpty, self.port > 0, !password.isEmpty else { return nil }
        if uot.enabled {
            // UOT：用 SS 加密的 TCP 流连到 magic 目标，再按 sing-box UOT 帧承载
            // 数据报。走 connect() 而不是直连，插件 / kcptun / SS2022 自然适用
            // （UOT 帧跑在 SS2022 加密流里，不是 SS2022 的 UDP 包格式）。
            guard uot.error == nil,
                  let magic = ShadowsocksUOT.magicHost(version: uot.version)
            else { return nil }
            let box = UOTStreamBox()
            let semaphore = DispatchSemaphore(value: 0)
            connect(host: magic, port: 0, queue: queue) { result in
                switch result {
                case .success(let stream): box.stream = stream
                case .failure(let error): box.error = error
                }
                semaphore.signal()
            }
            guard semaphore.wait(timeout: .now() + 10) == .success,
                  let stream = box.stream else { return nil }
            return ShadowsocksUOTTransport(stream: stream, version: uot.version,
                                           initialHost: host, initialPort: port)
        }
        // kcptun / simple-obfs / v2ray-plugin / shadow-tls / restls / jls 都只
        // 承载 TCP 流，经典 UDP 不能绕过伪装层直连 ss 服务端（UDP 走上面的
        // `udp-over-tcp`，数据报装在插件包装后的 SS TCP 流里）。
        guard !kcptunEnabled else { return nil }
        if case .none = pluginPlan {} else { return nil }
        if let modern {
            // 只接 AES 的 2022 UDP（ChaCha 是 XChaCha 的另一套构造）与单用户 PSK。
            guard case .aesGCM = modern.cipher,
                  let psks = modern.decodePSKs(password), psks.count == 1 else { return nil }
            return Shadowsocks2022UDPTransport(server: server, port: self.port,
                                               psk: psks[0], method: modern, queue: queue)
        }
        guard let classic else { return nil }
        return ShadowsocksUDPTransport(server: server, port: self.port,
                                       password: password, method: classic, queue: queue)
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let netConfigError {
            completion(.failure(DialerError.badConfig("ss 网络选项无效：\(netConfigError)")))
            return
        }
        if let smuxErr = UnsupportedSmux.error(maps: maps, protocolName: "ss") {
            completion(.failure(DialerError.badConfig(smuxErr)))
            return
        }
        guard !password.isEmpty else {
            completion(.failure(DialerError.badConfig("ss 需要 password")))
            return
        }
        if kcptunEnabled {
            let options: KCPTunOptions
            do {
                options = try KCPTunOptions.from(config: config, maps: maps)
            } catch {
                completion(.failure(error))
                return
            }
            let transport = KCPTunStream(options: options, queue: queue)
            transport.start { [weak self] error in
                guard let self else { return }
                if let error {
                    completion(.failure(error))
                    return
                }
                self.startShadowsocks(over: transport, host: host, port: targetPort,
                                      queue: queue, completion: completion)
            }
            return
        }

        switch pluginPlan {
        case .unsupported(let reason):
            completion(.failure(DialerError.badConfig("ss 插件不可用：\(reason)")))
            return
        case .simpleObfs(let mode, let pluginHost):
            connectSimpleObfs(mode: mode, pluginHost: pluginHost,
                              targetHost: host, targetPort: targetPort,
                              queue: queue, completion: completion)
            return
        case .v2ray(let pluginHost, let sni, let path, let tls, let skipVerify,
                    let mux, let headers):
            connectV2ray(pluginHost: pluginHost, sni: sni, path: path,
                         useTLS: tls, skipVerify: skipVerify, mux: mux,
                         headers: headers,
                         targetHost: host, targetPort: targetPort, queue: queue,
                         completion: completion)
            return
        case .shadowTLS(let pluginHost, let pluginPassword, let version, let skipVerify):
#if SHADOWTLS_DISABLED
            // 独立自检脚本不链接 RealityTLS/ShadowTLS；生产 target 永远走下面分支。
            completion(.failure(DialerError.badConfig(
                "该自检构建未包含 ShadowTLS，请用完整 SDPNE target")))
            return
#else
            connectShadowTLS(host: pluginHost, pluginPassword: pluginPassword,
                             version: version, skipVerify: skipVerify,
                             targetHost: host, targetPort: targetPort, queue: queue,
                             completion: completion)
            return
#endif
#if !RESTLS_JLS_DISABLED
        case .restls(let pluginHost, let options, let skipVerify):
            connectRestls(host: pluginHost, options: options,
                          skipVerify: skipVerify,
                          targetHost: host, targetPort: targetPort,
                          queue: queue, completion: completion)
            return
        case .jls(let pluginHost, let username, let password, let alpn):
            connectJLS(host: pluginHost, username: username, password: password,
                       alpn: alpn, targetHost: host, targetPort: targetPort,
                       queue: queue, completion: completion)
            return
#endif
        case .kcptun, .none:
            break
        }
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("ss 需要 server 与 port")))
            return
        }
        ProxyTransport.connect(server: server, port: port, tls: nil, net: net, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                self.startShadowsocks(over: NWConnectionStream(conn), host: host,
                                      port: targetPort, queue: queue,
                                      completion: completion)
            }
        }
    }

    private func connectSimpleObfs(mode: String, pluginHost: String,
                                   targetHost: String, targetPort: UInt16,
                                   queue: DispatchQueue,
                                   completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        ProxyTransport.connect(server: server, port: port, tls: nil, net: net, queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let conn):
                let base = NWConnectionStream(conn)
                let obfs: ProxyStream
                if mode == "http" {
                    obfs = SimpleObfsHTTPStream(inner: base, host: pluginHost,
                                                port: self.port, queue: queue)
                } else {
                    obfs = SimpleObfsTLSStream(inner: base, server: pluginHost,
                                               queue: queue)
                }
                self.startShadowsocks(over: obfs, host: targetHost,
                                      port: targetPort, queue: queue,
                                      completion: completion)
            }
        }
    }

    private func connectV2ray(pluginHost: String, sni: String, path: String,
                              useTLS: Bool, skipVerify: Bool, mux: Bool,
                              headers: [String: String],
                              targetHost: String, targetPort: UInt16,
                              queue: DispatchQueue,
                              completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        var tls: ProxyTLS?
        if useTLS {
            var name = sni
            if IPv4Address(name) != nil || IPv6Address(name) != nil { name = "" }
            tls = ProxyTLS(serverName: name, skipVerify: skipVerify,
                           alpn: ["http/1.1"])
        }
        ProxyTransport.connect(server: server, port: port, tls: tls, net: net, queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let conn):
                let base = NWConnectionStream(conn)
                let headerList = headers.keys.sorted().map { ($0, headers[$0] ?? "") }
                let wsOptions = WebSocketOptions(
                    path: path, host: pluginHost, headers: headerList,
                    maxEarlyData: 0, earlyDataHeaderName: "")
                WebSocket.open(conn: base, options: wsOptions,
                               queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let error):
                        base.cancel()
                        completion(.failure(error))
                    case .success(let ws):
                        let stream: ProxyStream = mux
                            ? V2rayMuxStream(inner: ws) : ws
                        self.startShadowsocks(over: stream, host: targetHost,
                                              port: targetPort, queue: queue,
                                              completion: completion)
                    }
                }
            }
        }
    }

    /// 在底层字节流上做 SS 握手：经典 AEAD 与 SS2022 共用同一个入口，
    /// 所以 `底层流` 是 NWConnection 还是插件/kcptun/shadow-tls 包装都无关。
    private func startShadowsocks(over transport: ProxyStream, host: String,
                                  port: UInt16, queue: DispatchQueue,
                                  completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let addr = SOCKS5Address.encode(host: host, port: port) else {
            transport.cancel()
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        let stream: ProxyStream
        let start: (@escaping @Sendable (Error?) -> Void) -> Void
        if let modern {
            guard let psks = modern.decodePSKs(password) else {
                transport.cancel()
                completion(.failure(DialerError.badConfig(
                    "ss2022 的 password 必须是 \(modern.keyLength) 字节的 base64 PSK（多用户用冒号分隔）")))
                return
            }
            let ss2022 = Shadowsocks2022Stream(transport: transport, psks: psks,
                                               method: modern, target: addr, queue: queue)
            stream = ss2022
            start = { ss2022.start(completion: $0) }
        } else if let classic {
            let ss = ShadowsocksStream(transport: transport, password: password,
                                       method: classic, target: addr, queue: queue)
            stream = ss
            start = { ss.start(completion: $0) }
        } else {
            transport.cancel()
            completion(.failure(DialerError.badConfig("不支持的 ss 加密方式")))
            return
        }
        start { err in
            if let err { completion(.failure(err)) }
            else { completion(.success(stream)) }
        }
    }
}

/// AEAD 加解密（经典 SS 与 2022 共用）。
enum SSAeadCipher {
    case aesGCM(keyLength: Int)
    case chacha20poly1305

    var tagLength: Int { 16 }

    func seal(key: SymmetricKey, nonce: Data, plaintext: Data) throws -> Data {
        switch self {
        case .aesGCM:
            let box = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: nonce))
            return box.ciphertext + box.tag
        case .chacha20poly1305:
            let box = try ChaChaPoly.seal(plaintext, using: key, nonce: ChaChaPoly.Nonce(data: nonce))
            return box.ciphertext + box.tag
        }
    }

    /// 零拷贝切片加密并直接追加到输出缓冲区（省掉中间切片、nonce Data 和 ciphertext+tag 拼接分配）。
    @inline(__always)
    func seal<P: DataProtocol>(key: SymmetricKey, nonce: inout SSNonce,
                               plaintext: P, into out: inout Data) throws {
        switch self {
        case .aesGCM:
            let box = try AES.GCM.seal(plaintext, using: key,
                                       nonce: try nonce.nextAESGCMNonce())
            out.append(box.ciphertext)
            out.append(box.tag)
        case .chacha20poly1305:
            let box = try ChaChaPoly.seal(plaintext, using: key,
                                          nonce: try nonce.nextChaChaNonce())
            out.append(box.ciphertext)
            out.append(box.tag)
        }
    }

    /// 栈上编码 2 字节大端长度并直接加密追加到输出缓冲区。
    @inline(__always)
    func sealLength(_ length: Int, key: SymmetricKey, nonce: inout SSNonce,
                    into out: inout Data) throws {
        var lenBytes: (UInt8, UInt8) = (UInt8((length >> 8) & 0xff), UInt8(length & 0xff))
        try withUnsafeBytes(of: &lenBytes) { buf in
            try seal(key: key, nonce: &nonce, plaintext: buf, into: &out)
        }
    }

    func open(key: SymmetricKey, nonce: Data, sealed: Data) throws -> Data {
        guard sealed.count >= tagLength else {
            throw DialerError.transport("ss 密文长度不足")
        }
        let body = sealed.prefix(sealed.count - tagLength)
        let tag = sealed.suffix(tagLength)
        switch self {
        case .aesGCM:
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                            ciphertext: body, tag: tag)
            return try AES.GCM.open(box, using: key)
        case .chacha20poly1305:
            let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce),
                                               ciphertext: body, tag: tag)
            return try ChaChaPoly.open(box, using: key)
        }
    }

    /// 直接对密文切片解密（零拷贝 + 栈上 nonce）。
    @inline(__always)
    func open(key: SymmetricKey, nonce: inout SSNonce,
              sealed: Data.SubSequence) throws -> Data {
        guard sealed.count >= tagLength else {
            throw DialerError.transport("ss 密文长度不足")
        }
        let tagStart = sealed.endIndex - tagLength
        let body = sealed[sealed.startIndex..<tagStart]
        let tag = sealed[tagStart..<sealed.endIndex]
        switch self {
        case .aesGCM:
            let box = try AES.GCM.SealedBox(nonce: try nonce.nextAESGCMNonce(),
                                            ciphertext: body, tag: tag)
            return try AES.GCM.open(box, using: key)
        case .chacha20poly1305:
            let box = try ChaChaPoly.SealedBox(nonce: try nonce.nextChaChaNonce(),
                                               ciphertext: body, tag: tag)
            return try ChaChaPoly.open(box, using: key)
        }
    }
}

/// 经典 ShadowCrypt（SIP004）的加密方式。名字与 mihomo / Clash 的 `cipher` 字段一致。
enum ShadowsocksMethod {
    case aes128gcm
    case aes192gcm
    case aes256gcm
    case chacha20ietfPoly1305

    init?(name: String) {
        switch name.lowercased() {
        case "aes-128-gcm": self = .aes128gcm
        case "aes-192-gcm": self = .aes192gcm
        case "aes-256-gcm": self = .aes256gcm
        case "chacha20-ietf-poly1305": self = .chacha20ietfPoly1305
        default: return nil
        }
    }

    var keyLength: Int {
        switch self {
        case .aes128gcm: return 16
        case .aes192gcm: return 24
        case .aes256gcm, .chacha20ietfPoly1305: return 32
        }
    }

    var cipher: SSAeadCipher {
        switch self {
        case .aes128gcm: return .aesGCM(keyLength: 16)
        case .aes192gcm: return .aesGCM(keyLength: 24)
        case .aes256gcm: return .aesGCM(keyLength: 32)
        case .chacha20ietfPoly1305: return .chacha20poly1305
        }
    }
}

/// 加密安全随机字节（salt / 填充）。SystemRandomNumberGenerator 底层是
/// arc4random_buf，本身就是 CSPRNG，省掉 SecRandom 的失败分支。
enum SSRandom {
    static func bytes(_ n: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        var out = Data(capacity: n)
        for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
        return out
    }
}

/// 一条 SS 连接：salt 交换 + 帧编解码 + 字节流接口。
///
/// `transport` 通常是 `NWConnectionStream`（直连 ss 服务端），也可以是
/// `KCPTunStream`（ss over kcptun）。SS 协议只关心「有序字节流」，不关心底下是
/// TCP 还是 KCP。
final class ShadowsocksStream: ProxyStream, @unchecked Sendable {
    private let transport: ProxyStream
    private let queue: DispatchQueue
    /// 内部状态机队列。
    ///
    /// `send` / `receive` / `finishSend` / `cancel` 允许从任意线程调用（ProxyStream
    /// 只要求调用方「串行调用」，不限定线程），而 transport 的读写回调在拨号
    /// 传入的 queue 上——那个 queue 可能是并发的（LocalProxyServer 传的是
    /// `.global()`）。所有状态迁移与 transport 读写统一投递到这条串行队列，
    /// 保证任意时刻只有一个 `transport.receive` 在途；否则两个读者会撕开
    /// AEAD 帧，表现为大包并发下随机 `authenticationFailure`。
    private let work = DispatchQueue(label: "com.sdp.ss.classic.stream")
    private let method: ShadowsocksMethod
    private let masterKey: Data
    /// 目标地址：SS 的「首帧载荷」就是 SOCKS5 地址，不能省
    private let target: [UInt8]

    private var sendKey: SymmetricKey
    private var recvKey: SymmetricKey?
    private var sendNonce = SSNonce()
    private var recvNonce = SSNonce()

    private var inbound = Data()
    private var inboundOffset = 0
    private var rawRx = Data()
    private var rawRxOffset = 0
    private var rawRxEOF = false
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0

    private var reading = false
    private var closed = false
    private var started = false

    private static let highWatermark = 1024 * 1024
    private static let readChunkSize = 256 * 1024

    private var inboundAvailable: Int { inbound.count - inboundOffset }
    private var rawRxAvailable: Int { rawRx.count - rawRxOffset }
    /// 单帧最多 0x3FFF 字节（SIP004）
    private static let maxPayload = 0x3FFF

    var onFailure: ((Error) -> Void)?

    init(transport: ProxyStream, password: String, method: ShadowsocksMethod,
         target: [UInt8], queue: DispatchQueue) {
        self.transport = transport
        self.queue = queue
        self.method = method
        self.target = target
        let master = Self.masterKey(password: password, keyLength: method.keyLength)
        self.masterKey = master
        // 发送方向的子密钥要等 salt 生成后才能派生，这里先用 master 占位
        self.sendKey = SymmetricKey(data: master)
        transport.onFailure = { [weak self] error in
            guard let self else { return }
            self.work.async { self.fail(error) }
        }
    }

    // MARK: - 建链

    func start(completion: @escaping @Sendable (Error?) -> Void) {
        work.async {
            guard !self.started else { return }
            self.started = true
            // 客户端 salt：随机，长度等于 key 长度
            let salt = SSRandom.bytes(self.method.keyLength)
            let subkey = Self.subkey(master: self.masterKey, salt: salt,
                                     length: self.method.keyLength)
            self.sendKey = subkey
            self.sendNonce = SSNonce()

            // SS 的第一段明文必须是目标地址（SOCKS5 地址格式），服务器靠它决定连哪里
            var first = salt
            do {
                let length = Data([UInt8(self.target.count >> 8),
                                   UInt8(self.target.count & 0xff)])
                first.append(try self.method.cipher.seal(key: self.sendKey,
                                                         nonce: self.sendNonce.next(),
                                                         plaintext: length))
                first.append(try self.method.cipher.seal(key: self.sendKey,
                                                         nonce: self.sendNonce.next(),
                                                         plaintext: Data(self.target)))
            } catch {
                completion(DialerError.transport("ss 首帧加密失败：\(error)"))
                return
            }
            self.transport.send(first) { [weak self] err in
                guard let self else { return }
                self.work.async {
                    if let err {
                        completion(DialerError.transport("ss salt 发送失败：\(err)"))
                        return
                    }
                    completion(nil)
                    self.pump()
                }
            }
        }
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(failure); return }
            // 读到 EOF 只是「对端不会再发数据」，写侧仍然可用（ProxyStream 契约），
            // 所以这里不能因为 eof 拒绝发送。
            if self.closed { completion(DialerError.transport("流已关闭")); return }
            guard !data.isEmpty else { completion(nil); return }

            let cipher = self.method.cipher
            let chunks = (data.count + Self.maxPayload - 1) / Self.maxPayload
            var out = Data()
            out.reserveCapacity(data.count + chunks * (2 + 2 * cipher.tagLength))
            var offset = 0
            do {
                while offset < data.count {
                    let n = min(data.count - offset, Self.maxPayload)
                    let start = data.startIndex + offset
                    offset += n
                    try cipher.sealLength(n, key: self.sendKey,
                                          nonce: &self.sendNonce, into: &out)
                    try cipher.seal(key: self.sendKey, nonce: &self.sendNonce,
                                    plaintext: data[start..<(start + n)], into: &out)
                }
            } catch {
                completion(DialerError.transport("ss 加密失败：\(error)"))
                return
            }
            self.transport.send(out) { err in
                completion(err.map { DialerError.transport("ss 发送失败：\($0)") })
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(nil, false, failure); return }
            if self.inboundAvailable > 0 {
                let chunk = self.consumeInbound(maximumLength: max(1, maximumLength))
                completion(chunk, false, nil)
                self.pump()
                return
            }
            if self.eof {
                completion(nil, true, nil)
                return
            }
            self.pendingReceive = completion
            self.pendingMaximum = maximumLength
            self.pump()
        }
    }

    func finishSend() {
        work.async {
            guard !self.closed else { return }
            self.transport.finishSend()
        }
    }

    func cancel() {
        work.async {
            self.closed = true
            self.transport.cancel()
        }
    }

    // MARK: - 收帧

    private enum State {
        case salt
        case length
        case payload(Int)
    }
    private var state: State = .salt

    @inline(__always)
    private func takeRawSlice(_ count: Int) -> Data.SubSequence? {
        guard rawRxAvailable >= count else { return nil }
        let start = rawRx.startIndex + rawRxOffset
        rawRxOffset += count
        return rawRx[start..<(start + count)]
    }

    private func compactRawIfNeeded() {
        if rawRxOffset == rawRx.count {
            if !rawRx.isEmpty {
                rawRx = Data()
                rawRxOffset = 0
            }
        } else if rawRxOffset >= 65536 && rawRxOffset * 2 >= rawRx.count {
            rawRx.removeFirst(rawRxOffset)
            rawRxOffset = 0
        }
    }

    private func consumeInbound(maximumLength: Int) -> Data {
        let n = min(inboundAvailable, maximumLength)
        if inboundOffset == 0 && n == inbound.count {
            let chunk = inbound
            inbound = Data()
            return chunk
        }
        let start = inbound.startIndex + inboundOffset
        let chunk = Data(inbound[start..<(start + n)])
        inboundOffset += n
        if inboundOffset == inbound.count {
            inbound = Data()
            inboundOffset = 0
        } else if inboundOffset >= 65536 && inboundOffset * 2 >= inbound.count {
            inbound.removeFirst(inboundOffset)
            inboundOffset = 0
        }
        return chunk
    }

    private func pump() {
        guard !closed, failure == nil, !eof else { return }
        drainRaw()
        guard !closed, failure == nil, !eof, !reading else { return }
        if pendingReceive == nil && inboundAvailable >= Self.highWatermark { return }
        reading = true
        transport.receive(maximumLength: Self.readChunkSize) { [weak self] data, isDone, error in
            guard let self else { return }
            self.work.async {
                self.reading = false
                guard !self.closed, self.failure == nil else { return }
                if let error {
                    self.fail(error)
                    return
                }
                if let data, !data.isEmpty {
                    if self.rawRxOffset == self.rawRx.count {
                        self.rawRx = data
                        self.rawRxOffset = 0
                    } else {
                        self.rawRx.append(data)
                    }
                }
                if isDone { self.rawRxEOF = true }
                self.pump()
            }
        }
    }

    private func drainRaw() {
        var produced = false
        let cipher = method.cipher
        loop: while !closed && failure == nil && !eof {
            switch state {
            case .salt:
                guard let saltSlice = takeRawSlice(method.keyLength) else {
                    if rawRxEOF {
                        fail(DialerError.transport("ss 服务器没有发送 salt"))
                    }
                    break loop
                }
                recvKey = Self.subkey(master: masterKey, salt: Data(saltSlice), length: method.keyLength)
                recvNonce = SSNonce()
                state = .length
            case .length:
                guard let sealed = takeRawSlice(2 + cipher.tagLength) else {
                    if rawRxEOF {
                        if rawRxAvailable > 0 {
                            fail(DialerError.transport("ss 长度块被截断"))
                        } else {
                            eof = true
                        }
                    }
                    break loop
                }
                do {
                    guard let key = recvKey else {
                        throw DialerError.transport("ss 缺少接收密钥")
                    }
                    let plain = try cipher.open(key: key,
                                                nonce: &recvNonce,
                                                sealed: sealed)
                    guard plain.count == 2 else {
                        throw DialerError.transport("ss 长度字段长度错误")
                    }
                    let length = Int(plain[plain.startIndex]) << 8
                        | Int(plain[plain.startIndex + 1])
                    guard length > 0, length <= Self.maxPayload else {
                        throw DialerError.transport("ss 帧长度非法：\(length)")
                    }
                    state = .payload(length)
                } catch {
                    fail(error)
                    break loop
                }
            case .payload(let n):
                guard let sealed = takeRawSlice(n + cipher.tagLength) else {
                    if rawRxEOF {
                        fail(DialerError.transport("ss 载荷块被截断"))
                    }
                    break loop
                }
                do {
                    guard let key = recvKey else {
                        throw DialerError.transport("ss 缺少接收密钥")
                    }
                    let plain = try cipher.open(key: key,
                                                nonce: &recvNonce,
                                                sealed: sealed)
                    if !plain.isEmpty {
                        if inboundOffset == inbound.count {
                            inbound = plain
                            inboundOffset = 0
                        } else {
                            inbound.append(plain)
                        }
                        produced = true
                    }
                    state = .length
                } catch {
                    fail(error)
                    break loop
                }
            }
        }
        compactRawIfNeeded()
        if produced || eof {
            deliver()
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if inboundAvailable > 0 {
            let chunk = consumeInbound(maximumLength: max(1, pendingMaximum))
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil, !closed else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        onFailure?(error)
    }

    // MARK: - 密钥派生

    /// EVP_BytesToKey：D_i = MD5(D_{i-1} || password)，拼接到 keyLength。
    static func masterKey(password: String, keyLength: Int) -> Data {
        let pw = Data(password.utf8)
        var out = Data()
        var prev = Data()
        while out.count < keyLength {
            var md5 = Insecure.MD5()
            md5.update(data: prev)
            md5.update(data: pw)
            prev = Data(md5.finalize())
            out.append(prev)
        }
        return Data(out.prefix(keyLength))
    }

    /// HKDF-SHA1(masterKey, salt, "ss-subkey")，长度 = keyLength。
    static func subkey(master: Data, salt: Data, length: Int) -> SymmetricKey {
        HKDF<Insecure.SHA1>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: master),
            salt: salt,
            info: Data("ss-subkey".utf8),
            outputByteCount: length)
    }
}

/// 12 字节小端 nonce 计数器。
struct SSNonce {
    private var counter: UInt64 = 0

    mutating func next() -> Data {
        var out = Data(repeating: 0, count: 12)
        var c = counter
        for i in 0..<8 {
            out[i] = UInt8(c & 0xff)
            c >>= 8
        }
        counter &+= 1
        return out
    }

    @inline(__always)
    mutating func nextAESGCMNonce() throws -> AES.GCM.Nonce {
        let c = counter
        counter &+= 1
        var raw: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                  UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            UInt8(truncatingIfNeeded: c),
            UInt8(truncatingIfNeeded: c >> 8),
            UInt8(truncatingIfNeeded: c >> 16),
            UInt8(truncatingIfNeeded: c >> 24),
            UInt8(truncatingIfNeeded: c >> 32),
            UInt8(truncatingIfNeeded: c >> 40),
            UInt8(truncatingIfNeeded: c >> 48),
            UInt8(truncatingIfNeeded: c >> 56),
            0, 0, 0, 0
        )
        return try withUnsafeBytes(of: &raw) { try AES.GCM.Nonce(data: $0) }
    }

    @inline(__always)
    mutating func nextChaChaNonce() throws -> ChaChaPoly.Nonce {
        let c = counter
        counter &+= 1
        var raw: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                  UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            UInt8(truncatingIfNeeded: c),
            UInt8(truncatingIfNeeded: c >> 8),
            UInt8(truncatingIfNeeded: c >> 16),
            UInt8(truncatingIfNeeded: c >> 24),
            UInt8(truncatingIfNeeded: c >> 32),
            UInt8(truncatingIfNeeded: c >> 40),
            UInt8(truncatingIfNeeded: c >> 48),
            UInt8(truncatingIfNeeded: c >> 56),
            0, 0, 0, 0
        )
        return try withUnsafeBytes(of: &raw) { try ChaChaPoly.Nonce(data: $0) }
    }
}

// MARK: - simple-obfs

/// 把非 Sendable 的 receive 回调装进 @unchecked Sendable 盒子，供
/// StreamRead 的 @Sendable 闭包捕获；回调本身仍由上层串行调用。
private final class ReceiveBox: @unchecked Sendable {
    let completion: (Data?, Bool, Error?) -> Void
    init(_ completion: @escaping (Data?, Bool, Error?) -> Void) {
        self.completion = completion
    }
    func call(_ data: Data?, _ done: Bool, _ error: Error?) {
        completion(data, done, error)
    }
}

/// simple-obfs HTTP 客户端：首包伪装成 `GET` 请求 body，服务端回 101 后

/// 直接搬原始字节。只包 TCP；SS 的 salt/地址/载荷都在请求 body 里。
private final class SimpleObfsHTTPStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let host: String
    private let port: UInt16
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var firstSend = true
    private var firstReceive = true
    private var prefix = Data()
    private var prefixOffset = 0
    private var failure: Error?
    private var closed = false
    private var _onFailure: ((Error) -> Void)?

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return _onFailure }
        set {
            lock.lock()
            _onFailure = newValue
            let error = failure
            lock.unlock()
            if let error, newValue != nil { newValue?(error) }
        }
    }

    init(inner: ProxyStream, host: String, port: UInt16, queue: DispatchQueue) {
        self.inner = inner
        self.host = host
        self.port = port
        self.queue = queue
        inner.onFailure = { [weak self] error in self?.fail(error) }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        guard !closed, failure == nil else {
            let error = failure ?? DialerError.transport("simple-obfs 已关闭")
            lock.unlock()
            completion(error)
            return
        }
        let first = firstSend
        if first { firstSend = false }
        lock.unlock()

        if first {
            let authority = port == 80 ? host : "\(host):\(port)"
            let key = SSRandom.bytes(16).base64EncodedString()
            var request = "GET / HTTP/1.1\r\n"
            request += "Host: \(authority)\r\n"
            request += "User-Agent: curl/7.54.0\r\n"
            request += "Upgrade: websocket\r\n"
            request += "Connection: Upgrade\r\n"
            request += "Sec-WebSocket-Key: \(key)\r\n"
            request += "Content-Length: \(data.count)\r\n\r\n"
            var body = Data(request.utf8)
            body.append(data)
            inner.send(body, completion: completion)
        } else {
            inner.send(data, completion: completion)
        }
    }

    private func consumePrefixLocked(maximumLength: Int) -> Data? {
        let available = prefix.count - prefixOffset
        guard available > 0 else { return nil }
        let n = min(max(1, maximumLength), available)
        if prefixOffset == 0 && n == prefix.count {
            let whole = prefix
            prefix = Data()
            return whole
        }
        let start = prefix.startIndex + prefixOffset
        let chunk = Data(prefix[start..<(start + n)])
        prefixOffset += n
        if prefixOffset == prefix.count {
            prefix = Data()
            prefixOffset = 0
        } else if prefixOffset >= 65536 && prefixOffset * 2 >= prefix.count {
            prefix.removeFirst(prefixOffset)
            prefixOffset = 0
        }
        return chunk
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if let chunk = consumePrefixLocked(maximumLength: maximumLength) {
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        if let failure { lock.unlock(); completion(nil, false, failure); return }
        if closed { lock.unlock(); completion(nil, true, nil); return }
        let first = firstReceive
        if first { firstReceive = false }
        lock.unlock()

        if first {
            let box = ReceiveBox(completion)
            StreamRead.until(stream: inner, marker: Data("\r\n\r\n".utf8),
                             limit: 32 * 1024) { [weak self] result in
                guard let self else { return }
                switch result {
                case .failure(let error):
                    self.fail(error)
                    box.call(nil, false, error)
                case .success(let (_, leftover)):
                    // 与 mihomo simple-obfs/http.go 对齐：找到 \r\n\r\n 即剥离响应头，
                    // 兼容 200 OK 与 101 Switching Protocols。
                    self.lock.lock()
                    self.prefix = leftover
                    self.prefixOffset = 0
                    self.lock.unlock()
                    self.deliver(maximumLength: maximumLength, box: box)
                }
            }
        } else {
            inner.receive(maximumLength: maximumLength, completion: completion)
        }
    }

    private func deliver(maximumLength: Int, box: ReceiveBox) {
        lock.lock()
        if let chunk = consumePrefixLocked(maximumLength: maximumLength) {
            lock.unlock()
            box.call(chunk, false, nil)
        } else {
            lock.unlock()
            inner.receive(maximumLength: maximumLength, completion: box.completion)
        }
    }

    func finishSend() { inner.finishSend() }

    func cancel() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        inner.cancel()
    }

    private func fail(_ error: Error) {
        lock.lock()
        guard failure == nil else { lock.unlock(); return }
        failure = error
        let handler = _onFailure
        lock.unlock()
        handler?(error)
    }

    private static func statusLine(_ head: Data) -> String {
        String(data: head, encoding: .isoLatin1)?
            .components(separatedBy: "\r\n").first ?? "?"
    }

    private static func statusCode(_ head: Data) -> Int? {
        let parts = statusLine(head).split(separator: " ")
        guard parts.count >= 2 else { return nil }
        return Int(parts[1])
    }
}

/// simple-obfs TLS 客户端。首包是伪 ClientHello，SS 数据塞进 session ticket；
/// 后续数据是 TLS application-data record。服务端回包首包丢弃 105 字节
/// fake ServerHello，再按 2 字节长度读 SS 数据。
private final class SimpleObfsTLSStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let server: String
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var firstSend = true
    private var firstReceive = true
    private var prefix = Data()
    private var prefixOffset = 0
    private var failure: Error?
    private var closed = false
    private var _onFailure: ((Error) -> Void)?

    private static let chunkSize = 16 * 1024

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return _onFailure }
        set {
            lock.lock()
            _onFailure = newValue
            let error = failure
            lock.unlock()
            if let error, newValue != nil { newValue?(error) }
        }
    }

    init(inner: ProxyStream, server: String, queue: DispatchQueue) {
        self.inner = inner
        self.server = server.isEmpty ? "bing.com" : server
        self.queue = queue
        inner.onFailure = { [weak self] error in self?.fail(error) }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        guard !closed, failure == nil else {
            let error = failure ?? DialerError.transport("simple-obfs 已关闭")
            lock.unlock()
            completion(error)
            return
        }
        let first = firstSend
        if first { firstSend = false }
        lock.unlock()

        if first {
            let firstLength = min(Self.chunkSize, data.count)
            var output = Self.clientHello(Data(data.prefix(firstLength)), server: server)
            if firstLength < data.count {
                Self.appendApplicationRecords(from: data, startOffset: firstLength, into: &output)
            }
            inner.send(output, completion: completion)
        } else if data.isEmpty {
            inner.send(Self.applicationRecord(data), completion: completion)
        } else {
            var output = Data()
            Self.appendApplicationRecords(from: data, startOffset: 0, into: &output)
            inner.send(output, completion: completion)
        }
    }

    private func consumePrefixLocked(maximumLength: Int) -> Data? {
        let available = prefix.count - prefixOffset
        guard available > 0 else { return nil }
        let n = min(max(1, maximumLength), available)
        if prefixOffset == 0 && n == prefix.count {
            let whole = prefix
            prefix = Data()
            return whole
        }
        let start = prefix.startIndex + prefixOffset
        let chunk = Data(prefix[start..<(start + n)])
        prefixOffset += n
        if prefixOffset == prefix.count {
            prefix = Data()
            prefixOffset = 0
        } else if prefixOffset >= 65536 && prefixOffset * 2 >= prefix.count {
            prefix.removeFirst(prefixOffset)
            prefixOffset = 0
        }
        return chunk
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if let chunk = consumePrefixLocked(maximumLength: maximumLength) {
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        if let failure { lock.unlock(); completion(nil, false, failure); return }
        if closed { lock.unlock(); completion(nil, true, nil); return }
        let first = firstReceive
        if first { firstReceive = false }
        lock.unlock()

        let box = ReceiveBox(completion)
        if first {
            // fake ServerHello：155? 客户端 Go 侧固定丢弃 105 字节。
            StreamRead.exactly(stream: inner, 105) { [weak self] result in
                guard let self else { return }
                switch result {
                case .failure(let error):
                    self.fail(error); box.call(nil, false, error)
                case .success(nil):
                    self.fail(DialerError.transport("simple-obfs tls 服务端提前关闭"))
                    box.call(nil, true, nil)
                case .success:
                    self.readLengthThenPayload(maximumLength: maximumLength,
                                               discardRecordHeader: false,
                                               box: box)
                }
            }
        } else {
            self.readLengthThenPayload(maximumLength: maximumLength,
                                       discardRecordHeader: true,
                                       box: box)
        }
    }

    private func readLengthThenPayload(
        maximumLength: Int,
        discardRecordHeader: Bool,
        box: ReceiveBox
    ) {
        let readLength: @Sendable () -> Void = { [weak self] in
            guard let self else { return }
            StreamRead.exactly(stream: self.inner, 2) { result in
                switch result {
                case .failure(let error):
                    self.fail(error)
                    box.call(nil, false, error)
                case .success(nil):
                    box.call(nil, true, nil)
                case .success(let lengthData):
                    let length = lengthData.map {
                        Int($0[0]) << 8 | Int($0[1])
                    } ?? 0
                    guard length > 0 else {
                        box.call(Data(), false, nil)
                        return
                    }
                    StreamRead.exactly(stream: self.inner, length) { payloadResult in
                        switch payloadResult {
                        case .failure(let error):
                            self.fail(error)
                            box.call(nil, false, error)
                        case .success(nil):
                            box.call(nil, true, nil)
                        case .success(let payload):
                            self.deliver(payload ?? Data(),
                                         maximumLength: maximumLength,
                                         box: box)
                        }
                    }
                }
            }
        }
        if discardRecordHeader {
            // 后续 record 是 [0x17,0x03,0x03,len16,payload]；先丢掉 3 字节 record 头。
            StreamRead.exactly(stream: inner, 3) { [weak self] result in
                guard let self else { return }
                switch result {
                case .failure(let error):
                    self.fail(error)
                    box.call(nil, false, error)
                case .success(nil):
                    box.call(nil, true, nil)
                case .success:
                    readLength()
                }
            }
        } else {
            // 首个 record 在丢弃 105 字节 fake ServerHello 后，直接就是 len16。
            readLength()
        }
    }

    private func deliver(_ data: Data, maximumLength: Int, box: ReceiveBox) {
        if data.count <= maximumLength {
            box.call(data, false, nil)
        } else {
            lock.lock()
            prefix = Data(data.dropFirst(maximumLength))
            prefixOffset = 0
            lock.unlock()
            box.call(Data(data.prefix(maximumLength)), false, nil)
        }
    }

    func finishSend() { inner.finishSend() }

    func cancel() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        inner.cancel()
    }

    private func fail(_ error: Error) {
        lock.lock()
        guard failure == nil else { lock.unlock(); return }
        failure = error
        let handler = _onFailure
        lock.unlock()
        handler?(error)
    }

    private static func appendApplicationRecords(from data: Data, startOffset: Int, into output: inout Data) {
        let remaining = data.count - startOffset
        guard remaining > 0 else { return }
        let chunks = (remaining + chunkSize - 1) / chunkSize
        output.reserveCapacity(output.count + remaining + chunks * 5)
        var offset = startOffset
        while offset < data.count {
            let len = min(chunkSize, data.count - offset)
            var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8) = (
                0x17, 0x03, 0x03,
                UInt8((len >> 8) & 0xFF),
                UInt8(len & 0xFF)
            )
            withUnsafeBytes(of: &hdr) { output.append(contentsOf: $0) }
            let start = data.startIndex + offset
            output.append(data[start..<(start + len)])
            offset += len
        }
    }

    private static func applicationRecord(_ data: Data) -> Data {
        var out = Data(capacity: 5 + data.count)
        var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8) = (
            0x17, 0x03, 0x03,
            UInt8((data.count >> 8) & 0xFF),
            UInt8(data.count & 0xFF)
        )
        withUnsafeBytes(of: &hdr) { out.append(contentsOf: $0) }
        out.append(data)
        return out
    }

    /// 与 simple-obfs 的 `makeClientHelloMsg` 对齐；只用于伪装，不是真 TLS。
    private static func clientHello(_ data: Data, server: String) -> Data {
        let time = UInt32(Date().timeIntervalSince1970)
        var random = Data()
        random.append(UInt8((time >> 24) & 0xFF))
        random.append(UInt8((time >> 16) & 0xFF))
        random.append(UInt8((time >> 8) & 0xFF))
        random.append(UInt8(time & 0xFF))
        random.append(SSRandom.bytes(28))
        let session = SSRandom.bytes(32)
        let serverBytes = Array(server.utf8)

        var body = Data([0x03, 0x03])
        body.append(random)
        body.append(UInt8(session.count))
        body.append(session)
        body.append(contentsOf: [0x00, 0x38])
        body.append(contentsOf: [
            0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f,
            0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
            0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
            0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
        ])
        body.append(contentsOf: [0x01, 0x00])

        var ext = Data()
        // session ticket extension 携带 SS 首包
        ext.append(contentsOf: [0x00, 0x23])
        append16(&ext, data.count)
        ext.append(data)

        // SNI
        ext.append(contentsOf: [0x00, 0x00])
        append16(&ext, serverBytes.count + 5)
        append16(&ext, serverBytes.count + 3)
        ext.append(0)
        append16(&ext, serverBytes.count)
        ext.append(contentsOf: serverBytes)

        ext.append(contentsOf: [0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02])
        ext.append(contentsOf: [0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08,
                                0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18])
        ext.append(contentsOf: [
            0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05,
            0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01,
            0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
        ])
        ext.append(contentsOf: [0x00, 0x16, 0x00, 0x00])
        ext.append(contentsOf: [0x00, 0x17, 0x00, 0x00])
        append16(&body, ext.count)
        body.append(ext)

        var handshake = Data([0x01])
        let handshakeLength = body.count
        handshake.append(UInt8((handshakeLength >> 16) & 0xFF))
        handshake.append(UInt8((handshakeLength >> 8) & 0xFF))
        handshake.append(UInt8(handshakeLength & 0xFF))
        handshake.append(body)

        var record = Data([0x16, 0x03, 0x01])
        append16(&record, handshake.count)
        record.append(handshake)
        return record
    }

    private static func append16(_ data: inout Data, _ value: Int) {
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }
}

// MARK: - v2ray-plugin mux

private final class ByteReadBox: @unchecked Sendable {
    let completion: (Result<Data?, Error>) -> Void
    init(_ completion: @escaping (Result<Data?, Error>) -> Void) {
        self.completion = completion
    }
    func call(_ result: Result<Data?, Error>) { completion(result) }
}

/// v2ray-plugin 的 mux 客户端（不是完整 smux）。服务端默认按 mux 帧解析；
/// SS 字节流作为 Keep/Data 帧载荷。只实现单条 [0,0] 会话 + 数据帧/keepalive/end。
private final class V2rayMuxStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let lock = NSLock()
    private var firstSend = true
    private var buffer = Data()
    private var bufferOffset = 0
    private var closed = false
    private var failure: Error?
    private var _onFailure: ((Error) -> Void)?

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return _onFailure }
        set {
            lock.lock()
            _onFailure = newValue
            let error = failure
            lock.unlock()
            if let error, newValue != nil { newValue?(error) }
        }
    }

    init(inner: ProxyStream) {
        self.inner = inner
        inner.onFailure = { [weak self] error in self?.fail(error) }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        guard !closed, failure == nil else {
            let error = failure ?? DialerError.transport("v2ray-plugin 已关闭")
            lock.unlock()
            completion(error)
            return
        }
        let first = firstSend
        if first { firstSend = false }
        lock.unlock()
        let chunkSize = 16 * 1024
        let chunks = max(1, (data.count + chunkSize - 1) / chunkSize)
        var out = Data(capacity: (first ? 14 : 0) + chunks * 8 + data.count)
        if first { out.append(Self.newFrame()) }
        // mux 数据帧的 dataLen 是 uint16；VLESS/SS 一次可能给 64KB+，
        // 必须拆成 <= 16KB 的帧，否则长度会被截断。
        var offset = 0
        repeat {
            let len = min(chunkSize, data.count - offset)
            var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
                0x00, 0x04,
                0x00, 0x00, 0x02, 0x01,
                UInt8((len >> 8) & 0xFF), UInt8(len & 0xFF)
            )
            withUnsafeBytes(of: &hdr) { out.append(contentsOf: $0) }
            if len > 0 {
                let start = data.startIndex + offset
                out.append(data[start..<(start + len)])
            }
            offset += len
        } while offset < data.count
        inner.send(out, completion: completion)
    }

    private func consumeBufferLocked(maximumLength: Int) -> Data? {
        let available = buffer.count - bufferOffset
        guard available > 0 else { return nil }
        let n = min(max(1, maximumLength), available)
        if bufferOffset == 0 && n == buffer.count {
            let whole = buffer
            buffer = Data()
            return whole
        }
        let start = buffer.startIndex + bufferOffset
        let chunk = Data(buffer[start..<(start + n)])
        bufferOffset += n
        if bufferOffset == buffer.count {
            buffer = Data()
            bufferOffset = 0
        } else if bufferOffset >= 65536 && bufferOffset * 2 >= buffer.count {
            buffer.removeFirst(bufferOffset)
            bufferOffset = 0
        }
        return chunk
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if let chunk = consumeBufferLocked(maximumLength: maximumLength) {
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        if let failure { lock.unlock(); completion(nil, false, failure); return }
        if closed { lock.unlock(); completion(nil, true, nil); return }
        lock.unlock()
        readFrame(maximumLength: maximumLength,
                  box: ReceiveBox(completion))
    }

    private func readFrame(maximumLength: Int, box: ReceiveBox) {
        StreamRead.exactly(stream: inner, 2) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.fail(error); box.call(nil, false, error)
            case .success(nil):
                box.call(nil, true, nil)
            case .success(let lengthData):
                let length = lengthData.map { Int($0[0]) << 8 | Int($0[1]) } ?? 0
                guard length >= 4, length <= 512 else {
                    let error = DialerError.transport("v2ray-plugin mux 帧长度非法 \(length)")
                    self.fail(error); box.call(nil, false, error)
                    return
                }
                self.readBody(length: length, maximumLength: maximumLength, box: box)
            }
        }
    }

    private func readBody(length: Int, maximumLength: Int, box: ReceiveBox) {
        StreamRead.exactly(stream: inner, 2) { [weak self] idResult in
            guard let self else { return }
            switch idResult {
            case .failure(let error):
                self.fail(error); box.call(nil, false, error)
            case .success(nil):
                box.call(nil, true, nil)
            case .success:
                StreamRead.exactly(stream: self.inner, 2) { statusResult in
                    switch statusResult {
                    case .failure(let error):
                        self.fail(error); box.call(nil, false, error)
                    case .success(nil):
                        box.call(nil, true, nil)
                    case .success(let statusData):
                        let opcode = statusData?[0] ?? 0
                        let option = statusData?[1] ?? 0
                        if opcode == 0x03 { // End
                            box.call(nil, true, nil); return
                        }
                        if opcode == 0x04 || option != 0x01 { // KeepAlive / 非数据帧
                            let skip = length - 4
                            if skip > 0 {
                                StreamRead.exactly(stream: self.inner, skip) { skipped in
                                    if case .failure(let error) = skipped {
                                        self.fail(error); box.call(nil, false, error)
                                    } else {
                                        self.readFrame(maximumLength: maximumLength, box: box)
                                    }
                                }
                            } else {
                                self.readFrame(maximumLength: maximumLength, box: box)
                            }
                            return
                        }
                        // Data：option=Data，后面是 2 字节 dataLen + payload。
                        StreamRead.exactly(stream: self.inner, 2) { lenResult in
                            switch lenResult {
                            case .failure(let error):
                                self.fail(error); box.call(nil, false, error)
                            case .success(nil):
                                box.call(nil, true, nil)
                            case .success(let dataLenData):
                                let dataLen = dataLenData.map {
                                    Int($0[0]) << 8 | Int($0[1])
                                } ?? 0
                                guard dataLen > 0 else {
                                    self.readFrame(maximumLength: maximumLength, box: box)
                                    return
                                }
                                StreamRead.exactly(stream: self.inner, dataLen) { payloadResult in
                                    switch payloadResult {
                                    case .failure(let error):
                                        self.fail(error); box.call(nil, false, error)
                                    case .success(nil):
                                        box.call(nil, true, nil)
                                    case .success(let payload):
                                        self.deliver(payload ?? Data(),
                                                     maximumLength: maximumLength,
                                                     box: box)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private func deliver(_ data: Data, maximumLength: Int, box: ReceiveBox) {
        if data.count <= maximumLength {
            box.call(data, false, nil)
        } else {
            lock.lock()
            buffer = Data(data.dropFirst(maximumLength))
            bufferOffset = 0
            lock.unlock()
            box.call(Data(data.prefix(maximumLength)), false, nil)
        }
    }

    func finishSend() {
        lock.lock()
        let first = firstSend
        if first { firstSend = false }
        lock.unlock()
        var out = Data()
        if first { out.append(Self.newFrame()) }
        out.append(contentsOf: [0x00, 0x04, 0x00, 0x00, 0x03, 0x00])
        inner.send(out) { _ in }
        inner.finishSend()
    }

    func cancel() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        inner.cancel()
    }

    private func fail(_ error: Error) {
        lock.lock()
        guard failure == nil else { lock.unlock(); return }
        failure = error
        let handler = _onFailure
        lock.unlock()
        handler?(error)
    }

    private static func newFrame() -> Data {
        // 目标固定 127.0.0.1:0：插件服务端会转发到它配置的 SS 服务端，
        // mux 的 New 帧只是建立会话，目标不参与 SS 寻址。
        let metadata: [UInt8] = [0x01, 0x00, 0x00, 0x01, 127, 0, 0, 1]
        let bodyLength = 2 + 2 + metadata.count
        var out = Data([UInt8(bodyLength >> 8), UInt8(bodyLength & 0xFF),
                        0x00, 0x00, 0x01, 0x00])
        out.append(contentsOf: metadata)
        return out
    }

    private static func keepFrame(_ data: Data) -> Data {
        // 与 mihomo/v2ray-plugin 一致：length 字段固定 4（id2 + status2），
        // 数据长度由后面的独立 uint16 表示，不是整帧长度。
        var out = Data([0x00, 0x04,
                        0x00, 0x00, 0x02, 0x01,
                        UInt8((data.count >> 8) & 0xFF), UInt8(data.count & 0xFF)])
        out.append(data)
        return out
    }
}
