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
/// `network` 支持 tcp / ws / grpc / h2 / httpupgrade / quic：ws/grpc/h2/httpupgrade
/// 走 TransportLayer 的传输层（h2 是 v2ray 的 HTTP/2：ALPN h2、PUT 到 path、
/// 裸字节载荷），quic 是 v2ray 的 QUIC 传输（ALPN h3，每条连接一条双向流）。
///
/// REALITY 是「取代 TLS 的外层」：自写 TLS 1.3 握手（RealityTLS.mm）之后，
/// 字节流照常交给 TransportLayer，所以 REALITY 可叠 tcp/ws/grpc/h2/httpupgrade，
/// 只有 QUIC（UDP + 独立的 TLS 1.3）与它互斥。Restls / ShadowTLS / JLS 是同一
/// 位置的另一种外层：真实 TLS 1.3 握手对象是伪装站点，Restls / ShadowTLS 握手
/// 后是各自的记录层，JLS 握手后仍是普通 TLS 记录层，同样可叠
/// tcp/ws/grpc/h2/httpupgrade。ALPN 按 network 决定：
/// ws/httpupgrade 请求 http/1.1、grpc/h2 请求 h2。
///
/// `client-fingerprint: chrome` 已实现：非 REALITY 的普通 TLS 链路改走
/// RealityTLS.mm 里 opt-in 的通用 Chrome 指纹路径（自建 Chrome 120 形态
/// ClientHello，含 ECH GREASE / padding，握手后仍是普通 TLS 记录层）。
/// REALITY 本来就用同一份自建引擎的 Chrome 形态，不重复接线；其它浏览器
/// 指纹（firefox/safari/...）明确拒绝。与 ShadowTLS / Restls / JLS（各自
/// 占外层 TLS）、mTLS/ECH/pinning/name-cert-verify（BoringTLS 的 ClientHello
/// 定制）、QUIC（UDP 上的 TLS）、节点级网络选项（自建 socket）、gRPC 连接池、
/// 链式拨号都互斥，见 `clientFingerprintError`。
final class TrojanDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["trojan"] }

    struct RealityConfig {
        let publicKey: Data
        let shortId: Data
        let serverName: String
    }

    /// 当前 Trojan 没有实现的 TLS/transport 修饰器。带这些字段的节点不是
    /// 普通 Trojan，静默忽略会按错误握手连接。
    ///
    /// 通用 TLS 修饰器（mTLS/ECH/pinning/name-cert-verify）已由 BoringTLSStream
    /// 实现，不在这里；REALITY / ShadowTLS / Restls / JLS 已接线；TLSMirror
    /// 以及 mux 仍然明确拒绝。
    static func unsupportedModifier(config: [String: String],
                                    maps: [String: [String: String]]) -> String? {
        let mapKeys = ["tlsmirror-opts", "mux"]
        for key in mapKeys {
            if let value = maps[key], !value.isEmpty { return key }
        }
        let flatKeys = ["jls", "tlsmirror", "ech", "mux"]
        for key in flatKeys where config.bool(key) { return key }
        if let ssOpts = maps["ss-opts"], ssOpts.bool("enabled") { return "ss-opts" }
        if UnsupportedSmux.isEnabled(maps: maps) { return "smux" }
        return nil
    }

    /// ShadowTLS v3 的组合校验；返回错误说明，nil 表示可用。
    ///
    /// Trojan 天生是 TLS 协议，所以 ShadowTLS 直接取代那层 TLS；不能与
    /// REALITY 叠加（两者都是外层安全模式）、不能与 mTLS/ECH/pinning 叠加、
    /// 也不能与 QUIC（UDP 传输）或节点级网络选项（ShadowTLS 自己建 socket）
    /// 叠加。这些组合全部明确拒绝，不静默退回普通 TLS。
    static func shadowTLSError(config: [String: String],
                               maps: [String: [String: String]],
                               reality: RealityConfig?, network: String,
                               tls: ProxyTLS) -> String? {
        let parsed = ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "")
        if let error = parsed.error {
            return "shadow-tls-opts 配置无效：\(error)"
        }
        guard parsed.options != nil else { return nil }
        if reality != nil {
            return "ShadowTLS 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
        }
        if tls.needsBoringTLS {
            return "ShadowTLS 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
        }
        if network == "quic" {
            return "ShadowTLS 是 TCP 传输，不支持 network=quic"
        }
        if NetOptions.parse(config: config).options.hasOptions {
            return "ShadowTLS 的连接由 ShadowTLSStream 自己建立，"
                + "无法应用网络选项（interface-name/ip-version）"
        }
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            return "ShadowTLS + gRPC 连接池未实现"
        }
        return nil
    }

    /// Restls 的组合校验；返回错误说明，nil 表示可用。
    ///
    /// Trojan 天生是 TLS 协议，Restls 直接取代那层 TLS（不需要 `tls: true`，
    /// mihomo 的 trojan 也没有 tls 开关）；握手后 tcp/ws/grpc/h2/httpupgrade
    /// 都与普通 TLS 路径共用同一套 TransportLayer 封装。明确拒绝：
    ///   - 与 ShadowTLS / REALITY 叠加（都是外层 TLS 安全模式）；
    ///   - mTLS/ECH/pinning/name-cert-verify（这些是 BoringTLS 的自定义
    ///     ClientHello，Restls 的 TLS 1.3 由自写 plain 引擎完成）；
    ///   - QUIC（UDP + 独立 TLS 1.3，Restls 是 TCP 上的 TLS 1.3 替代）；
    ///   - 节点级网络选项（interface-name/ip-version：Restls 自己建 socket）；
    ///   - gRPC 连接池（池的建连工厂走 ProxyTransport，Restls 是另一条 TLS 路径）。
    static func restlsError(config: [String: String],
                            maps: [String: [String: String]],
                            reality: RealityConfig?, network: String,
                            tls: ProxyTLS) -> String? {
        let parsed = RestlsClientOptions.parse(config: config, maps: maps)
        if let error = parsed.error { return "restls-opts 配置无效：\(error)" }
        guard parsed.options != nil else { return nil }
        if ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "").options != nil {
            return "Restls 与 ShadowTLS 互斥（两者都取代 TLS 外层）"
        }
        if reality != nil {
            return "Restls 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
        }
        if tls.needsBoringTLS {
            return "Restls 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
        }
        if network == "quic" {
            return "Restls 是 TCP 上的 TLS 1.3 替代，不支持 network=quic"
        }
        if NetOptions.parse(config: config).options.hasOptions {
            return "Restls 的连接由 RestlsStream 自己建立，"
                + "无法应用网络选项（interface-name/ip-version）"
        }
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            return "Restls + gRPC 连接池未实现（池的建连工厂走 ProxyTransport，"
                + "Restls 是另一条 TLS 路径）"
        }
        return nil
    }

    /// JLS 的组合校验；返回错误说明，nil 表示可用。
    ///
    /// Trojan 天生是 TLS 协议，JLS 直接取代那层 TLS（不需要 `tls: true`，
    /// mihomo 的 trojan 也没有 tls 开关）；握手后 tcp/ws/grpc/h2/httpupgrade
    /// 都与普通 TLS 路径共用同一套 TransportLayer 封装。明确拒绝（依据见
    /// `ne/Proxy/Core/JLS.swift` 顶部与 mihomo v1.19.34）：
    ///   - 与 ShadowTLS / Restls / REALITY 叠加：mihomo 客户端
    ///     `adapter/outbound/trojan.go` 把 ShadowTLS/Restls/JLS/REALITY 放进同一个
    ///     `securityModes` 列表，长度 > 1 直接报 "security modes are mutually
    ///     exclusive"；四者都取代外层 TLS，叠加没有语义。
    ///   - mTLS/ECH/pinning/name-cert-verify（这些是 BoringTLS 的自定义
    ///     ClientHello，JLS 的 TLS 1.3 由自写 plain 引擎完成；ECH 还会被
    ///     jls-tls 直接拒绝）；
    ///   - QUIC（UDP 传输 + 独立 TLS 1.3，JLS 是 TCP 上的 TLS 1.3 替代）；
    ///   - 节点级网络选项（interface-name/ip-version：JLS 自己建 socket）；
    ///   - gRPC 连接池（池的建连工厂走 ProxyTransport，JLS 是另一条 TLS 路径）。
    static func jlsError(config: [String: String],
                         maps: [String: [String: String]],
                         reality: RealityConfig?, network: String,
                         tls: ProxyTLS) -> String? {
        let parsed = JLSClientOptions.parse(config: config, maps: maps)
        if let error = parsed.error { return "jls-opts 配置无效：\(error)" }
        guard parsed.options != nil else { return nil }
        if ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "").options != nil {
            return "JLS 与 ShadowTLS 互斥（两者都取代 TLS 外层）"
        }
        if RestlsClientOptions.parse(config: config, maps: maps).options != nil {
            return "JLS 与 Restls 互斥（两者都取代 TLS 外层）"
        }
        if reality != nil {
            return "JLS 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
        }
        if tls.needsBoringTLS {
            return "JLS 不能与 mTLS/ECH/pinning/name-cert-verify 叠加（JLS 的"
                + " TLS 1.3 由自写 plain 引擎完成，且 ECH 与 JLS 不兼容）"
        }
        if network == "quic" {
            return "JLS 是 TCP 上的 TLS 1.3 替代，不支持 network=quic"
        }
        if NetOptions.parse(config: config).options.hasOptions {
            return "JLS 的连接由 JLSStream 自己建立，"
                + "无法应用网络选项（interface-name/ip-version）"
        }
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            return "JLS + gRPC 连接池未实现（池的建连工厂走 ProxyTransport，"
                + "JLS 是另一条 TLS 路径）"
        }
        return nil
    }

    /// `client-fingerprint` 的解析与组合校验；返回错误说明，nil = 没配置或可用。
    ///
    /// 本轮只实现 `chrome`：非 REALITY 链路用自建 Chrome 120 形态 ClientHello
    /// （RealityTLS.mm 的 opt-in 通用路径）。REALITY 已经在用同一份引擎的 Chrome
    /// 形态，`client-fingerprint: chrome` 是既有语义（不重复接线，仍接受）；
    /// 其它浏览器指纹明确拒绝，绝不静默退回系统 TLS。
    ///
    /// 互斥项的依据：
    ///   - ShadowTLS / Restls / JLS：mihomo 把它们和 REALITY 放在同一个
    ///     `securityModes` 列表里，各自取代外层 TLS，叠加没有语义；
    ///   - mTLS / ECH / pinning / name-cert-verify：这些修饰器要在 BoringTLS 的
    ///     ClientHello 上生效，而 Chrome 指纹由自建 TLS 引擎构造 ClientHello，
    ///     两者不是同一条 client hello；
    ///   - QUIC：QUIC 有自己的 TLS 1.3（Initial 里的 ClientHello 由 QUIC 栈发），
    ///     这里实现的是 TCP 上的 TLS 1.3 ClientHello；
    ///   - 节点级网络选项：自建引擎自己开 socket，无法应用 interface-name /
    ///     ip-version（与 REALITY / ShadowTLS / Restls / JLS 同样的限制）；
    ///   - gRPC 连接池：池的建连工厂走 ProxyTransport，那条路径不经过本引擎。
    static func clientFingerprintError(config: [String: String],
                                       maps: [String: [String: String]],
                                       reality: RealityConfig?, network: String,
                                       tls: ProxyTLS, net: NetOptions,
                                       grpcPooled: Bool) -> String? {
        let raw = (config["client-fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        guard !raw.isEmpty else { return nil }
        guard ClientFingerprint.normalize(raw) != nil else {
            return "client-fingerprint=\(raw) 未实现（支持 chrome / firefox / safari / edge / ios / android / random 等）"
        }
        // REALITY 服务端只校验 X25519/ShortID，不校验浏览器指纹；兼容常见订阅中的任意指纹值。
        if reality != nil {
            return nil
        }
        if ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "").options != nil {
            return "client-fingerprint 与 ShadowTLS 互斥（两者都占外层 TLS）"
        }
        if RestlsClientOptions.parse(config: config, maps: maps).options != nil {
            return "client-fingerprint 与 Restls 互斥（两者都占外层 TLS）"
        }
        if JLSClientOptions.parse(config: config, maps: maps).options != nil {
            return "client-fingerprint 与 JLS 互斥（两者都占外层 TLS）"
        }
        if tls.needsBoringTLS {
            return "client-fingerprint 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
                + "（这些修饰器在 BoringTLS 的 ClientHello 上生效，指纹由自建引擎构造）"
        }
        if network == "quic" {
            return "client-fingerprint 是 TCP 上的 TLS 1.3 ClientHello，"
                + "不支持 network=quic（QUIC 的 ClientHello 由 QUIC 栈发）"
        }
        if net.hasOptions {
            return "client-fingerprint 的连接由自建 TLS 引擎建立，"
                + "无法应用网络选项（interface-name/ip-version）"
        }
        if grpcPooled {
            return "client-fingerprint + gRPC 连接池未实现（池的建连工厂走"
                + " ProxyTransport，不经过自建 TLS 引擎）"
        }
        return nil
    }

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
        let serverName = (reality["server-name"] ?? reality["serverName"]
            ?? config["sni"] ?? config["servername"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        return RealityConfig(publicKey: Data(publicKey),
                             shortId: Data(shortId),
                             serverName: serverName)
    }

    /// tcp / ws / grpc / h2 / quic / httpupgrade 都有原生传输层；其它 network 交回 Go。
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        guard network == "tcp" || network.isEmpty || network == "ws"
                || network == "grpc" || network == "h2" || network == "quic"
                || network == "httpupgrade" else {
            return false
        }
        if unsupportedModifier(config: config, maps: maps) != nil { return false }
        if network == "ws" {
            let wsOpts = WebSocketOptions.make(config: config, maps: maps,
                                               server: config["server"] ?? "",
                                               sni: config["sni"] ?? "")
            if wsOpts.validationError != nil { return false }
        }
        // gRPC gun 连接池：参数非法明确拒绝；合法配置走 TransportLayer 的池化
        // 路径（连接复用 + max-connections/min-streams/max-streams 限流）。
        if network == "grpc" {
            if GRPCOptions.make(config: config, maps: maps).rejection != nil {
                return false
            }
        }
        // 节点级网络选项：非法值注册阶段拒绝；REALITY / QUIC / grpc 连接池
        // 的底层连接不经过共享 TCP 拨号层，配了就无法生效，同样拒绝。
        let netOptions = NetOptions.parse(config: config)
        if netOptions.error != nil { return false }
        let reality = realityConfig(config: config, maps: maps)
        if netOptions.options.hasOptions {
            if reality != nil { return false }
            if network == "grpc",
               TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
                return false
            }
        }
        if reality != nil {
            // REALITY 是 TCP 上的 TLS 1.3 认证层：握手后字节流照常交给
            // TransportLayer（ws/grpc/h2/httpupgrade），与普通 TLS 路径同构。
            // QUIC 是 UDP + 自己的一套 TLS 1.3，与 REALITY 互斥；gRPC 连接池的
            // 底层连接由 ProxyTransport 建立，REALITY 是另一条 TLS 路径，未接池。
            guard network == "tcp" || network.isEmpty || network == "ws"
                    || network == "grpc" || network == "h2"
                    || network == "httpupgrade" else { return false }
            if network == "grpc",
               TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
                return false
            }
        } else if config.bool("reality") || maps["reality-opts"] != nil {
            // 有 reality 字段但参数不合法：拒绝，不能按普通 TLS 连接。
            return false
        }
        // 通用 TLS 修饰器：mTLS / ECH / pinning / name-cert-verify 由
        // BoringSSL 路径实现。配置本身不合法的节点在注册阶段就拒绝。
        let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                maps: maps)
        if tls.configError != nil { return false }
        // client-fingerprint：只支持 chrome；与 ShadowTLS/Restls/JLS、BoringTLS
        // 修饰器、QUIC、网络选项、gRPC 连接池互斥。配置非法或组合不支持都必须
        // 在注册阶段明确拒绝（不能静默退回系统 TLS）。
        let grpcPooled = network == "grpc"
            && TransportLayer.grpcPoolingEnabled(config: config, maps: maps)
        if clientFingerprintError(config: config, maps: maps, reality: reality,
                                  network: network, tls: tls,
                                  net: netOptions.options,
                                  grpcPooled: grpcPooled) != nil {
            return false
        }
        if tls.needsBoringTLS {
            // REALITY 的 TLS 不是这条路径；QUIC 通过 SwiftQUIC 支持 mTLS/ECH/pinning，但不支持 name-cert-verify。
            if reality != nil { return false }
            if network == "quic" && !tls.nameCertVerify.isEmpty { return false }
        }
        if shadowTLSError(config: config, maps: maps, reality: reality,
                          network: network, tls: tls) != nil {
            return false
        }
        if restlsError(config: config, maps: maps, reality: reality,
                       network: network, tls: tls) != nil {
            return false
        }
        if jlsError(config: config, maps: maps, reality: reality,
                    network: network, tls: tls) != nil {
            return false
        }
        return true
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let cachedPasswordHeader: [UInt8]
    private let network: String
    private let config: [String: String]
    private let maps: [String: [String: String]]
    private let quicCore: QUICTransportCore?

    func resetPooledConnections() {
        guard let quicCore else { return }
        Task { await quicCore.reset() }
    }
    private let reality: RealityConfig?
    private let tls: ProxyTLS
    /// 节点级 mihomo 网络选项（interface-name / ip-version）；空 = 现行为。
    private let net: NetOptions
    private let configError: String?
    /// ShadowTLS v3 外层（nil = 普通系统 TLS/BoringTLS/REALITY 路径）。
    private let shadowTLS: ShadowTLSClientOptions?
    /// Restls 外层（nil = 普通系统 TLS/BoringTLS/REALITY/ShadowTLS 路径）。
    private let restls: RestlsClientOptions?
    /// JLS 外层（nil = 普通系统 TLS/BoringTLS/REALITY/ShadowTLS/Restls 路径）。
    private let jls: JLSClientOptions?
    /// `client-fingerprint`（只支持 "chrome"）。非 nil 时普通 TLS 链路改走
    /// RealityTLS.mm 的通用 Chrome 指纹路径；REALITY 已自带同一形态，不重复。
    private let clientFingerprint: String?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.maps = maps
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        let passwordValue = config["password"] ?? ""
        self.password = passwordValue
        self.cachedPasswordHeader = Array(Self.sha224Hex(passwordValue).utf8) + [0x0D, 0x0A]
        let networkValue = (config["network"] ?? "tcp").lowercased()
        self.network = networkValue
        let realityValue = Self.realityConfig(config: config, maps: maps)
        self.reality = realityValue
        let tlsValue = ProxyTLS.from(config: config, server: self.server, maps: maps)
        self.tls = tlsValue
        let netParsed = NetOptions.parse(config: config)
        self.net = netParsed.options
        let grpcPooled = networkValue == "grpc"
            && TransportLayer.grpcPoolingEnabled(config: config, maps: maps)
        let shadowParsed = ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: self.server)
        self.shadowTLS = shadowParsed.options
        let shadowError = Self.shadowTLSError(config: config, maps: maps,
                                              reality: realityValue,
                                              network: networkValue, tls: tlsValue)
        let restlsParsed = RestlsClientOptions.parse(config: config, maps: maps)
        self.restls = restlsParsed.options
        let restlsError = Self.restlsError(config: config, maps: maps,
                                           reality: realityValue,
                                           network: networkValue, tls: tlsValue)
        let jlsParsed = JLSClientOptions.parse(config: config, maps: maps)
        self.jls = jlsParsed.options
        let jlsError = Self.jlsError(config: config, maps: maps,
                                     reality: realityValue,
                                     network: networkValue, tls: tlsValue)
        let rawFingerprint = (config["client-fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        self.clientFingerprint = rawFingerprint.isEmpty
            ? nil : (ClientFingerprint.normalize(rawFingerprint) ?? rawFingerprint.lowercased())
        let fingerprintError = Self.clientFingerprintError(
            config: config, maps: maps, reality: realityValue,
            network: networkValue, tls: tlsValue, net: netParsed.options,
            grpcPooled: grpcPooled)
        if let modifier = Self.unsupportedModifier(config: config, maps: maps) {
            self.configError = "trojan 暂不支持修饰器 \(modifier)"
        } else if let restlsError {
            self.configError = "trojan \(restlsError)"
        } else if let jlsError {
            self.configError = "trojan \(jlsError)"
        } else if let shadowError {
            self.configError = "trojan \(shadowError)"
        } else if let netError = netParsed.error {
            self.configError = "trojan 网络选项无效：\(netError)"
        } else if netParsed.options.hasOptions && realityValue != nil {
            self.configError = "trojan REALITY 的底层 socket 由自写 TLS 建立，"
                + "无法应用网络选项（interface-name/ip-version），明确拒绝"
        } else if netParsed.options.hasOptions && grpcPooled {
            self.configError = "trojan grpc 连接池共享底层连接，"
                + "无法按节点应用网络选项（interface-name/ip-version），明确拒绝"
        } else if realityValue != nil && networkValue == "quic" {
            self.configError = "trojan REALITY 与 QUIC 互斥（QUIC 是 UDP 传输，"
                + "REALITY 是 TCP 上的 TLS 1.3 认证层）"
        } else if realityValue != nil
                    && !["tcp", "ws", "grpc", "h2", "httpupgrade"]
                        .contains(networkValue) {
            self.configError = "trojan REALITY 不支持 network=\(networkValue)"
                + "（支持 tcp/ws/grpc/h2/httpupgrade）"
        } else if realityValue != nil && grpcPooled {
            self.configError = "trojan REALITY + gRPC 连接池未实现（池的建连工厂"
                + "走 ProxyTransport，REALITY 是自写 TLS 路径）"
        } else if (config.bool("reality") && realityValue == nil)
                    || (maps["reality-opts"] != nil && realityValue == nil) {
            self.configError = "trojan reality-opts 参数不合法"
        } else if let fingerprintError {
            self.configError = "trojan \(fingerprintError)"
        } else if let tlsError = tlsValue.configError {
            self.configError = "trojan TLS 修饰器配置无效：\(tlsError)"
        } else if tlsValue.needsBoringTLS && realityValue != nil {
            self.configError = "trojan REALITY 的 TLS 不支持 mTLS/ECH/pinning/name-cert-verify"
        } else if tlsValue.needsBoringTLS && networkValue == "quic" && !tlsValue.nameCertVerify.isEmpty {
            self.configError = "trojan quic 暂不支持 name-cert-verify"
        } else {
            self.configError = nil
        }
        if self.network == "quic" {
            let alpn = (config["alpn"] ?? "h3")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            self.quicCore = QUICTransportCore(
                host: self.server, port: self.port,
                sni: tlsValue.serverName,
                alpn: alpn.isEmpty ? ["h3"] : alpn,
                skipVerify: tlsValue.skipVerify,
                fingerprint: tlsValue.fingerprint,
                echConfigList: tlsValue.echConfigList,
                clientCertPEM: tlsValue.clientCertificatePEM,
                clientKeyPEM: tlsValue.clientPrivateKeyPEM,
                interfaceName: netParsed.options.interfaceName,
                ipVersion: netParsed.options.ipVersion.rawValue
            )
        } else {
            self.quicCore = nil
        }
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    /// 能否在已有代理流上完成 Trojan 握手（dialer-proxy / underlying-proxy）。
    ///
    /// REALITY 通过 `RealityOverStream`（socketpair + 自写引擎的 fd 传输）
    /// 跑在前置流上，之后照常套 ws/grpc/h2/httpupgrade——与非链式 REALITY
    /// 同一套代码。普通 TLS 路径仍然只覆盖 network=tcp。
    var supportsChaining: Bool {
        guard configError == nil else { return false }
        guard shadowTLS == nil, restls == nil, jls == nil,
              !tls.needsBoringTLS, tls.configError == nil else {
            return false
        }
        if reality != nil {
            // REALITY 的 network 组合在 init 的 configError 里已经校验过；
            // 这里只排除 vision 之类与 REALITY 无关的其它路径。
            return true
        }
        guard network == "tcp" || network.isEmpty else { return false }
        guard clientFingerprint == nil else { return false }
        return true
    }

    /// 在已有底层流上做 Trojan：先 TLS，再发密码头和 CONNECT 目标。
    /// ws/grpc/h2 需要额外的传输层，暂不支持链式。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let configError {
            base.cancel()
            completion(.failure(DialerError.badConfig(configError)))
            return
        }
        if net.hasOptions {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan 链式拨号无法应用网络选项（interface-name/ip-version）："
                + "底层连接由链式前置拨号器建立，明确拒绝而不是静默忽略")))
            return
        }
        // REALITY：自写 TLS 1.3 跑在前置流上（socketpair 桥），之上与
        // 非链式 REALITY 一样可以套 ws/grpc/h2/httpupgrade。
        if let reality {
            guard shadowTLS == nil, restls == nil, jls == nil,
                  !tls.needsBoringTLS else {
                base.cancel()
                completion(.failure(DialerError.badConfig(
                    "trojan REALITY 链式拨号与 ShadowTLS/Restls/JLS/mTLS 互斥")))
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
            let header = Data(headerBytes)
            let sni = reality.serverName.isEmpty ? server : reality.serverName
            let alpnResolution = RealityTransportALPN.resolve(config: config,
                                                              network: network)
            if let error = alpnResolution.error {
                base.cancel()
                completion(.failure(DialerError.badConfig(error)))
                return
            }
            let once = OnceFlag()
            RealityOverStream.connect(base: base, sni: sni,
                                      publicKey: reality.publicKey,
                                      shortId: reality.shortId.isEmpty
                                          ? nil : reality.shortId,
                                      alpn: alpnResolution.alpn,
                                      queue: queue) { [self] result in
                switch result {
                case .failure(let error):
                    if once.fire() { completion(.failure(error)) }
                case .success(let realityStream):
                    guard once.fire() else { return }
                    finishReality(stream: realityStream.tls,
                                  adapter: realityStream, header: header,
                                  sni: sni,
                                  requiredALPN: alpnResolution.required,
                                  handshakeError: nil, queue: queue,
                                  completion: completion)
                }
            }
            return
        }
        guard network == "tcp" || network.isEmpty else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan network=\(network) 暂不支持链式拨号")))
            return
        }
        guard shadowTLS == nil else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan ShadowTLS 暂不支持链式拨号（它自己开裸 socket 做握手）")))
            return
        }
        guard restls == nil else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan Restls 暂不支持链式拨号（它自己开裸 socket 做 TLS 1.3 握手）")))
            return
        }
        guard jls == nil else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan JLS 暂不支持链式拨号（它自己开裸 socket 做 TLS 1.3 握手）")))
            return
        }
        guard clientFingerprint == nil else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan client-fingerprint 暂不支持链式拨号（它自己开裸 socket 做"
                + " Chrome 指纹 TLS 1.3 握手）")))
            return
        }
        if tls.needsBoringTLS || tls.configError != nil {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "trojan 链式拨号暂不支持 mTLS/ECH/pinning/name-cert-verify")))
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

    var supportsEndpointIndependentUDP: Bool { true }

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

    /// 链式 UDP：base 已经连到本节点服务器，做普通 TLS 后发 UDP ASSOCIATE。
    /// 只支持普通 TLS；REALITY/ShadowTLS/Restls/JLS/指纹/ws/grpc/h2 暂不支持。
    func udpTransportOver(base: ProxyStream, host: String, port targetPort: UInt16,
                          queue: DispatchQueue) -> UDPFlowTransport? {
        if configError != nil || net.hasOptions || network != "tcp" && !network.isEmpty
            || shadowTLS != nil || restls != nil || jls != nil
            || reality != nil || clientFingerprint != nil || tls.needsBoringTLS {
            base.cancel()
            return nil
        }
        guard !server.isEmpty, port > 0, !password.isEmpty else {
            base.cancel(); return nil
        }
        var header = passwordHeader()
        header.append(0x03)              // CMD = UDP ASSOCIATE
        header.append(contentsOf: [0x01, 0, 0, 0, 0, 0, 0])
        header.append(contentsOf: [0x0D, 0x0A])
        let headerData = Data(header)
        let tls = ProxyTLS.from(config: config, server: server)
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var stream: ProxyStream? }
        let box = Box()
        TLSOverStream.connect(base: base, serverName: tls.serverName,
                              skipVerify: tls.skipVerify, alpn: tls.alpn,
                              queue: queue) { result in
            switch result {
            case .failure:
                base.cancel()
            case .success(let stream):
                stream.send(headerData) { error in
                    if let error {
                        stream.cancel()
                    } else {
                        box.stream = stream
                    }
                    sem.signal()
                }
                return
            }
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 5) == .success, let stream = box.stream else {
            return nil
        }
        return TrojanUDPTransport(stream: stream, queue: queue)
    }

    private func passwordHeader() -> [UInt8] {
        cachedPasswordHeader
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
        if let configError {
            completion(.failure(DialerError.badConfig(configError)))
            return
        }
        if let reality {
            openRealityStream(header: header, reality: reality,
                              queue: queue, completion: completion)
            return
        }
        guard network == "tcp" || network.isEmpty || network == "ws"
                || network == "grpc" || network == "h2" || network == "quic"
                || network == "httpupgrade" else {
            completion(.failure(DialerError.badConfig("trojan 暂不支持 network=\(network)")))
            return
        }

        // Restls：取代 Trojan 天生那层 TLS（与 ShadowTLS 同一位置，两者互斥，
        // 见 restlsError）。外层是与伪装站点（mihomo listener 的 res-tls.dest）
        // 的真实 TLS 1.3 握手，之后字节流上是 Restls 记录层；ws/grpc/h2/
        // httpupgrade 与普通 TLS 路径共用同一套 wrapTransportAndSend 封装。
        if let restls {
            openRestlsStream(header: header, config: restls,
                             queue: queue, completion: completion)
            return
        }

        // JLS：与 Restls / ShadowTLS 同一位置，取代 Trojan 天生那层 TLS（三者
        // 互斥，见 jlsError）。JLS 的认证在 TLS 1.3 握手层（ClientHello /
        // ServerHello.random），握手后**仍是普通 TLS 记录层**（不像 Restls /
        // ShadowTLS 切裸字节流），所以 ws/grpc/h2/httpupgrade 与普通 TLS 路径
        // 共用 wrapTransportAndSend。Trojan UDP associate 也复用这条流。
        // SNI 必须等于服务端 `jls-config.sni`（未配置时是 `jls-config.dest`
        // 的主机名），否则 JLS 认证失败并回落伪装站点。
        if let jls {
            openJLSStream(header: header, config: jls,
                          queue: queue, completion: completion)
            return
        }

        // ShadowTLS v3：取代普通 TLS 作为外层，之后照常套 ws/grpc/h2/httpupgrade。
        if let shadowTLS {
            openShadowStream(header: header, config: shadowTLS,
                             queue: queue, completion: completion)
            return
        }

        // client-fingerprint: chrome（非 REALITY 的普通 TLS 链路）：外层 TLS 改
        // 走 RealityTLS.mm 的通用 Chrome 指纹引擎（自建 ClientHello + 普通 TLS
        // 记录层），之后 ws/grpc/h2/httpupgrade 与普通 TLS 路径共用
        // wrapTransportAndSend。REALITY 在更上面已经 return（同一份 Chrome 形态）。
        if clientFingerprint != nil {
            openChromeTLSStream(header: header, queue: queue,
                                completion: completion)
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
                    let wrapped = SwiftQUICProxyStream(stream: stream, queue: queue)
                    wrapped.send(payload) { error in
                        if let error {
                            wrapped.cancel()
                            queue.async {
                                completion(.failure(DialerError.transport("trojan quic: \(error)")))
                            }
                        } else {
                            queue.async { completion(.success(wrapped)) }
                        }
                    }
                } catch {
                    queue.async {
                        completion(.failure(DialerError.transport("trojan quic: \(error)")))
                    }
                }
            }
            return
        }

        var tlsValue = tls
        if network == "grpc" || network == "h2" {
            tlsValue.alpn = ["h2"]
        } else if network == "ws" || network == "httpupgrade" {
            if tlsValue.alpn.isEmpty { tlsValue.alpn = ["http/1.1"] }
        } else if network == "tcp" || network.isEmpty {
            if tlsValue.alpn.isEmpty { tlsValue.alpn = ["h2", "http/1.1"] }
        }
        let tlsOptions = tlsValue
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            // gun 连接池：底层 TLS/H2 连接由池复用，这里只提供建连工厂。
            let base = GRPCBaseFactory(
                key: TransportLayer.grpcBaseKey(server: server, port: port,
                                                tls: tlsOptions),
                open: { [server, port, tlsOptions, net] baseQueue, done in
                    ProxyTransport.connectStream(server: server, port: port,
                                                 tls: tlsOptions, net: net,
                                                 queue: baseQueue, completion: done)
                })
            TransportLayer.openPooledGRPC(
                config: config, maps: maps, server: server,
                sni: tlsOptions.serverName, scheme: "https",
                base: base, queue: queue
            ) { wrapped in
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
            return
        }
        ProxyTransport.connectStream(server: server, port: port, tls: tlsOptions,
                                     net: net, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let stream):
                self.wrapTransportAndSend(conn: stream, header: header,
                                          sni: tlsOptions.serverName,
                                          queue: queue, completion: completion)
            }
        }
    }

    /// 在已就绪的外层字节流上套传输层（httpupgrade / ws / grpc / h2），
    /// 然后发 Trojan 密码头与 CONNECT 目标。
    ///
    /// 四个外层形态共用：普通 TLS（ProxyTransport）、ShadowTLS v3（握手后是
    /// ShadowTLS 记录层）、Restls（握手后是 Restls 记录层）、REALITY（握手后是
    /// 自写 TLS 记录层）。传输层只认「字节流」，与谁实现的 TLS 无关，所以不复制
    /// 四份封装代码。
    private func wrapTransportAndSend(conn: ProxyStream, header: Data, sni: String,
                                      queue: DispatchQueue,
                                      completion: @escaping @Sendable
                                      (Result<ProxyStream, Error>) -> Void) {
        let sendHeader: @Sendable (ProxyStream) -> Void = { inner in
            inner.send(header) { err in
                if let err {
                    inner.cancel()
                    completion(.failure(err))
                    return
                }
                completion(.success(inner))
            }
        }
        // HTTPUpgrade：HTTP/1.1 Upgrade 之后是裸字节流（V2Ray httpupgrade，
        // mihomo 的 `network: httpupgrade`）。与 VMess 共用同一份升级实现
        // （ws-opts 提供 path/host/headers）。
        if network == "httpupgrade" {
            let ws = WebSocketOptions.make(config: config, maps: maps,
                                           server: server, sni: sni)
            VMessHTTPUpgrade.open(conn: conn, path: ws.path, host: ws.host,
                                  headers: ws.headers,
                                  handshake: Data(), maxEarlyData: 0,
                                  headerName: "", queue: queue) { upgraded in
                switch upgraded {
                case .failure(let e):
                    conn.cancel()
                    completion(.failure(e))
                case .success(let (inner, _)):
                    sendHeader(inner)
                }
            }
            return
        }
        TransportLayer.wrap(conn: conn, config: config, maps: maps,
                            server: server, sni: sni, scheme: "https",
                            queue: queue) { wrapped in
            switch wrapped {
            case .failure(let e):
                conn.cancel()
                completion(.failure(e))
            case .success(let inner):
                sendHeader(inner)
            }
        }
    }

    private func openRealityStream(header: Data, reality: RealityConfig,
                                   queue: DispatchQueue,
                                   completion: @escaping @Sendable
                                   (Result<ProxyStream, Error>) -> Void) {
        let sni = reality.serverName.isEmpty ? server : reality.serverName
        let alpnResolution = RealityTransportALPN.resolve(config: config,
                                                          network: network)
        if let error = alpnResolution.error {
            completion(.failure(DialerError.badConfig(error)))
            return
        }
        let once = OnceFlag()
        ProxyTransport.connectRealityStream(host: server, port: port, sni: sni,
                                            publicKey: reality.publicKey,
                                            shortId: reality.shortId.isEmpty ? nil : reality.shortId,
                                            alpn: alpnResolution.alpn,
                                            queue: queue) { [weak self] tls, error in
            guard let self else {
                tls.cancel()
                queue.async {
                    completion(.failure(DialerError.badConfig("trojan dialer 已释放")))
                }
                return
            }
            guard once.fire() else { return }
            let adapter = RealityTLSProxyStream(stream: tls, queue: queue)
            self.finishReality(stream: tls, adapter: adapter, header: header,
                               sni: sni, requiredALPN: alpnResolution.required,
                               handshakeError: error, queue: queue,
                               completion: completion)
        }
    }

    /// REALITY 握手完成后的收尾：ALPN 校验 → ws/grpc/h2/httpupgrade 封装 →
    /// 发 Trojan 密码头。非链式与链式（`RealityOverStream`）共用。
    private func finishReality(stream: RealityTLSStream, adapter: ProxyStream,
                               header: Data, sni: String,
                               requiredALPN: String?,
                               handshakeError: Error?,
                               queue: DispatchQueue,
                               completion: @escaping @Sendable
                               (Result<ProxyStream, Error>) -> Void) {
        if let handshakeError {
            completion(.failure(handshakeError))
            return
        }
        if let requiredALPN {
            let negotiated = stream.negotiatedALPN
            if !negotiated.isEmpty, negotiated != requiredALPN {
                stream.cancel()
                completion(.failure(DialerError.badConfig(
                    "REALITY 服务端选中的 ALPN 是 \(negotiated)，"
                    + "network \(network) 需要 \(requiredALPN)")))
                return
            }
        }
        wrapTransportAndSend(conn: adapter, header: header, sni: sni,
                             queue: queue, completion: completion)
    }

    /// Restls：外层握手到伪装站点（mihomo listener 的 `res-tls.dest`），
    /// 握手后是 Restls 记录层；ws/grpc/h2/httpupgrade 与普通 TLS 路径共用
    /// 同一套 TransportLayer 封装。
    private func openRestlsStream(header: Data, config restls: RestlsClientOptions,
                                  queue: DispatchQueue,
                                  completion: @escaping @Sendable
                                  (Result<ProxyStream, Error>) -> Void) {
        // 与 AnyTLS 接线一致：sni 缺省（IP 节点）时用 server。
        let sni = tls.serverName.isEmpty ? server : tls.serverName
        RestlsStream(host: server, port: port, sni: sni, options: restls,
                     alpn: RestlsClientOptions.handshakeALPN(config: self.config),
                     skipVerify: tls.skipVerify, queue: queue) {
            [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                self.wrapTransportAndSend(conn: base, header: header, sni: sni,
                                          queue: queue, completion: completion)
            }
        }
    }

    /// JLS：外层是「真 TLS 1.3 握手 + ClientHello/ServerHello.random 认证」，
    /// 握手后仍是普通 TLS 记录层；ws/grpc/h2/httpupgrade 与普通 TLS 路径共用
    /// 同一套 TransportLayer 封装。
    private func openJLSStream(header: Data, config jls: JLSClientOptions,
                               queue: DispatchQueue,
                               completion: @escaping @Sendable
                               (Result<ProxyStream, Error>) -> Void) {
        // 与 AnyTLS / Restls 接线一致：sni 缺省（IP 节点）时用 server。
        var handshakeTLS = tls
        if network == "grpc" || network == "h2" {
            handshakeTLS.alpn = ["h2"]
        } else if network == "ws" || network == "httpupgrade" {
            if handshakeTLS.alpn.isEmpty { handshakeTLS.alpn = ["http/1.1"] }
        } else if network == "tcp" || network.isEmpty {
            if handshakeTLS.alpn.isEmpty { handshakeTLS.alpn = ["h2", "http/1.1"] }
        }
        let sni = handshakeTLS.serverName.isEmpty ? server : handshakeTLS.serverName
        JLSStream(host: server, port: port, sni: sni,
                  username: jls.username, password: jls.password,
                  alpn: handshakeTLS.alpn) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                self.wrapTransportAndSend(conn: base, header: header, sni: sni,
                                          queue: queue, completion: completion)
            }
        }
    }

    /// ShadowTLS v3：外层握手到掩蔽站点，握手后发 Trojan 密码头；ws/grpc/h2/
    /// httpupgrade 与普通 TLS 路径共用同一套 TransportLayer 封装。
    private func openShadowStream(header: Data, config: ShadowTLSClientOptions,
                                  queue: DispatchQueue,
                                  completion: @escaping @Sendable
                                  (Result<ProxyStream, Error>) -> Void) {
        ShadowTLSStream.connect(host: server, port: port, sni: config.host,
                                password: config.password, version: config.version,
                                skipVerify: config.skipVerify, queue: queue) {
            [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                self.wrapTransportAndSend(conn: base, header: header,
                                          sni: config.host, queue: queue,
                                          completion: completion)
            }
        }
    }

    /// `client-fingerprint: chrome`：用 RealityTLS.mm 的通用 Chrome 指纹引擎
    /// 做外层 TLS 1.3 握手（自建 Chrome 120 形态 ClientHello），握手后仍是普通
    /// TLS 记录层；ws/grpc/h2/httpupgrade 与普通 TLS 路径共用同一套封装。
    ///
    /// ALPN 与 REALITY 路径同一套映射（RealityTransportALPN）：tcp 默认
    /// ["h2","http/1.1"]（就是 Chrome 的默认值），ws/httpupgrade 必须
    /// http/1.1、grpc/h2 必须 h2；服务端选了别的协议明确失败。
    /// 证书校验走普通 TLS 语义（skip-cert-verify / SNI 主机名），与 BoringTLS
    /// 路径的 mTLS/ECH/pinning 组合在配置阶段已经拒绝。
    private func openChromeTLSStream(header: Data, queue: DispatchQueue,
                                     completion: @escaping @Sendable
                                     (Result<ProxyStream, Error>) -> Void) {
        let alpnResolution = RealityTransportALPN.resolve(config: config,
                                                          network: network)
        if let error = alpnResolution.error {
            completion(.failure(DialerError.badConfig(error)))
            return
        }
        let sni = tls.serverName.isEmpty ? server : tls.serverName
        let stream = RealityTLSStream(host: server, port: port, sni: sni,
                                      alpn: alpnResolution.alpn,
                                      skipVerify: tls.skipVerify,
                                      profile: clientFingerprint ?? "chrome-133")
        let adapter = RealityTLSProxyStream(stream: stream, queue: queue)
        let once = OnceFlag()
        stream.whenReady { [weak self] error in
            guard let self else {
                stream.cancel()
                queue.async {
                    completion(.failure(DialerError.badConfig("trojan dialer 已释放")))
                }
                return
            }
            guard once.fire() else { return }
            if let error {
                queue.async { completion(.failure(error)) }
                return
            }
            if let required = alpnResolution.required {
                let negotiated = stream.negotiatedALPN
                if !negotiated.isEmpty, negotiated != required {
                    stream.cancel()
                    queue.async {
                        completion(.failure(DialerError.badConfig(
                            "client-fingerprint TLS 服务端选中的 ALPN 是 "
                            + "\(negotiated)，network \(self.network) 需要 \(required)")))
                    }
                    return
                }
            }
            self.wrapTransportAndSend(conn: adapter, header: header, sni: sni,
                                      queue: queue, completion: completion)
        }
    }

    static func base64URLDecode(_ text: String) -> [UInt8]? {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        s = s.replacingOccurrences(of: "-", with: "+")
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
            guard let b = UInt8(t[i..<j], radix: 16) else { return nil }
            out.append(b)
            i = j
        }
        return out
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
