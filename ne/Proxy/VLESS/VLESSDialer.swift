import CommonCrypto
import CryptoKit
import Foundation
import FlameShared
import Network

/// VLESS 客户端：TCP 命令，支持三种外层形态
///
///   1. 纯 TCP / 系统 TLS / WebSocket / gRPC（Network.framework）
///   2. **REALITY**（自写 TLS 1.3 + REALITY 认证，见 RealityTLS.mm），之上可以是
///      裸 VLESS、vision，或 ws / grpc
///   3. REALITY + `flow: xtls-rprx-vision`（见 RealityVision.swift）
///
/// 普通 TLS 链路还可以 opt-in `client-fingerprint: chrome`：外层 TLS 改走
/// RealityTLS.mm 的通用 Chrome 指纹引擎（自建 Chrome 120 形态 ClientHello），
/// 握手后仍是普通 TLS 记录层，ws/grpc/h2/httpupgrade 与系统 TLS 路径共用。
/// REALITY 已自带同一份 Chrome 形态，不重复接线；其它指纹与互斥项见
/// `clientFingerprintError`。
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
/// xhttp 客户端统计（线程安全；池/连接共用一个盒子）。
final class VLESSXHTTPStatsBox: @unchecked Sendable {
    private let lock = NSLock()
    private var created = 0
    private var requests = 0
    private var closed = 0
    private var reused = 0

    func connectionCreated() { lock.lock(); created += 1; lock.unlock() }
    func requestIssued() { lock.lock(); requests += 1; lock.unlock() }
    func connectionClosed() { lock.lock(); closed += 1; lock.unlock() }
    func connectionReused() { lock.lock(); reused += 1; lock.unlock() }

    func snapshot() -> VLESSDialer.XHTTPStats? {
        lock.lock(); defer { lock.unlock() }
        guard created > 0 else { return nil }
        return VLESSDialer.XHTTPStats(connectionsCreated: created,
                                      requestsIssued: requests,
                                      connectionsClosed: closed,
                                      connectionsReused: reused)
    }
}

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

    /// mihomo `smux`（通用 sing-mux 出站 mux）的配置错误；nil 表示可用或没配。
    ///
    /// 与 VLESS 自带 mux.cool 互斥：mux.cool 是 VLESS 协议内的 cmd=mux，
    /// smux 是外层通用多路复用，两者都要接管「每条逻辑连接」，同时打开
    /// 没有可依据的语义（mihomo 里 `mux` 是节点选项、`smux` 是包装器，同时
    /// 配置时 svc 层会叠加两层 mux，实际不可用），所以明确拒绝。
    ///
    /// 与 vision 互斥：vision 的 Direct 切换要识别内层 TLS 记录，smux 的流
    /// 首部是目标地址 + smux 帧，不是 TLS（与 mux.cool 同一原因）。
    ///
    /// UDP：sing-mux 的 packet conn（UDP over smux）未实现；`only-tcp: true`
    /// 时 UDP 按 mihomo 语义绕开 smux、继续走底层 VLESS 的 xudp/mux.cool，
    /// 否则明确拒绝而不是让 UDP 悄悄走错路径。
    static func smuxError(config: [String: String],
                          maps: [String: [String: String]]) -> String? {
        let parsed = SingMuxOption.parse(maps: maps)
        if let error = parsed.error { return error }
        guard parsed.enabled, let option = parsed.option else { return nil }
        if muxConfig(config: config, maps: maps).enabled {
            return "smux 与 mux（VLESS mux.cool）互斥：两者都要接管每条逻辑连接，"
                + "节点只能保留一个"
        }
        let flow = (config["flow"] ?? "").lowercased()
        if flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443" {
            return "smux 与 flow=\(flow) 互斥（vision 的 Direct 切换要识别内层 TLS，"
                + "smux 流首部不是 TLS）"
        }
        if config.bool("xudp"), !option.onlyTCP {
            return "smux 的 UDP（sing-mux packet conn）未实现；"
                + "需要 UDP 时给 smux 配 only-tcp: true，让 UDP 继续走底层 VLESS"
        }
        return nil
    }

    /// 当前 VLESS 没有实现的 TLS/传输修饰器。这些字段若被静默忽略，
    /// 节点会按普通 VLESS/TLS 连接，行为是错的；`supports()` 必须拒绝。
    ///
    /// `shadow-tls-opts` / `restls-opts` / `jls-opts` 已接线（见
    /// `shadowTLSError` / `restlsError` / `jlsError`），不在这里。
    static func unsupportedModifier(config: [String: String],
                                    maps: [String: [String: String]]) -> String? {
        let mapKeys = ["tlsmirror-opts", "mekya-opts"]
        for key in mapKeys {
            if let value = maps[key], !value.isEmpty { return key }
        }
        let flatKeys = ["jls", "tlsmirror", "ech", "mekya"]
        for key in flatKeys where config.bool(key) { return key }
        return nil
    }

    /// ShadowTLS v3 的组合校验；返回错误说明，nil 表示可用。
    ///
    /// ShadowTLS 是取代外层 TLS 的安全模式，形状与 REALITY 互斥：
    ///   - 必须 `tls: true`（mihomo 的 ShadowTLS 只在 TLS 分支取代 TLS；否则
    ///     节点实际是明文协议，配了 shadow-tls 只会被静默忽略）；
    ///   - 不能与 REALITY 叠加（两者都是外层 TLS）；
    ///   - 不能与 vision 叠加（XTLS 的 Direct 需要真实 TLS 记录层）；
    ///   - 不能与 mTLS/ECH/pinning/name-cert-verify 叠加（那是 BoringTLS 的
    ///     自定义 ClientHello，ShadowTLS 的握手由自写 TLS 完成）；
    ///   - xhttp 未接（它有自己的多连接/池建连路径）；gRPC 连接池未接。
    static func shadowTLSError(config: [String: String],
                               maps: [String: [String: String]]) -> String? {
        let parsed = ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "")
        if let error = parsed.error {
            return "shadow-tls-opts 配置无效：\(error)"
        }
        guard parsed.options != nil else { return nil }
        if !config.bool("tls") {
            return "shadow-tls-opts 需要 tls: true（ShadowTLS 取代节点的 TLS 层）"
        }
        if realityConfig(config: config, maps: maps) != nil {
            return "ShadowTLS 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
        }
        let flow = (config["flow"] ?? "").lowercased()
        if flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443" {
            return "ShadowTLS 不支持 flow=\(flow)：vision 需要真实 TLS 记录层"
        }
        let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                maps: maps)
        if tls.needsBoringTLS {
            return "ShadowTLS 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
        }
        let network = (config["network"] ?? "tcp").lowercased()
        if MKCP.isKCPNetwork(network) {
            return "ShadowTLS 与 mKCP 组合未实现"
        }
        if network == "xhttp" {
            return "ShadowTLS + xhttp 未实现（xhttp 有独立的多连接/池建连路径）"
        }
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            return "ShadowTLS + gRPC 连接池未实现"
        }
        return nil
    }

    /// Restls 的组合校验；返回错误说明，nil 表示可用。
    ///
    /// Restls 与 ShadowTLS 形状相同：取代节点的 TLS 外层（必须 `tls: true`），
    /// 之后 ws/grpc/h2/httpupgrade 照常封装（它们只认字节流）。明确拒绝：
    ///   - 与 ShadowTLS / REALITY 叠加（都是外层 TLS 安全模式，Restls 的握手
    ///     对象是伪装站点而不是本节点）；
    ///   - vision（XTLS 的 Direct 切换要求真实 TLS 记录层：mihomo 服务端的
    ///     `vision.NewConn` 只接受 crypto/tls、utls 等真实 TLS 连接，Restls
    ///     记录层会被判成 "not a valid supported TLS connection"）；
    ///   - mTLS/ECH/pinning/name-cert-verify（这些是 BoringTLS 的自定义
    ///     ClientHello，Restls 的 TLS 1.3 由自写 plain 引擎完成）；
    ///   - mKCP（Restls 自己开裸 TCP socket 做 TLS 1.3 握手，无法叠在 UDP 上）；
    ///   - xhttp（每个请求/连接各自建 TLS，Restls 没有对应的池化建连路径）；
    ///   - gRPC 连接池（池的建连工厂走 ProxyTransport，Restls 是另一条 TLS 路径）。
    static func restlsError(config: [String: String],
                            maps: [String: [String: String]]) -> String? {
        let parsed = RestlsClientOptions.parse(config: config, maps: maps)
        if let error = parsed.error { return "restls-opts 配置无效：\(error)" }
        guard parsed.options != nil else { return nil }
        if ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "").options != nil {
            return "Restls 与 ShadowTLS 互斥（两者都取代 TLS 外层）"
        }
        if !config.bool("tls") {
            return "restls-opts 需要 tls: true（Restls 取代节点的 TLS 层）"
        }
        if realityConfig(config: config, maps: maps) != nil
            || config.bool("reality") || maps["reality-opts"] != nil {
            return "Restls 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
        }
        let flow = (config["flow"] ?? "").lowercased()
        if flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443" {
            return "Restls 不支持 flow=\(flow)：vision 需要真实 TLS 记录层"
        }
        let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                maps: maps)
        if tls.needsBoringTLS {
            return "Restls 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
        }
        let network = (config["network"] ?? "tcp").lowercased()
        if MKCP.isKCPNetwork(network) {
            return "Restls 与 mKCP 组合未实现（Restls 需要裸 TCP 做 TLS 1.3 握手）"
        }
        if network == "xhttp" {
            return "Restls + xhttp 未实现（xhttp 的每个请求/连接各自建 TLS，"
                + "Restls 需要接管每一次建连，未接池化路径）"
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
    /// JLS 与 Restls / ShadowTLS 形状相同：接管节点的 TLS 外层（必须
    /// `tls: true`），之后 ws/grpc/h2/httpupgrade 照常封装（它们只认字节流）。
    /// 明确拒绝（依据见 `ne/Proxy/Core/JLS.swift` 顶部与 mihomo v1.19.34）：
    ///   - 与 ShadowTLS / Restls / REALITY 叠加：mihomo 客户端
    ///     `adapter/outbound/vless.go` 把 ShadowTLS/Restls/JLS/REALITY 放进同一个
    ///     `securityModes` 列表，长度 > 1 直接报 "security modes are mutually
    ///     exclusive"；四者都取代外层 TLS，叠加没有语义。
    ///   - vision：mihomo 服务端 `listener/sing_vless/service.go` 的
    ///     `vision.NewConn` 只认 `*crypto/tls.Conn` / `*metacubex/tls.Conn` 等
    ///     真实 TLS 连接；JLS 记录层是 `*jls-tls.Conn`（另一个 fork 的类型），
    ///     服务端会以 "not a valid supported TLS connection" 拒绝。vision 的
    ///     Direct 切换也要求真实 TLS 记录层。
    ///   - mTLS/ECH/pinning/name-cert-verify：这些是 BoringTLS 的自定义
    ///     ClientHello，JLS 的 TLS 1.3 由自写 plain 引擎完成；ECH 还会被
    ///     jls-tls 直接拒绝（"tls: jls cannot be used with encrypted client hello"）。
    ///   - mKCP：JLS 自己开裸 TCP socket 做 TLS 1.3 握手，无法叠在 UDP 上。
    ///   - xhttp：每个请求/连接各自建 TLS，JLS 需要接管每一次建连，未接池化路径。
    ///   - gRPC 连接池：池的建连工厂走 ProxyTransport，JLS 是另一条 TLS 路径。
    static func jlsError(config: [String: String],
                         maps: [String: [String: String]]) -> String? {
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
        if !config.bool("tls") {
            return "jls-opts 需要 tls: true（JLS 取代节点的 TLS 层）"
        }
        if realityConfig(config: config, maps: maps) != nil
            || config.bool("reality") || maps["reality-opts"] != nil {
            return "JLS 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
        }
        let flow = (config["flow"] ?? "").lowercased()
        if flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443" {
            return "JLS 不支持 flow=\(flow)：vision 需要真实 TLS 记录层"
                + "（mihomo 服务端 vision 只识别 crypto/tls 连接，JLS 记录层不是）"
        }
        let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                maps: maps)
        if tls.needsBoringTLS {
            return "JLS 不能与 mTLS/ECH/pinning/name-cert-verify 叠加（JLS 的"
                + " TLS 1.3 由自写 plain 引擎完成，且 ECH 与 JLS 不兼容）"
        }
        let network = (config["network"] ?? "tcp").lowercased()
        if MKCP.isKCPNetwork(network) {
            return "JLS 与 mKCP 组合未实现（JLS 需要裸 TCP 做 TLS 1.3 握手）"
        }
        if network == "xhttp" {
            return "JLS + xhttp 未实现（xhttp 的每个请求/连接各自建 TLS，"
                + "JLS 需要接管每一次建连，未接池化路径）"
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
    /// 本轮只实现 `chrome`：非 REALITY 的普通 TLS 链路改走 RealityTLS.mm 的
    /// opt-in 通用路径（自建 Chrome 120 形态 ClientHello + 普通 TLS 记录层）。
    /// REALITY 已经在用同一份引擎的 Chrome 形态，`client-fingerprint: chrome`
    /// 是既有语义（不重复接线，仍接受）；其它浏览器指纹明确拒绝，绝不静默
    /// 退回系统 TLS。
    ///
    /// 互斥项的依据：
    ///   - ShadowTLS / Restls / JLS：mihomo 把它们和 REALITY 放在同一个
    ///     `securityModes` 列表里，各自取代外层 TLS，叠加没有语义；
    ///   - mTLS / ECH / pinning / name-cert-verify：这些修饰器要在 BoringTLS 的
    ///     ClientHello 上生效，而 Chrome 指纹由自建 TLS 引擎构造 ClientHello，
    ///     两者不是同一条 client hello；
    ///   - mKCP：Chrome 指纹是 TCP 上的 TLS 1.3 ClientHello，mKCP 的字节流由
    ///     UDP 承载，自建引擎只开 TCP socket；
    ///   - xhttp / xmux：xhttp 的每个请求与池化连接由 HTTP/2 池建立/复用，
    ///     与自建 TLS 引擎的「一条连接一次握手」不兼容，未接池化路径；
    ///   - vision：XTLS 的 Direct 需要真实 TLS 记录层且只认 REALITY 组合，
    ///     非 REALITY 的 vision 本身已不支持（这里给出明确原因）；
    ///   - gRPC 连接池：池的建连工厂走 ProxyTransport，那条路径不经过本引擎。
    /// 链式拨号（connectOver）另由 `supportsChaining` / `connectOver` 拒绝：
    /// 自建引擎自己开裸 socket，不接受现成 fd（与 REALITY 的 fd 模式不同）。
    static func clientFingerprintError(config: [String: String],
                                       maps: [String: [String: String]],
                                       reality: RealityConfig?, network: String,
                                       tls: ProxyTLS, grpcPooled: Bool) -> String? {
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
        if !config.bool("tls") {
            return "client-fingerprint 需要 tls: true（指纹是 TLS 1.3 ClientHello 的形态）"
        }
        if MKCP.isKCPNetwork(network) {
            return "client-fingerprint 是 TCP 上的 TLS 1.3 ClientHello，"
                + "不支持 network=\(network)（mKCP 的字节流由 UDP 承载）"
        }
        if network == "xhttp" {
            return "client-fingerprint + xhttp/xmux 未实现（xhttp 的请求与池化连接"
                + "由 HTTP/2 池建立/复用，不经过自建 TLS 引擎）"
        }
        if grpcPooled {
            return "client-fingerprint + gRPC 连接池未实现（池的建连工厂走"
                + " ProxyTransport，不经过自建 TLS 引擎）"
        }
        return nil
    }

    /// `network: kcp` / `mkcp` 的参数与组合校验：返回 `(nil, nil)` = 不是
    /// mKCP 节点；`(nil, error)` = 是 mKCP 节点但参数/组合不支持；
    /// `(options, nil)` = 可用。supports()/init/connect 共用同一套判定。
    static func mkcpConfig(config: [String: String],
                           maps: [String: [String: String]])
        -> (options: MKCPOptions?, error: String?) {
        let network = (config["network"] ?? "tcp").lowercased()
        let isKCP = MKCP.isKCPNetwork(network)
        let hasKCPOptions = maps["mkcp-opts"] != nil || maps["kcp-opts"] != nil
            || config.keys.contains { $0.hasPrefix("mkcp-") }
        guard isKCP else {
            if hasKCPOptions {
                return (nil, "vless 配置了 mkcp-opts，但 network=\(network) 不是 kcp/mkcp")
            }
            return (nil, nil)
        }
        // REALITY 是自写 TLS 1.3，只跑在裸 TCP 上（Xray 的 REALITY 也不支持
        // kcp 传输）；mKCP 上没有可叠加的 REALITY 语义。
        if realityConfig(config: config, maps: maps) != nil
            || config.bool("reality") || maps["reality-opts"] != nil {
            return (nil, "vless mKCP 与 REALITY 组合未实现（REALITY 需要裸 TCP）")
        }
        if ShadowTLSClientOptions.parse(config: config, maps: maps,
                                        server: config["server"] ?? "").options != nil {
            return (nil, "vless mKCP 与 ShadowTLS 组合未实现")
        }
        let flow = (config["flow"] ?? "").lowercased()
        if !flow.isEmpty {
            return (nil, "vless mKCP 不支持 flow=\(flow)（XTLS 只认直接接在 TLS/REALITY 后面的连接）")
        }
        if config.bool("tls") {
            let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                    maps: maps)
            if tls.needsBoringTLS {
                return (nil, "vless mKCP 的 TLS 只支持系统 TLS："
                    + "mTLS/ECH/pinning/name-cert-verify 未实现")
            }
            if let tlsError = tls.configError {
                return (nil, "vless mKCP 的 TLS 修饰器配置无效：\(tlsError)")
            }
        }
        switch MKCPOptions.parse(config: config, maps: maps) {
        case .failure(let error):
            return (nil, "vless mKCP 参数无效：\(error.message)")
        case .success(let options):
            return (options, nil)
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        let allowed = ["", "tcp", "ws", "grpc", "h2", "httpupgrade", "xhttp",
                       "kcp", "mkcp"]
        guard allowed.contains(network) else {
            // xhttp 等未实现 transport 由 StreamProxyEngine 的注册失败日志报告，
            // 这里不要依赖 NE 的 Diag，保持 standalone 自检可编译。
            return false
        }
        if unsupportedModifier(config: config, maps: maps) != nil {
            return false
        }
        // VLESS Encryption（VL-1）：空/"none" 走现状直连；其余按 Xray
        // `mlkem768x25519plus.<mode>.<rtt>[.<padding>].<keys>` 规范解析，
        // 格式非法或与 vision/xhttp/gRPC 连接池组合时明确拒绝。
        guard Self.encryptionConfig(config: config, maps: maps).error == nil else {
            return false
        }
        // packet-addr / packet-encoding=packetaddr 尚未实现，明确拒绝（C-6）。
        let packetEncoding = (config["packet-encoding"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        if config.bool("packet-addr") || packetEncoding == "packetaddr" || packetEncoding == "packet" {
            return false
        }
        // mKCP：参数/组合校验（同时拒绝「network 不是 kcp 却写了 mkcp-opts」）。
        if mkcpConfig(config: config, maps: maps).error != nil { return false }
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
        if NetOptions.parse(config: config).error != nil { return false }
        if shadowTLSError(config: config, maps: maps) != nil { return false }
        if restlsError(config: config, maps: maps) != nil { return false }
        if jlsError(config: config, maps: maps) != nil { return false }
        if clientFingerprintError(
            config: config, maps: maps,
            reality: realityConfig(config: config, maps: maps),
            network: network, tls: tlsModifiers,
            grpcPooled: network == "grpc"
                && TransportLayer.grpcPoolingEnabled(config: config, maps: maps)) != nil {
            return false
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
        let vision = flow == "xtls-rprx-vision"
            || flow == "xtls-rprx-vision-udp443"
        // mux 与 vision 的 Direct 互斥：mux 帧不是内层 TLS，不能进 Direct 路径。
        if muxConfig(config: config, maps: maps).enabled, vision {
            return false
        }
        // 通用 sing-mux：只实现 smux 协议；配置非法、协议不支持、与 mux.cool /
        // vision 冲突、UDP 语义不支持时在注册阶段明确拒绝（不再回退 Go）。
        if smuxError(config: config, maps: maps) != nil { return false }
        if network == "xhttp" {
            return xhttpUnsupportedReason(config: config, maps: maps) == nil
        }
        if realityConfig(config: config, maps: maps) != nil {
            guard flow.isEmpty || vision else { return false }
            if vision, !(network.isEmpty || network == "tcp") { return false }
            return true
        }
        // 非 REALITY：支持无 flow，以及普通 TLS 1.3 + TCP 下的 xtls-rprx-vision（对齐 Xray-core 与 mihomo）。
        guard maps["reality-opts"] == nil, !config.bool("reality") else { return false }
        if vision {
            guard config.bool("tls"), (network.isEmpty || network == "tcp"),
                  !tlsModifiers.needsBoringTLS else { return false }
            return true
        }
        guard flow.isEmpty else { return false }
        return true
    }

    /// 解析 REALITY 配置；不是 REALITY 节点时返回 nil。
    static func realityConfig(config: [String: String],
                              maps: [String: [String: String]]) -> RealityConfig? {
        let reality = maps["reality-opts"] ?? [:]
        let publicKeyText = reality["public-key"] ?? reality["publicKey"]
            ?? config["reality-public-key"] ?? config["reality-pbk"] ?? ""
        guard !publicKeyText.isEmpty,
              let publicKey = base64URLDecode(publicKeyText), publicKey.count == 32 else {
            return nil
        }
        let shortIdText = reality["short-id"] ?? reality["shortId"]
            ?? config["reality-short-id"] ?? config["reality-sid"] ?? ""
        let shortId = hexDecode(shortIdText) ?? []
        guard shortId.count <= 8 else { return nil }
        let serverName = (config["servername"] ?? config["sni"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        return RealityConfig(publicKey: publicKey, shortId: shortId,
                             serverName: serverName)
    }

    /// VLESS Encryption 配置解析；与 Xray `infra/conf/vless.go`
    /// `parseVLESSEncryption`（出站分支）逐字段对照：
    ///
    ///   `mlkem768x25519plus.<mode>.<rtt>[.<padding>...].<key>...`
    ///   - mode: native→xorMode 0、xorpub→1、random→2
    ///   - rtt: 1rtt→seconds 0、0rtt→seconds 1（允许 0-RTT ticket 复用）
    ///   - 第 4 段起长度 < 20 的短段是 padding 配置（以 "." 连接），
    ///     第一个 ≥20 的短段起是 key 段：base64.RawURL 解码后须是
    ///     32 字节（X25519 公钥）或 1184 字节（ML-KEM-768 封装密钥）之一。
    ///
    /// 返回 (nil, nil) = encryption 为空/"none"（现状直连）；
    /// (nil, error) = 配错或组合不支持；(config, nil) = 可用。
    /// 组合拒绝：vision（Direct 切换要读明文 TLS 记录层）、xhttp
    /// （多连接/请求形态与单连接握手不合）、gRPC 连接池（池的建连工厂
    /// 不走握手包装）。
    static func encryptionConfig(config: [String: String],
                                 maps: [String: [String: String]])
        -> (config: VLESSEncryptionConfig?, error: String?) {
        let raw = (config["encryption"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if raw.isEmpty || raw == "none" { return (nil, nil) }
        let fail = { (msg: String) in
            (nil, "vless encryption 配置无效：\(msg)") as (VLESSEncryptionConfig?, String?)
        }
        let segments = raw.split(separator: ".", omittingEmptySubsequences: false)
            .map(String.init)
        guard segments.count >= 4, segments[0] == "mlkem768x25519plus" else {
            return fail("只支持 mlkem768x25519plus.<mode>.<rtt>[.<padding>].<keys> 形态，收到 \(raw)")
        }
        let xorMode: UInt32
        switch segments[1] {
        case "native": xorMode = 0
        case "xorpub": xorMode = 1
        case "random": xorMode = 2
        default:
            return fail("不支持的 mode=\(segments[1])（只支持 native/xorpub/random）")
        }
        let seconds: UInt32
        switch segments[2] {
        case "1rtt": seconds = 0
        case "0rtt": seconds = 1
        default:
            return fail("不支持的 rtt=\(segments[2])（只支持 1rtt/0rtt）")
        }
        var paddingSegments: [String] = []
        var nfsPKeys: [[UInt8]] = []
        var index = 3
        while index < segments.count, segments[index].count < 20 {
            paddingSegments.append(segments[index])
            index += 1
        }
        guard index < segments.count else {
            return fail("缺少 key 段")
        }
        for segment in segments[index...] {
            guard let key = base64URLDecode(segment),
                  key.count == 32 || key.count == 1184 else {
                return fail("key 段非法（解码后须是 32 或 1184 字节）")
            }
            nfsPKeys.append(key)
        }
        guard !nfsPKeys.isEmpty else { return fail("缺少 key 段") }
        let padding = paddingSegments.joined(separator: ".")
        switch VLESSEncryptionConfig.parsePadding(padding) {
        case .failure(let error):
            return fail(error.message)
        case .success:
            break
        }
        let flow = (config["flow"] ?? "").lowercased()
        if flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443" {
            return fail("与 flow=\(flow) 互斥：vision 的 Direct 切换需要明文 TLS 记录层，"
                + "VLESS Encryption 记录层在其下没有对应语义")
        }
        let network = (config["network"] ?? "tcp").lowercased()
        if network == "xhttp" {
            return fail("与 network=xhttp 组合未实现（xhttp 的多请求/多连接形态没有单连接握手点）")
        }
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            return fail("与 gRPC 连接池组合未实现（池的建连工厂不走 Encryption 握手）")
        }
        let parsed = VLESSEncryptionConfig.parsePadding(padding)
        var lens: [[Int]] = []
        var gaps: [[Int]] = []
        if case .success(let result) = parsed {
            lens = result.lens
            gaps = result.gaps
        }
        var relaysLength = 0
        for key in nfsPKeys {
            relaysLength += key.count == 32 ? 64 : 1120
        }
        relaysLength -= 32
        let cfg = VLESSEncryptionConfig(
            xorMode: xorMode, seconds: seconds,
            paddingLens: lens, paddingGaps: gaps,
            nfsPKeys: nfsPKeys,
            hash32s: nfsPKeys.map { Blake3.hash($0) },
            relaysLength: relaysLength)
        return (cfg, nil)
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
        /// `xhttp-opts.headers`（Host 已从列表里摘出，见 xhttpOptions）。
        let headers: [(String, String)]
    }

    /// xhttp 客户端统计（自检/诊断用；也用来验证 xmux 复用是否真的发生）。
    struct XHTTPStats {
        let connectionsCreated: Int
        let requestsIssued: Int
        let connectionsClosed: Int
        let connectionsReused: Int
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
        // 无 TLS 的 h2c 是 Xray xhttp 支持的形态（服务端
        // "server can handle both plaintext HTTP/1.1 and h2c"），保留。
        // headers：任意头 + Host 覆盖；含 CRLF 的注入形态明确拒绝。
        for key in opts.keys where key.hasPrefix("headers.") {
            let name = String(key.dropFirst("headers.".count))
            let value = opts[key] ?? ""
            if name.isEmpty { return "xhttp-opts.headers 有空头名" }
            if name.contains(":") || name.contains(" ")
                || name.utf8.contains(0x0D) || name.utf8.contains(0x0A) {
                return "xhttp-opts.headers 头名非法：\(name)"
            }
            if value.utf8.contains(0x0D) || value.utf8.contains(0x0A) {
                return "xhttp-opts.headers 的 \(name) 值含换行"
            }
        }
        // 认得的选项：path/host/method/mode/no-grpc-header/headers.*/
        // reuse-settings.*（xmux，见 xhttpReuseError）。其余（xray 的
        // x-padding-*、session/seq placement、sc-*、download-settings、
        // uplink-* 等）本轮没有实现，必须明确拒绝而不是静默忽略。
        let recognizedFlat: Set<String> = ["path", "host", "method", "mode",
                                           "no-grpc-header"]
        for key in opts.keys.sorted() {
            if key.hasPrefix("headers.") { continue }
            if key.hasPrefix("reuse-settings.") { continue }
            if xhttpReuseKeys.contains(key) { continue }
            if recognizedFlat.contains(key) { continue }
            return "vless xhttp 不支持 xhttp-opts.\(key)（未实现）"
        }
        if let reuseError = xhttpReuseError(maps: maps) { return reuseError }
        let reuse = xhttpReuseEnabled(maps: maps)
        if reuse, reality {
            return "vless REALITY + xmux（reuse-settings）未实现"
        }
        if reuse, muxConfig(config: config, maps: maps).enabled {
            return "vless xhttp 的 xmux 与 mux 不能同时启用（mux 在 xhttp 上未实现）"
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
        // headers 在 Profile.maps 里是扁平编码（`headers.X-Foo`）。
        var headers: [(String, String)] = []
        var headerHost: String?
        for key in opts.keys.sorted() where key.hasPrefix("headers.") {
            let name = String(key.dropFirst("headers.".count))
            guard !name.isEmpty else { continue }
            if name.lowercased() == "host" {
                headerHost = opts[key]
                continue
            }
            headers.append((name, opts[key] ?? ""))
        }
        // Host 覆盖（与 ws headers 语义一致）：改 :authority，不作为普通头发。
        if let headerHost, !headerHost.trimmingCharacters(in: .whitespaces).isEmpty {
            host = headerHost.trimmingCharacters(in: .whitespaces)
        }
        return XHTTPOptions(path: path, host: host,
                            method: method.isEmpty ? "POST" : method,
                            noGRPCHeader: noGRPC,
                            mode: xhttpMode(config: config, maps: maps, reality: reality),
                            headers: headers)
    }

    /// mihomo 侧 xmux 配置名（xray JSON 里叫 xmux，字段同名驼峰转 kebab）。
    static let xhttpReuseKeys = ["max-concurrency", "max-connections",
                                 "c-max-reuse-times", "h-max-request-times",
                                 "h-max-reusable-secs", "h-keep-alive-period"]

    /// 是否配置了 reuse-settings（xmux）。空 map 也算启用：Xray 的 xmux
    /// 存在但全 0 表示不限制复用，语义与「没配」不同。
    static func xhttpReuseEnabled(maps: [String: [String: String]]) -> Bool {
        let opts = maps["xhttp-opts"] ?? [:]
        return opts.keys.contains { key in
            key.hasPrefix("reuse-settings.") || xhttpReuseKeys.contains(key)
        }
    }

    /// 解析 reuse-settings；只有调用方确认 xhttpReuseEnabled 后才调用。
    static func xhttpReuseSettings(maps: [String: [String: String]])
        -> VLESSXHTTPPool.Settings {
        let opts = maps["xhttp-opts"] ?? [:]
        func value(_ key: String) -> Int {
            let raw = (opts["reuse-settings." + key] ?? opts[key] ?? "")
                .trimmingCharacters(in: .whitespaces)
            return Int(raw) ?? 0
        }
        return VLESSXHTTPPool.Settings(
            maxConcurrency: value("max-concurrency"),
            maxConnections: value("max-connections"),
            cMaxReuseTimes: value("c-max-reuse-times"),
            hMaxRequestTimes: value("h-max-request-times"),
            hMaxReusableSecs: value("h-max-reusable-secs"),
            keepAlivePeriod: value("h-keep-alive-period"))
    }

    /// reuse-settings 的取值校验：只支持单个非负整数（xray 的 "1-2" 区间
    /// 写法没有实现，明确拒绝而不是静默当成 0）。
    static func xhttpReuseError(maps: [String: [String: String]]) -> String? {
        let opts = maps["xhttp-opts"] ?? [:]
        for key in opts.keys.sorted() {
            var sub: String?
            if key.hasPrefix("reuse-settings.") {
                sub = String(key.dropFirst("reuse-settings.".count))
            } else if xhttpReuseKeys.contains(key) {
                sub = key
            }
            guard let sub else { continue }
            guard xhttpReuseKeys.contains(sub) else {
                return "vless xhttp 不支持 xhttp-opts.reuse-settings.\(sub)（未实现）"
            }
            let raw = (opts[key] ?? "").trimmingCharacters(in: .whitespaces)
            guard !raw.isEmpty else { continue }
            guard let number = Int(raw), number >= 0 else {
                return "vless xhttp 的 reuse-settings.\(sub) 只支持非负整数：\(raw)"
            }
        }
        return nil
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
    /// 通用 sing-mux（mihomo `smux`）是否启用及其选项。
    private let smuxEnabled: Bool
    private let smuxOption: SingMuxOption?
    /// smux 配置/组合错误（connect 时明确失败；supports 已经据此注册期拒绝）。
    private let smuxConfigError: String?
    /// 通用 TLS 修饰器与 REALITY/明文链路的组合错误（connect 时明确失败）。
    private let tlsModifiersError: String?
    private let encryptionError: String?
    /// VLESS Encryption 配置（nil = encryption 为空/"none"，走现状直连）。
    private let encryption: VLESSEncryptionConfig?
    /// 0-RTT ticket 缓存（同 Xray ClientInstance 的 PfsKey/Ticket/Expire）。
    private let encryptionTickets = VLESSEncryptionTicketStore()
    /// ShadowTLS v3 外层（nil = 普通系统 TLS / BoringTLS / REALITY 路径）。
    private let shadowTLS: ShadowTLSClientOptions?
    /// shadow-tls-opts 的解析/组合错误（connect 时明确失败）。
    private let shadowTLSConfigError: String?
    /// Restls 外层（nil = 普通系统 TLS / BoringTLS / REALITY / ShadowTLS 路径）。
    private let restls: RestlsClientOptions?
    /// restls-opts 的解析/组合错误（connect 时明确失败）。
    private let restlsConfigError: String?
    /// JLS 外层（nil = 普通系统 TLS / BoringTLS / REALITY / ShadowTLS / Restls 路径）。
    private let jls: JLSClientOptions?
    /// jls-opts 的解析/组合错误（connect 时明确失败）。
    private let jlsConfigError: String?
    /// network=kcp 的 mKCP 参数（nil = 不是 mKCP 节点，或参数不合法）。
    private let mkcpOptions: MKCPOptions?
    /// mKCP 参数/组合错误（connect 时明确失败）。
    private let mkcpConfigError: String?
    /// `client-fingerprint`（归一化后的指纹 profile）。
    private let clientFingerprint: String?
    /// client-fingerprint 的解析/组合错误（connect 时明确失败）。
    private let clientFingerprintConfigError: String?
    /// 节点级网络选项（interface-name / ip-version）。
    private let net: NetOptions
    private let netConfigError: String?

    private let muxPoolLock = NSLock()
    private var muxPoolStorage: VLESSMuxPool?

    /// xhttp 统计/池（懒创建）。
    let xhttpStatsBox = VLESSXHTTPStatsBox()
    private let xhttpPoolLock = NSLock()
    private var xhttpPoolStorage: VLESSXHTTPPool?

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
        // 对齐 mihomo：除非显式配置 xudp: false，否则默认启用 XUDP；
        // packet-addr / packet-encoding=packetaddr 未实现，直接拒绝。
        let packetEncoding = (config["packet-encoding"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        let explicitXUDP = config["xudp"]?.trimmingCharacters(in: .whitespaces).lowercased()
        if config.bool("packet-addr") || packetEncoding == "packetaddr" || packetEncoding == "packet" {
            self.xudpEnabled = false
        } else if let explicitXUDP, !explicitXUDP.isEmpty {
            self.xudpEnabled = explicitXUDP != "false" && explicitXUDP != "0"
        } else {
            self.xudpEnabled = true
        }
        let encParsed = Self.encryptionConfig(config: config, maps: maps)
        self.encryption = encParsed.config
        self.encryptionError = encParsed.error
        let smuxParsed = SingMuxOption.parse(maps: maps)
        self.smuxEnabled = smuxParsed.enabled
        self.smuxOption = smuxParsed.option
        if let smuxError = Self.smuxError(config: config, maps: maps) {
            self.smuxConfigError = "vless \(smuxError)"
        } else {
            self.smuxConfigError = nil
        }
        if mux.enabled, flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443" {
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
        let shadowParsed = ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: self.server)
        self.shadowTLS = shadowParsed.options
        if let shadowError = Self.shadowTLSError(config: config, maps: maps) {
            self.shadowTLSConfigError = "vless \(shadowError)"
        } else {
            self.shadowTLSConfigError = nil
        }
        let restlsParsed = RestlsClientOptions.parse(config: config, maps: maps)
        self.restls = restlsParsed.options
        self.restlsConfigError = Self.restlsError(config: config, maps: maps)
            .map { "vless \($0)" }
        let jlsParsed = JLSClientOptions.parse(config: config, maps: maps)
        self.jls = jlsParsed.options
        self.jlsConfigError = Self.jlsError(config: config, maps: maps)
            .map { "vless \($0)" }
        let mkcp = Self.mkcpConfig(config: config, maps: maps)
        self.mkcpOptions = mkcp.options
        self.mkcpConfigError = mkcp.error
        let rawFingerprint = (config["client-fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        self.clientFingerprint = rawFingerprint.isEmpty
            ? nil : (ClientFingerprint.normalize(rawFingerprint) ?? rawFingerprint.lowercased())
        let rawNetwork = (config["network"] ?? "tcp").lowercased()
        let networkValue = rawNetwork.isEmpty ? "tcp" : rawNetwork
        self.clientFingerprintConfigError = Self.clientFingerprintError(
            config: config, maps: maps, reality: realityValue,
            network: networkValue, tls: tlsModifiers,
            grpcPooled: networkValue == "grpc"
                && TransportLayer.grpcPoolingEnabled(config: config, maps: maps))
            .map { "vless \($0)" }
        let netParsed = NetOptions.parse(config: config)
        self.net = netParsed.options
        self.netConfigError = netParsed.error.map { "vless 网络选项无效：\($0)" }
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

    /// sing-mux 连接池（懒创建：不用 smux 的节点不留线程/队列）。
    private let smuxClientLock = NSLock()
    private var smuxClientStorage: SingMuxClient?

    private var smuxClient: SingMuxClient? {
        guard smuxEnabled, smuxConfigError == nil, let option = smuxOption else {
            return nil
        }
        smuxClientLock.lock()
        defer { smuxClientLock.unlock() }
        if let smuxClientStorage { return smuxClientStorage }
        let client = SingMuxClient(option: option, label: "vless.\(name).smux") {
            [weak self] queue, completion in
            guard let self else {
                queue.async {
                    completion(.failure(DialerError.transport("vless dialer 已释放")))
                }
                return
            }
            self.openSmuxSessionTransport(queue: queue, completion: completion)
        }
        smuxClientStorage = client
        return client
    }

    /// sing-mux 连接池计数（自检/诊断用）。
    var smuxStats: SingMuxClient.Stats? { smuxClient?.stats() }

    func resetPooledConnections() {
        muxPoolLock.lock()
        let pool = muxPoolStorage
        muxPoolStorage = nil
        muxPoolLock.unlock()
        pool?.closeAll()

        smuxClientLock.lock()
        let smux = smuxClientStorage
        smuxClientStorage = nil
        smuxClientLock.unlock()
        smux?.closeAll()

        xhttpPoolLock.lock()
        let xhttp = xhttpPoolStorage
        xhttpPoolStorage = nil
        xhttpPoolLock.unlock()
        xhttp?.closeAll()
    }

    /// xhttp 统计（自检/诊断用）。
    var xhttpStats: XHTTPStats? { xhttpStatsBox.snapshot() }

    /// 自检报告用：当前 flow 字符串。
    var testFlowForReport: String { flow }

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
        if let smuxConfigError {
            completion(.failure(DialerError.badConfig(smuxConfigError)))
            return
        }
        if let encryptionError {
            completion(.failure(DialerError.badConfig(encryptionError)))
            return
        }
        if let tlsModifiersError {
            completion(.failure(DialerError.badConfig(tlsModifiersError)))
            return
        }
        if let shadowTLSConfigError {
            completion(.failure(DialerError.badConfig(shadowTLSConfigError)))
            return
        }
        if let restlsConfigError {
            completion(.failure(DialerError.badConfig(restlsConfigError)))
            return
        }
        if let jlsConfigError {
            completion(.failure(DialerError.badConfig(jlsConfigError)))
            return
        }
        if let mkcpConfigError {
            completion(.failure(DialerError.badConfig(mkcpConfigError)))
            return
        }
        if let clientFingerprintConfigError {
            completion(.failure(DialerError.badConfig(clientFingerprintConfigError)))
            return
        }
        if let netConfigError {
            completion(.failure(DialerError.badConfig(netConfigError)))
            return
        }
        let allowed = ["tcp", "ws", "grpc", "h2", "httpupgrade", "xhttp",
                       "kcp", "mkcp"]
        guard allowed.contains(network) else {
            completion(.failure(DialerError.badConfig(
                "vless network=\(network) 没有原生实现；支持 tcp/ws/grpc/h2/httpupgrade/kcp")))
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
        guard flow.isEmpty || visionEnabled else {
            completion(.failure(DialerError.badConfig(
                "vless flow \(flow) 没有原生实现（只支持 xtls-rprx-vision /"
                + " xtls-rprx-vision-udp443）")))
            return
        }
        if visionEnabled, network != "tcp" {
            completion(.failure(DialerError.badConfig(
                "flow=\(flow) 只对裸 tcp 有效（xray 的 XTLS 只认直接接在"
                + " TLS/REALITY 后面的连接），network=\(network) 不支持")))
            return
        }
        if smuxEnabled {
            guard let client = smuxClient else {
                completion(.failure(DialerError.badConfig("smux 连接池不可用")))
                return
            }
            client.dial(host: host, port: targetPort, queue: queue,
                        completion: completion)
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
        let addons = visionEnabled ? VLESSAddons.vision : VLESSAddons.none
        guard let header = VLESSRequest.encode(uuid: VLESSUUID.bytes(uuid) ?? [],
                                              command: 0x01, host: host, port: targetPort,
                                              addons: addons) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        // xmux（reuse-settings）：底层 H2 连接由池创建/复用，不再先拨一条
        // 专用连接。
        if network == "xhttp", Self.xhttpReuseEnabled(maps: maps) {
            openXHTTPPooled(header: Data(header), queue: queue,
                            completion: completion)
            return
        }
        openConnection(header: header, queue: queue, completion: completion)
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    /// vision（含 `-udp443` 变体）：Xray 侧 `xtls-rprx-vision` 与
    /// `xtls-rprx-vision-udp443` 只在「是否放行 UDP/443」上有区别，线上
    /// addons 里的 flow 都是 `xtls-rprx-vision`。
    private var visionEnabled: Bool {
        flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443"
    }

    private var visionAllowsUDP443: Bool {
        flow == "xtls-rprx-vision-udp443"
    }

    /// 能否在已有代理流上完成 VLESS 握手（dialer-proxy / underlying-proxy）。
    ///
    /// REALITY 通过 `RealityOverStream`（socketpair + 自写引擎的 fd 传输）
    /// 可以跑在任意前置流上，vision 的 Direct 切换也落在那条 TLS 引擎上，
    /// 因此 REALITY 节点（含 vision）支持链式。ShadowTLS / Restls / JLS
    /// 自己开裸 socket 做握手，mux 走独立连接池，这些仍明确不支持。
    /// 其余 tcp/ws/grpc/h2/httpupgrade 可以在已有流上重新封装。
    var supportsChaining: Bool {
        guard !muxEnabled, !smuxEnabled, smuxConfigError == nil else { return false }
        guard tlsModifiersError == nil else { return false }
        // ShadowTLS / Restls / JLS 真的自己开裸 socket 做 TLS 握手，没法叠在
        // 已有的前置流上（与 REALITY 不同：REALITY 的引擎接受一个现成 fd）。
        guard shadowTLS == nil, shadowTLSConfigError == nil else { return false }
        guard restls == nil, restlsConfigError == nil else { return false }
        guard jls == nil, jlsConfigError == nil else { return false }
        let realityEnabled = reality != nil
        if !realityEnabled {
            // 非 REALITY 的链式范围与原来一致（TLS over stream + 传输封装）。
            guard flow.isEmpty else { return false }
            guard ["tcp", "ws", "grpc", "h2"].contains(network) else { return false }
            // client-fingerprint 的外层 TLS 由自建引擎自己开裸 socket 完成，
            // 不接受现成的前置流（与 REALITY 的 fd 模式不同）。
            guard clientFingerprint == nil else { return false }
        } else {
            guard ["", "tcp", "ws", "grpc", "h2", "httpupgrade", "xhttp"]
                .contains(network) else { return false }
            // vision 的 Direct 只认直接接在 REALITY 后面的裸 tcp；叠传输层
            // 没有内层 TLS 记录可切换（与 supports() 的互斥规则一致）。
            if visionEnabled, !(network.isEmpty || network == "tcp") { return false }
        }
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
    /// base 已经通过前置代理到达**本节点的服务器**；这里做本节点自己的
    /// REALITY / 普通 TLS + ws/grpc/h2 传输封装 + VLESS 请求头，然后返回
    /// VLESSStream。REALITY 通过 `RealityOverStream` 跑在前置流上（vision
    /// 也支持）；ShadowTLS / Restls / JLS / mux 仍需要裸 socket 或独立连接，
    /// 明确报错而不是降级成别的形态。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        // 这两个闭包会被带进 @Sendable 的传输层回调里，必须显式 @Sendable。
        let reject: @Sendable (String) -> Void = { message in
            base.cancel()
            completion(.failure(DialerError.badConfig("vless 链式拨号：\(message)")))
        }
        guard supportsChaining else {
            if restls != nil || restlsConfigError != nil {
                reject("Restls 自己开裸 socket 做 TLS 1.3 握手，无法在链式流上执行")
            } else if jls != nil || jlsConfigError != nil {
                reject("JLS 自己开裸 socket 做 TLS 1.3 握手，无法在链式流上执行")
            } else if shadowTLS != nil || shadowTLSConfigError != nil {
                reject("ShadowTLS 自己开裸 socket 做握手，无法在链式流上执行")
            } else if clientFingerprint != nil {
                reject("client-fingerprint 自己开裸 socket 做 Chrome 指纹 TLS 1.3"
                    + " 握手，无法在链式流上执行")
            } else {
                reject("network=\(network) / mux / vision 形态不支持")
            }
            return
        }
        guard VLESSUUID.bytes(uuid) != nil else {
            reject("需要合法 UUID")
            return
        }
        let addons = visionEnabled ? VLESSAddons.vision : VLESSAddons.none
        guard let header = VLESSRequest.encode(uuid: VLESSUUID.bytes(uuid) ?? [],
                                              command: 0x01, host: host,
                                              port: targetPort,
                                              addons: addons) else {
            reject("目标地址过长")
            return
        }
        // REALITY：外层自写 TLS 1.3 跑在前置流上（socketpair 桥），之上与
        // 非链式 REALITY 完全同一套传输封装 / vision 层。
        if let reality {
            let sni = reality.serverName.isEmpty ? server : reality.serverName
            let alpnResolution = RealityTransportALPN.resolve(config: config,
                                                              network: network)
            if let error = alpnResolution.error {
                reject(error)
                return
            }
            RealityOverStream.connect(base: base, sni: sni,
                                      publicKey: Data(reality.publicKey),
                                      shortId: Data(reality.shortId),
                                      alpn: alpnResolution.alpn,
                                      queue: queue) { [self] result in
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let realityStream):
                    let finish = ConnectCompletion(queue: queue,
                                                   completion: completion)
                    finishReality(stream: realityStream.tls,
                                  adapter: realityStream,
                                  header: header, sni: sni,
                                  requiredALPN: alpnResolution.required,
                                  handshakeError: nil, finish: finish)
                }
            }
            return
        }
        var tlsOptions: ProxyTLS?
        if config.bool("tls") {
            tlsOptions = ProxyTLS.from(config: config, server: server, maps: maps)
            if network == "grpc" || network == "h2" {
                tlsOptions?.alpn = ["h2"]
            } else if network == "ws" || network == "httpupgrade" {
                if tlsOptions?.alpn.isEmpty == true { tlsOptions?.alpn = ["http/1.1"] }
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
                    self.wrapEncryption(stream: inner, queue: queue) { wrapped in
                        switch wrapped {
                        case .failure(let e):
                            inner.cancel()
                            completion(.failure(e))
                        case .success(let encrypted):
                            encrypted.send(request) { error in
                                if let error {
                                    encrypted.cancel()
                                    completion(.failure(error))
                                } else {
                                    completion(.success(VLESSStream(inner: encrypted)))
                                }
                            }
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

    /// 链式 UDP：base 到达 VLESS 服务器后，普通 TLS（暂不支持 REALITY/
    /// ShadowTLS/Restls/JLS/指纹/传输层）发 mux 请求，再在 mux 会话上
    /// openXUDP。vision 的 UDP 仍是 XUDP over mux.cool，语义不变。
    func udpTransportOver(base: ProxyStream, host: String, port targetPort: UInt16,
                          queue: DispatchQueue) -> UDPFlowTransport? {
        guard !server.isEmpty, port > 0,
              encryptionError == nil,
              muxConfigError == nil,
              !smuxEnabled || (smuxOption?.onlyTCP ?? false),
              // vision 只在 REALITY 链式分支支持；普通 TLS + vision 明确拒绝。
              flow.isEmpty || (visionEnabled && reality != nil),
              xudpEnabled || visionEnabled,
              !(visionEnabled && targetPort == 443 && !visionAllowsUDP443),
              shadowTLS == nil, restls == nil, jls == nil,
              clientFingerprint == nil, tlsModifiersError == nil,
              network == "tcp" || network.isEmpty,
              let uuidBytes = VLESSUUID.bytes(uuid),
              let header = VLESSRequest.encodeMux(
                uuid: uuidBytes,
                addons: visionEnabled ? VLESSAddons.vision : VLESSAddons.none)
        else { base.cancel(); return nil }

        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var transport: UDPFlowTransport? }
        let box = Box()
        let muxQueue = DispatchQueue(label: "vless.xudp.chain")
        let startMux: @Sendable (ProxyStream) -> Void = { body in
            let session = VLESSMuxSession(inner: body, queue: muxQueue,
                                          maxConcurrency: 1, idleTimeout: 60)
            session.start()
            if let transport = session.openXUDP(host: host, port: targetPort,
                                                ownsSession: true) {
                box.transport = transport
            } else {
                body.cancel()
            }
            sem.signal()
        }
        let finish: @Sendable (ProxyStream) -> Void = { stream in
            startMux(VLESSStream(inner: stream))
        }
        if let reality {
            let sni = reality.serverName.isEmpty ? server : reality.serverName
            let alpnResolution = RealityTransportALPN.resolve(config: config,
                                                              network: network)
            if let error = alpnResolution.error {
                base.cancel()
                _ = error
                return nil
            }
            RealityOverStream.connect(base: base, sni: sni,
                                      publicKey: Data(reality.publicKey),
                                      shortId: Data(reality.shortId),
                                      alpn: alpnResolution.alpn,
                                      queue: queue) { [self] result in
                switch result {
                case .failure:
                    base.cancel(); sem.signal()
                case .success(let realityStream):
                    let completion = ConnectCompletion(queue: queue) { result in
                        switch result {
                        case .failure:
                            sem.signal()
                        case .success(let body):
                            // finishReality 已经把请求头写出去，body 就是
                            // 剥过 VLESS 响应头的流，可直接交给 mux。
                            startMux(body)
                        }
                    }
                    finishReality(stream: realityStream.tls,
                                  adapter: realityStream, header: header,
                                  sni: sni,
                                  requiredALPN: alpnResolution.required,
                                  handshakeError: nil, finish: completion)
                }
            }
            _ = sem.wait(timeout: .now() + 10)
            return box.transport
        }
        let sendHeader: @Sendable (ProxyStream) -> Void = { [self] stream in
            wrapEncryption(stream: stream, queue: queue) { wrapped in
                switch wrapped {
                case .failure:
                    stream.cancel()
                    sem.signal()
                case .success(let encrypted):
                    encrypted.send(Data(header)) { error in
                        if error != nil {
                            encrypted.cancel()
                            sem.signal()
                        } else {
                            finish(encrypted)
                        }
                    }
                }
            }
        }
        if config.bool("tls") {
            let tls = ProxyTLS.from(config: config, server: server, maps: maps)
            TLSOverStream.connect(base: base, serverName: tls.serverName,
                                  skipVerify: tls.skipVerify, alpn: tls.alpn,
                                  queue: queue) { result in
                switch result {
                case .failure:
                    base.cancel(); sem.signal()
                case .success(let stream):
                    sendHeader(stream)
                }
            }
        } else {
            sendHeader(base)
        }
        _ = sem.wait(timeout: .now() + 10)
        return box.transport
    }

    var supportsEndpointIndependentUDP: Bool {
        guard !server.isEmpty, port > 0, encryptionError == nil, muxConfigError == nil else {
            return false
        }
        guard !smuxEnabled || (smuxOption?.onlyTCP ?? false) else { return false }
        guard flow.isEmpty || visionEnabled else { return false }
        return xudpEnabled || visionEnabled
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard !server.isEmpty, port > 0 else { return nil }
        guard encryptionError == nil else { return nil }
        guard muxConfigError == nil else { return nil }
        // smux 的 UDP（sing-mux packet conn）未实现；只有 only-tcp 时 UDP
        // 才按 mihomo 语义绕开 smux、继续走底层 VLESS 的 xudp/mux.cool。
        guard !smuxEnabled || (smuxOption?.onlyTCP ?? false) else { return nil }
        guard flow.isEmpty || visionEnabled else { return nil }
        // vision 的 UDP 走 XUDP over mux.cool（Xray outbound 对
        // flow=xtls-rprx-vision 的 UDP 请求自动改成 cmd=Mux、目标
        // v1.mux.cool:666，body 是 XUDP 包），所以不需要 xudp 开关；
        // 非 vision 仍然要求 xudp。
        guard xudpEnabled || visionEnabled else { return nil }
        // Xray 语义：vision 默认拒绝 UDP/443（QUIC），只有
        // flow=xtls-rprx-vision-udp443 放行；这里必须拒绝而不是降级。
        if visionEnabled, port == 443, !visionAllowsUDP443 { return nil }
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
            let addons = visionEnabled ? VLESSAddons.vision : VLESSAddons.none
            openMuxConnection(queue: muxQueue, addons: addons) { [box] result in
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

    /// 建一条 sing-mux 会话的底层 VLESS 连接：目标固定为 sing-box 的
    /// `sp.mux.sing-box.arpa:444`（mihomo/sing-mux 的 `Destination`）。
    /// 服务端（VLESS inbound 的 mux router）认出该目标后不解 DNS、直接把
    /// 连接交给 smux 服务；其余传输（TLS / ws / grpc / REALITY / …）与普通
    /// VLESS 连接完全相同。
    private func openSmuxSessionTransport(queue: DispatchQueue,
                                          completion: @escaping @Sendable
                                          (Result<ProxyStream, Error>) -> Void) {
        guard let uuidBytes = VLESSUUID.bytes(uuid) else {
            completion(.failure(DialerError.badConfig("vless 需要合法 UUID")))
            return
        }
        guard let header = VLESSRequest.encode(
            uuid: uuidBytes, command: 0x01,
            host: SingMuxOption.sessionDestinationHost,
            port: SingMuxOption.sessionDestinationPort,
            addons: VLESSAddons.none) else {
            completion(.failure(DialerError.badConfig(
                "sing-mux 会话目标地址编码失败（sp.mux.sing-box.arpa:444）")))
            return
        }
        openConnection(header: header, queue: queue, completion: completion)
    }

    /// mux 连接：VLESS 请求头用 cmd=0x03，**不带地址**——Xray 服务端对 mux
    /// 命令按固定目标 v1.mux.cool 分发，多写的地址字节会被当成 mux 帧头。
    private func openMuxConnection(queue: DispatchQueue,
                                   addons: [UInt8] = VLESSAddons.none,
                                   completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("vless 需要 server 与 port")))
            return
        }
        guard let uuidBytes = VLESSUUID.bytes(uuid) else {
            completion(.failure(DialerError.badConfig("vless 需要合法 UUID")))
            return
        }
        if let encryptionError {
            completion(.failure(DialerError.badConfig(encryptionError)))
            return
        }
        if let tlsModifiersError {
            completion(.failure(DialerError.badConfig(tlsModifiersError)))
            return
        }
        if let shadowTLSConfigError {
            completion(.failure(DialerError.badConfig(shadowTLSConfigError)))
            return
        }
        if let restlsConfigError {
            completion(.failure(DialerError.badConfig(restlsConfigError)))
            return
        }
        if let jlsConfigError {
            completion(.failure(DialerError.badConfig(jlsConfigError)))
            return
        }
        if let mkcpConfigError {
            completion(.failure(DialerError.badConfig(mkcpConfigError)))
            return
        }
        if let clientFingerprintConfigError {
            completion(.failure(DialerError.badConfig(clientFingerprintConfigError)))
            return
        }
        guard let header = VLESSRequest.encodeMux(uuid: uuidBytes,
                                                 addons: addons) else {
            completion(.failure(DialerError.badConfig("mux 请求头编码失败")))
            return
        }
        openConnection(header: header, queue: queue, completion: completion)
    }

    /// 在已建好的传输流（TLS/REALITY/ws/grpc…已封装）之上做 VLESS
    /// Encryption 握手：与 Xray outbound 同一位置（`encryption.Handshake`
    /// 作用在 dialer 返回的 conn 上，VLESS 请求头跑在加密记录层里）。
    /// encryption 为空/"none" 时原样返回，现状直连。
    private func wrapEncryption(stream: ProxyStream, queue: DispatchQueue,
                                completion: @escaping @Sendable
                                (Result<ProxyStream, Error>) -> Void) {
        guard let encryption else {
            completion(.success(stream))
            return
        }
        VLESSEncryptionStream.handshake(inner: stream, config: encryption,
                                        tickets: encryptionTickets,
                                        queue: queue, completion: completion)
    }

    /// 拨一条 VLESS 连接、发请求头，返回其上的字节流（响应头由 VLESSStream 剥）。
    private func openConnection(header: [UInt8], queue: DispatchQueue,
                                completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let reality {
            connectReality(reality: reality, header: header, queue: queue,
                           completion: completion)
            return
        }
        // client-fingerprint 或普通 TLS + xtls-rprx-vision：外层走自建 TLS 1.3 引擎
        // （支持浏览器指纹仿真与 XTLS Direct 切换）。
        if clientFingerprint != nil || (visionEnabled && config.bool("tls")) {
            connectChromeTLS(header: Data(header), queue: queue,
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
        let alpnResolution = RealityTransportALPN.resolve(config: config,
                                                          network: network)
        if let error = alpnResolution.error {
            completion(.failure(DialerError.badConfig(error)))
            return
        }
        // 握手失败与握手完成都会回调，completion 只能给一次
        let finish = ConnectCompletion(queue: queue, completion: completion)
        ProxyTransport.connectRealityStream(host: server, port: port, sni: sni,
                                            publicKey: Data(reality.publicKey),
                                            shortId: Data(reality.shortId),
                                            alpn: alpnResolution.alpn,
                                            queue: queue) { [weak self] stream, error in
            guard let self else {
                stream.cancel()
                finish(.failure(DialerError.badConfig("vless dialer 已释放")))
                return
            }
            let adapter = VLESSChromeTLSStream(stream: stream, queue: queue)
            self.finishReality(stream: stream, adapter: adapter,
                               header: header, sni: sni,
                               requiredALPN: alpnResolution.required,
                               handshakeError: error, finish: finish)
        }
    }

    /// REALITY 握手完成后的收尾：ALPN 校验 → ws/grpc/h2/httpupgrade/xhttp
    /// 传输封装或 vision 层 → 写 VLESS 请求头。
    ///
    /// 无链式（REALITY 自己开 socket）与链式（REALITY over 前置 ProxyStream，
    /// 见 RealityOverStream）共用这一份代码：区别只在 `stream` 的底层 fd 是谁
    /// 提供的，TLS 层之上完全一样。
    private func finishReality(stream: RealityTLSStream, adapter: ProxyStream,
                               header: [UInt8], sni: String,
                               requiredALPN: String?,
                               handshakeError: Error?,
                               finish: ConnectCompletion) {
        if let handshakeError {
            finish(.failure(handshakeError))
            return
        }
        if let requiredALPN {
            let negotiated = stream.negotiatedALPN
            if !negotiated.isEmpty, negotiated != requiredALPN {
                stream.cancel()
                finish(.failure(DialerError.badConfig(
                    "REALITY 服务端选中的 ALPN 是 \(negotiated)，network \(network) 需要 \(requiredALPN)")))
                return
            }
        }
        if network == "ws" || network == "grpc" || network == "h2" {
            TransportLayer.wrap(conn: adapter, config: config, maps: maps,
                                server: server, sni: sni, scheme: "https",
                                queue: finish.queue) { wrapped in
                switch wrapped {
                case .failure(let e):
                    adapter.cancel()
                    finish(.failure(e))
                case .success(let inner):
                    self.wrapEncryption(stream: inner, queue: finish.queue) { wrapped in
                        switch wrapped {
                        case .failure(let e):
                            inner.cancel()
                            finish(.failure(e))
                        case .success(let encrypted):
                            encrypted.send(Data(header)) { error in
                                if let error {
                                    encrypted.cancel()
                                    finish(.failure(error))
                                    return
                                }
                                finish(.success(VLESSStream(inner: encrypted)))
                            }
                        }
                    }
                }
            }
            return
        }
        if network == "httpupgrade" {
            let opts = VLESSHTTPUpgradeOptions.make(
                config: config, maps: maps,
                server: server, sni: sni)
            VLESSHTTPUpgrade.open(conn: adapter, path: opts.path, host: opts.host,
                                  headers: opts.headers,
                                  header: Data(header), queue: finish.queue,
                                  wrapStream: { [weak self] stream, done in
                                      guard let self else {
                                          done(.failure(DialerError.transport("vless dialer 已释放")))
                                          return
                                      }
                                      self.wrapEncryption(stream: stream,
                                                          queue: finish.queue,
                                                          completion: done)
                                  }) { wrapped in
                switch wrapped {
                case .failure(let e):
                    adapter.cancel()
                    finish(.failure(e))
                case .success(let inner):
                    finish(.success(inner))
                }
            }
            return
        }
        if network == "xhttp" {
            openXHTTP(base: adapter, tls: nil, header: Data(header),
                      sni: sni, reality: true, queue: finish.queue) { result in
                if case .failure = result { adapter.cancel() }
                finish(result)
            }
            return
        }
        let uuidBytes = VLESSUUID.bytes(uuid) ?? []
        let vision = visionEnabled
        // VLESS Encryption（裸 tcp）：握手跑在 REALITY TLS 记录层之上，
        // 请求头经加密记录发出，响应头在解密层之上剥（vision 已在配置
        // 阶段被互斥拒绝，不会走到这里与 encryption 叠加）。
        if encryption != nil {
            wrapEncryption(stream: adapter, queue: finish.queue) { wrapped in
                switch wrapped {
                case .failure(let e):
                    adapter.cancel()
                    finish(.failure(e))
                case .success(let encrypted):
                    encrypted.send(Data(header)) { error in
                        if let error {
                            encrypted.cancel()
                            finish(.failure(error))
                            return
                        }
                        finish(.success(VLESSStream(inner: encrypted)))
                    }
                }
            }
            return
        }
        // VLESS 响应头在 vision 解帧之前，所以顺序是：TLS → 剥响应头 → vision
        let stripped = VLESSStream(inner: adapter)
        let body: ProxyStream
        var visionLayer: RealityVision?
        if vision {
            let layer = RealityVision(inner: stripped, switcher: stream,
                                      uuid: uuidBytes, queue: finish.queue)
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

    // MARK: xmux（xhttp-opts.reuse-settings）

    /// 连接池懒创建：建连工厂与非 xmux 路径一致（TLS 走 ProxyTransport，
    /// REALITY + xmux 在 supports()/connect() 已明确拒绝）。
    private func xhttpPool(settings: VLESSXHTTPPool.Settings) -> VLESSXHTTPPool {
        xhttpPoolLock.lock()
        defer { xhttpPoolLock.unlock() }
        if let pool = xhttpPoolStorage { return pool }
        var tls = config.bool("tls")
            ? ProxyTLS.from(config: config, server: server, maps: maps) : nil
        tls?.alpn = ["h2"]
        let tlsOptions = tls
        let server = self.server
        let port = self.port
        let net = self.net
        let pool = VLESSXHTTPPool(
            settings: settings, stats: xhttpStatsBox,
            queueLabel: "vless.xhttp",
            factory: { baseQueue, done in
                ProxyTransport.connectStream(server: server, port: port,
                                             tls: tlsOptions, net: net, queue: baseQueue,
                                             completion: done)
            })
        xhttpPoolStorage = pool
        return pool
    }

    /// xmux 路径：把 VLESS 请求头发到第一条（stream-one）或上传（stream-up/
    /// packet-up）请求的 body 上。
    private func openXHTTPPooled(header: Data, queue: DispatchQueue,
                                 completion: @escaping @Sendable
                                 (Result<ProxyStream, Error>) -> Void) {
        if let reason = Self.xhttpUnsupportedReason(config: config, maps: maps) {
            completion(.failure(DialerError.badConfig(reason)))
            return
        }
        let opts = Self.xhttpOptions(config: config, maps: maps,
                                     server: server,
                                     sni: config["sni"] ?? config["servername"] ?? "",
                                     reality: false)
        let scheme = config.bool("tls") ? "https" : "http"
        let pool = xhttpPool(settings: Self.xhttpReuseSettings(maps: maps))
        let baseHeaders = xhttpHeaders(opts: opts, upload: false)
        let uploadHeaders = xhttpHeaders(opts: opts, upload: true)
        let session = UUID().uuidString.lowercased()

        switch opts.mode {
        case "stream-one":
            pool.beginSession { [self] result in
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let lease):
                    pool.openRequest(
                        preferred: lease.entry, method: opts.method,
                        path: opts.path, scheme: scheme, host: opts.host,
                        headers: uploadHeaders, sessionQueue: queue,
                        label: "stream-one \(opts.path)") { requestResult in
                        switch requestResult {
                        case .failure(let error):
                            completion(.failure(error))
                        case .success(let request):
                            request.send(header) { error in
                                if let error {
                                    request.cancel()
                                    completion(.failure(error))
                                } else {
                                    completion(.success(VLESSStream(inner: request)))
                                }
                            }
                        }
                    }
                }
            }
        case "stream-up":
            let getPath = Self.xhttpSessionPath(opts.path, session: session, seq: nil)
            pool.beginSession { [self] result in
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let lease):
                    pool.openRequest(
                        preferred: lease.entry, method: "GET", path: getPath,
                        scheme: scheme, host: opts.host, headers: baseHeaders,
                        sessionQueue: queue, label: "stream-up GET") { getResult in
                        switch getResult {
                        case .failure(let error):
                            completion(.failure(error))
                        case .success(let download):
                            download.finishSend()
                            pool.openRequest(
                                preferred: nil, method: opts.method,
                                path: getPath, scheme: scheme, host: opts.host,
                                headers: uploadHeaders, sessionQueue: queue,
                                label: "stream-up POST") { uploadResult in
                                switch uploadResult {
                                case .failure(let error):
                                    download.cancel()
                                    completion(.failure(error))
                                case .success(let upload):
                                    upload.send(header) { error in
                                        if let error {
                                            upload.cancel()
                                            download.cancel()
                                            completion(.failure(error))
                                        } else {
                                            completion(.success(
                                                VLESSXHTTPDuplexStream(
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
        case "packet-up":
            let getPath = Self.xhttpSessionPath(opts.path, session: session, seq: nil)
            pool.beginSession { [self] result in
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let lease):
                    pool.openRequest(
                        preferred: lease.entry, method: "GET", path: getPath,
                        scheme: scheme, host: opts.host, headers: baseHeaders,
                        sessionQueue: queue, label: "packet-up GET") { getResult in
                        switch getResult {
                        case .failure(let error):
                            completion(.failure(error))
                        case .success(let download):
                            download.finishSend()
                            let openRequest: @Sendable (String, String,
                                [(String, String)],
                                @escaping @Sendable
                                (Result<ProxyStream, Error>) -> Void) -> Void
                                = { path, method, headers, done in
                                pool.openRequest(
                                    preferred: nil, method: method, path: path,
                                    scheme: scheme, host: opts.host,
                                    headers: headers, sessionQueue: queue,
                                    label: "packet-up POST") { requestResult in
                                    done(requestResult)
                                }
                            }
                            let packet = VLESSXHTTPPacketStream(
                                download: VLESSStream(inner: download),
                                opts: opts, session: session, queue: queue,
                                scheme: scheme, stats: self.xhttpStatsBox,
                                openRequest: openRequest)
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
            }
        default:
            completion(.failure(DialerError.badConfig(
                "vless xhttp 不支持 mode=\(opts.mode)")))
        }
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
        // 明文 h2c 的 :scheme 必须是 http（Go HTTP/2 服务端会校验）。
        let scheme = tls == nil ? "http" : "https"
        let baseHeaders = xhttpHeaders(opts: opts, upload: false)
        let uploadHeaders = xhttpHeaders(opts: opts, upload: true)
        // 本次会话的底层连接已在 connectLegacy/connectReality 建好。
        xhttpStatsBox.connectionCreated()

        switch opts.mode {
        case "stream-one":
            VLESSXHTTPH2Stream.open(conn: base, path: opts.path, host: opts.host,
                                    method: opts.method, scheme: scheme,
                                    headers: uploadHeaders,
                                    stats: xhttpStatsBox,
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
                              scheme: scheme,
                              baseHeaders: baseHeaders, uploadHeaders: uploadHeaders,
                              queue: queue, completion: completion)
        case "packet-up":
            openXHTTPPacketUp(base: base, tls: tls, header: header, opts: opts,
                              scheme: scheme,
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
        return Self.mergeXHTTPHeaders(headers, custom: opts.headers)
    }

    /// 自定义 header 覆盖默认值（同名头只留自定义的那份）。
    static func mergeXHTTPHeaders(_ defaults: [(String, String)],
                                  custom: [(String, String)]) -> [(String, String)] {
        guard !custom.isEmpty else { return defaults }
        let customNames = Set(custom.map { $0.0.lowercased() })
        var out = defaults.filter { !customNames.contains($0.0.lowercased()) }
        out.append(contentsOf: custom)
        return out
    }

    private func makeXHTTPUploadConnection(tls: ProxyTLS?,
                                          queue: DispatchQueue,
                                          completion: @escaping @Sendable
                                          (Result<ProxyStream, Error>) -> Void) {
        xhttpStatsBox.connectionCreated()
        ProxyTransport.connectStream(server: server, port: port, tls: tls,
                                     net: net, queue: queue, completion: completion)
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
                                   opts: XHTTPOptions, scheme: String,
                                   baseHeaders: [(String, String)],
                                   uploadHeaders: [(String, String)],
                                   queue: DispatchQueue,
                                   completion: @escaping @Sendable
                                   (Result<ProxyStream, Error>) -> Void) {
        let session = UUID().uuidString.lowercased()
        let getPath = Self.xhttpSessionPath(opts.path, session: session, seq: nil)
        VLESSXHTTPH2Stream.open(conn: base, path: getPath, host: opts.host,
                                method: "GET", scheme: scheme,
                                headers: baseHeaders,
                                stats: xhttpStatsBox,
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
                            method: opts.method, scheme: scheme,
                            headers: uploadHeaders,
                            stats: self.xhttpStatsBox,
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
                                   opts: XHTTPOptions, scheme: String,
                                   baseHeaders: [(String, String)],
                                   uploadHeaders: [(String, String)],
                                   queue: DispatchQueue,
                                   completion: @escaping @Sendable
                                   (Result<ProxyStream, Error>) -> Void) {
        let session = UUID().uuidString.lowercased()
        let getPath = Self.xhttpSessionPath(opts.path, session: session, seq: nil)
        VLESSXHTTPH2Stream.open(conn: base, path: getPath, host: opts.host,
                                method: "GET", scheme: scheme,
                                headers: baseHeaders,
                                stats: xhttpStatsBox,
                                queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let download):
                download.finishSend()
                let openRequest: (@Sendable (String, String,
                    [(String, String)],
                    @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
                    -> Void) = { path, method, headers, done in
                    self.makeXHTTPUploadConnection(tls: tls, queue: queue) { connResult in
                        switch connResult {
                        case .failure(let error):
                            done(.failure(error))
                        case .success(let conn):
                            VLESSXHTTPH2Stream.open(
                                conn: conn, path: path, host: opts.host,
                                method: method, scheme: scheme, headers: headers,
                                stats: self.xhttpStatsBox, queue: queue) { result in
                                if case .failure = result { conn.cancel() }
                                done(result)
                            }
                        }
                    }
                }
                let packet = VLESSXHTTPPacketStream(
                    download: VLESSStream(inner: download),
                    opts: opts, session: session, queue: queue, scheme: scheme,
                    stats: self.xhttpStatsBox,
                    openRequest: openRequest)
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

    /// JLS 外层握手的 TLS 参数：与普通 TLS 路径同一套推导（JLS 认证只与
    /// 实际发出的 ClientHello 字节有关，与 ALPN 无关；这里对齐 mihomo 客户端
    /// 按 network 选 ALPN 的行为）。
    ///   - grpc/h2 请求 h2；httpupgrade 请求 http/1.1（mihomo 的 ws 升级形态）；
    ///   - ws 没有显式 SNI 时用 ws headers 的 Host 作为 SNI（mihomo vless 客户
    ///     端对 JLS 的 Host 取值同样是 servername || ws Host header）。
    private func jlsHandshakeTLS() -> ProxyTLS {
        var tls = ProxyTLS.from(config: config, server: server, maps: maps)
        if network == "grpc" || network == "h2" { tls.alpn = ["h2"] }
        if network == "ws" {
            if tls.alpn.isEmpty { tls.alpn = ["http/1.1"] }
            if let hostHeader = WebSocketOptions.hostHeader(config: config, maps: maps) {
                tls.serverName = hostHeader
            }
        }
        if network == "httpupgrade", tls.alpn.isEmpty { tls.alpn = ["http/1.1"] }
        return tls
    }

    /// `client-fingerprint: chrome`：用 RealityTLS.mm 的通用 Chrome 指纹引擎
    /// 做外层 TLS 1.3 握手（自建 Chrome 120 形态 ClientHello），握手后仍是普通
    /// TLS 记录层；ws/grpc/h2/httpupgrade 与普通 TLS 路径共用 finishLegacy。
    ///
    /// ALPN 与 REALITY 路径同一套映射（RealityTransportALPN）：tcp 默认
    /// ["h2","http/1.1"]（就是 Chrome 的默认值），ws/httpupgrade 必须
    /// http/1.1、grpc/h2 必须 h2；服务端选了别的协议明确失败。
    /// SNI 与普通 TLS 路径一致（ProxyTLS：ws 的 Host 覆盖 SNI、IP 字面量不设
    /// SNI，证书校验按 SNI 主机名 / IP SAN）；证书校验走普通 TLS 语义
    /// （skip-cert-verify / 系统信任链），与 BoringTLS 路径的 mTLS/ECH/pinning
    /// 组合在配置阶段已经拒绝。
    private func connectChromeTLS(header: Data, queue: DispatchQueue,
                                  completion: @escaping @Sendable
                                  (Result<ProxyStream, Error>) -> Void) {
        let alpnResolution = RealityTransportALPN.resolve(config: config,
                                                          network: network)
        if alpnResolution.error != nil {
            // 复用 REALITY 路径的 ALPN 判定（与现有路径一致），只把错误文案
            // 换成 client-fingerprint 的语义（RealityTransportALPN 的默认
            // 说明是 REALITY）。
            let configured = (config["alpn"] ?? "")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
                .joined(separator: ",")
            completion(.failure(DialerError.badConfig(
                "client-fingerprint 的 alpn 与 network 不符：network \(network)"
                + " 需要 ALPN \(alpnResolution.required ?? "?")，配置里是 \(configured)")))
            return
        }
        var tlsOptions = ProxyTLS.from(config: config, server: server, maps: maps)
        if network == "ws",
           let hostHeader = WebSocketOptions.hostHeader(config: config, maps: maps) {
            tlsOptions.serverName = hostHeader
        }
        // IP 字面量保持空 SNI（由引擎按 IP SAN 校验），与普通 TLS 路径一致。
        let sni = tlsOptions.serverName
        let dialHost: String
        switch net.dialAddress(for: server) {
        case .success(let resolved): dialHost = resolved
        case .failure(let error):
            completion(.failure(error))
            return
        }
        let stream = RealityTLSStream(host: dialHost, port: port, sni: sni,
                                      alpn: alpnResolution.alpn,
                                      skipVerify: tlsOptions.skipVerify,
                                      profile: clientFingerprint ?? "chrome-133")
        let adapter = RealityTLSProxyStream(stream: stream, queue: queue)
        let finish = ConnectCompletion(queue: queue, completion: completion)
        stream.whenReady { [weak self] error in
            guard let self else {
                stream.cancel()
                finish(.failure(DialerError.badConfig("vless dialer 已释放")))
                return
            }
            if let error {
                finish(.failure(error))
                return
            }
            if let required = alpnResolution.required {
                let negotiated = stream.negotiatedALPN
                if !negotiated.isEmpty, negotiated != required {
                    stream.cancel()
                    finish(.failure(DialerError.badConfig(
                        "client-fingerprint TLS 服务端选中的 ALPN 是 "
                        + "\(negotiated)，network \(self.network) 需要 \(required)")))
                    return
                }
            }
            // 普通 TLS 1.3 + TCP + xtls-rprx-vision：与 REALITY Vision 共用同一套 Direct 切换层。
            if self.visionEnabled && self.network == "tcp" {
                let uuidBytes = VLESSUUID.bytes(self.uuid) ?? []
                let stripped = VLESSStream(inner: adapter)
                let visionLayer = RealityVision(inner: stripped, switcher: stream,
                                                uuid: uuidBytes, queue: finish.queue)
                stream.sendBytes(header) { sendError in
                    if let sendError {
                        stream.cancel()
                        finish(.failure(sendError))
                        return
                    }
                    visionLayer.sendPrelude { preludeError in
                        if let preludeError {
                            stream.cancel()
                            finish(.failure(preludeError))
                            return
                        }
                        finish(.success(visionLayer))
                    }
                }
                return
            }
            // 外层 TLS 已由自建引擎完成；finishLegacy 的 tls 参数只被 xhttp 的
            // 池化建连使用，而 xhttp 在配置阶段已被指纹拒绝，所以传 nil。
            self.finishLegacy(base: adapter, tls: nil, sni: sni,
                              scheme: "https", header: header,
                              queue: finish.queue,
                              completion: { result in finish(result) })
        }
    }

    /// 非 REALITY 路径：TLS（默认系统 TLS；带 mTLS/ECH/pinning 等修饰器时由
    /// connectStream 走 BoringTLS；ShadowTLS / Restls / JLS 则由各自的流取代
    /// TLS）+ 可选的 ws/grpc 封装。
    private func connectLegacy(header: Data, queue: DispatchQueue,
                               completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        // mKCP（network: kcp / mkcp）：UDP 上的可靠字节流，VLESS 请求头直接
        // 跑在上面（可选叠一层系统 TLS，mihomo 的 vless/vmess 也是这个形状）。
        if MKCP.isKCPNetwork(network) {
            connectMKCP(header: header, queue: queue, completion: completion)
            return
        }
        // Restls：取代节点的 TLS 外层（与 ShadowTLS 同一位置，两者互斥，见
        // `restlsError`）。外层是与伪装站点（mihomo listener 的 res-tls.dest）
        // 的真实 TLS 1.3 握手，之后字节流上是 Restls 记录层；ws/grpc/h2/
        // httpupgrade 只认字节流，交给与普通 TLS 路径共用的 finishLegacy。
        if let restls {
            let tls = ProxyTLS.from(config: config, server: server, maps: maps)
            let sni = tls.serverName.isEmpty ? server : tls.serverName
            RestlsStream(host: server, port: port, sni: sni, options: restls,
                         alpn: RestlsClientOptions.handshakeALPN(config: config),
                         skipVerify: tls.skipVerify, queue: queue) {
                [weak self] result in
                guard let self else { return }
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let base):
                    self.finishLegacy(base: base, tls: nil, sni: sni,
                                      scheme: "https", header: header,
                                      queue: queue, completion: completion)
                }
            }
            return
        }
        // JLS：与 Restls / ShadowTLS 同一位置，取代节点的 TLS 外层（三者互斥，
        // 见 `jlsError`）。JLS 的认证发生在 TLS 1.3 握手层（ClientHello /
        // ServerHello.random），握手后**仍是普通 TLS 记录层**（不像 Restls /
        // ShadowTLS 切裸字节流），所以之后的 ws/grpc/h2/httpupgrade 与普通
        // TLS 路径共用 finishLegacy。SNI 必须等于服务端 `jls-config.sni`
        //（未配置时是 `jls-config.dest` 的主机名），否则服务端认证失败并回落
        // 伪装站点、客户端明确报「JLS 认证失败」。
        if let jls {
            let tls = jlsHandshakeTLS()
            let sni = tls.serverName.isEmpty ? server : tls.serverName
            JLSStream(host: server, port: port, sni: sni,
                      username: jls.username, password: jls.password,
                      alpn: tls.alpn) { [weak self] result in
                guard let self else { return }
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let base):
                    self.finishLegacy(base: base, tls: nil, sni: sni,
                                      scheme: "https", header: header,
                                      queue: queue, completion: completion)
                }
            }
            return
        }
        // ShadowTLS v3：外层 TLS 握手对象是掩蔽站点，握手后协议字节流跑在
        // ShadowTLS 记录层里；之后的 ws/grpc/h2/httpupgrade 照常封装（它们只
        // 认字节流，不关心 TLS 是谁实现的，与 REALITY 路径同一结构）。
        if let shadowTLS {
            ShadowTLSStream.connect(host: server, port: port, sni: shadowTLS.host,
                                    password: shadowTLS.password,
                                    version: shadowTLS.version,
                                    skipVerify: shadowTLS.skipVerify,
                                    queue: queue) { [weak self] result in
                guard let self else { return }
                switch result {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let base):
                    // 内层 h2/grpc 的 :scheme 仍然是 https（外层有 TLS 语义）。
                    self.finishLegacy(base: base, tls: nil, sni: shadowTLS.host,
                                      scheme: "https", header: header,
                                      queue: queue, completion: completion)
                }
            }
            return
        }
        var tls = config.bool("tls")
            ? ProxyTLS.from(config: config, server: server, maps: maps) : nil
        if network == "grpc" || network == "h2" { tls?.alpn = ["h2"] }
        // mihomo：没有显式 servername 时，ws headers 的 Host 是 TLS SNI 的默认值；
        // ws/httpupgrade 默认 ALPN 为 http/1.1。
        if network == "ws", tls != nil {
            if tls?.alpn.isEmpty == true { tls?.alpn = ["http/1.1"] }
            if let hostHeader = WebSocketOptions.hostHeader(config: config, maps: maps) {
                tls?.serverName = hostHeader
            }
        }
        if network == "xhttp" { tls?.alpn = ["h2"] }
        if network == "httpupgrade", tls?.alpn.isEmpty == true { tls?.alpn = ["http/1.1"] }
        let tlsOptions = tls
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            // gun 连接池：底层连接由池按需创建/复用，这里只提供建连工厂。
            let base = GRPCBaseFactory(
                key: TransportLayer.grpcBaseKey(server: server, port: port,
                                                tls: tlsOptions),
                open: { [server, port, tlsOptions, net] baseQueue, done in
                    ProxyTransport.connectStream(server: server, port: port,
                                                 tls: tlsOptions, net: net, queue: baseQueue,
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
                                     net: net, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let base):
                self.finishLegacy(base: base, tls: tlsOptions,
                                  sni: tlsOptions?.serverName ?? "",
                                  scheme: tlsOptions == nil ? "http" : "https",
                                  header: header, queue: queue,
                                  completion: completion)
            }
        }
    }

    /// mKCP：建 UDP/KCP 流（可选叠系统 TLS），然后发 VLESS 请求头。
    private func connectMKCP(header: Data, queue: DispatchQueue,
                             completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let mkcpOptions else {
            completion(.failure(DialerError.badConfig(
                mkcpConfigError ?? "vless mKCP 参数缺失")))
            return
        }
        MKCP.open(server: server, port: port, options: mkcpOptions, queue: queue) {
            [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                let finish: @Sendable (ProxyStream) -> Void = { inner in
                    self.wrapEncryption(stream: inner, queue: queue) { wrapped in
                        switch wrapped {
                        case .failure(let e):
                            inner.cancel()
                            completion(.failure(e))
                        case .success(let encrypted):
                            encrypted.send(header) { error in
                                if let error {
                                    encrypted.cancel()
                                    completion(.failure(error))
                                    return
                                }
                                completion(.success(VLESSStream(inner: encrypted)))
                            }
                        }
                    }
                }
                guard self.config.bool("tls") else {
                    finish(base)
                    return
                }
                let tls = ProxyTLS.from(config: self.config, server: self.server,
                                        maps: self.maps)
                TLSOverStream.connect(base: base, serverName: tls.serverName,
                                      skipVerify: tls.skipVerify, alpn: tls.alpn,
                                      queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let error):
                        base.cancel()
                        completion(.failure(error))
                    case .success(let secure):
                        finish(secure)
                    }
                }
            }
        }
    }

    /// 底层字节流就绪后：httpupgrade / xhttp / TransportLayer 封装 + 发 VLESS 头。
    private func finishLegacy(base: ProxyStream, tls: ProxyTLS?, sni: String,
                              scheme: String, header: Data, queue: DispatchQueue,
                              completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if network == "httpupgrade" {
            let opts = VLESSHTTPUpgradeOptions.make(
                config: config, maps: maps, server: server, sni: sni)
            VLESSHTTPUpgrade.open(conn: base, path: opts.path, host: opts.host,
                                  headers: opts.headers, header: header,
                                  queue: queue,
                                  wrapStream: { [weak self] stream, done in
                                      guard let self else {
                                          done(.failure(DialerError.transport("vless dialer 已释放")))
                                          return
                                      }
                                      self.wrapEncryption(stream: stream,
                                                          queue: queue,
                                                          completion: done)
                                  }, completion: completion)
            return
        }
        if network == "xhttp" {
            openXHTTP(base: base, tls: tls, header: header, sni: sni,
                      reality: false, queue: queue, completion: completion)
            return
        }
        TransportLayer.wrap(conn: base, config: config, maps: maps,
                            server: server, sni: sni, scheme: scheme,
                            queue: queue) { wrapped in
            switch wrapped {
            case .failure(let e):
                completion(.failure(e))
            case .success(let inner):
                self.wrapEncryption(stream: inner, queue: queue) { encryptedResult in
                    switch encryptedResult {
                    case .failure(let e):
                        inner.cancel()
                        completion(.failure(e))
                    case .success(let encrypted):
                        encrypted.send(header) { err in
                            if let err {
                                encrypted.cancel()
                                completion(.failure(err))
                                return
                            }
                            completion(.success(VLESSStream(inner: encrypted)))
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
    /// 回调队列；REALITY 完成后的传输层封装（ws/grpc/h2）也用它，
    /// 与非链式路径的回调队列保持一致。
    let queue: DispatchQueue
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

// MARK: - VLESS Encryption（VL-1）

/// BLAKE3 key derivation with raw-byte context.
///
/// 本地 `Blake3.deriveKey(context:material:)` 只接受 String 上下文（内部取
/// utf8），而 Xray encryption 的 DeriveKey 上下文是任意二进制（iv、PFS 公钥、
/// 整条记录……），String 化会破坏字节。这里按 BLAKE3 规范实现 context stage
/// （DERIVE_KEY_CONTEXT，IV 为 keyWords）与 material stage
/// （DERIVE_KEY_MATERIAL，context CV 为 keyWords），与 Go
/// `lukechampine.com/blake3.DeriveKey` 逐字节对照验证过（ctx 长度
/// 0/1/16/32/63/64/65/100/1023/1024/1025/1216/2048/8213、material 长度
/// 0/32/64/96/1024/1025 与 "VLESS" 上下文）。
private enum VLESSBlake3 {
    private static let iv: [UInt32] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]
    private static let chunkStart: UInt32 = 1 << 0
    private static let chunkEnd: UInt32 = 1 << 1
    private static let parentFlag: UInt32 = 1 << 2
    private static let rootFlag: UInt32 = 1 << 3
    private static let deriveContextFlag: UInt32 = 1 << 5
    private static let deriveMaterialFlag: UInt32 = 1 << 6
    private static let blockLength = 64
    private static let chunkLength = 1024
    private static let permutation = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }

    private static func g(_ s: inout [UInt32], _ a: Int, _ b: Int,
                          _ c: Int, _ d: Int, _ mx: UInt32, _ my: UInt32) {
        s[a] = s[a] &+ s[b] &+ mx
        s[d] = rotr(s[d] ^ s[a], 16)
        s[c] = s[c] &+ s[d]
        s[b] = rotr(s[b] ^ s[c], 12)
        s[a] = s[a] &+ s[b] &+ my
        s[d] = rotr(s[d] ^ s[a], 8)
        s[c] = s[c] &+ s[d]
        s[b] = rotr(s[b] ^ s[c], 7)
    }

    private static func compress(cv: [UInt32], block: [UInt8], counter: UInt64,
                                 blockLen: UInt32, flags: UInt32) -> [UInt32] {
        var m = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 {
            let o = i * 4
            m[i] = UInt32(block[o]) | UInt32(block[o + 1]) << 8
                | UInt32(block[o + 2]) << 16 | UInt32(block[o + 3]) << 24
        }
        var s = cv + [iv[0], iv[1], iv[2], iv[3],
                      UInt32(truncatingIfNeeded: counter),
                      UInt32(truncatingIfNeeded: counter >> 32),
                      blockLen, flags]
        for round in 0..<7 {
            g(&s, 0, 4, 8, 12, m[0], m[1])
            g(&s, 1, 5, 9, 13, m[2], m[3])
            g(&s, 2, 6, 10, 14, m[4], m[5])
            g(&s, 3, 7, 11, 15, m[6], m[7])
            g(&s, 0, 5, 10, 15, m[8], m[9])
            g(&s, 1, 6, 11, 12, m[10], m[11])
            g(&s, 2, 7, 8, 13, m[12], m[13])
            g(&s, 3, 4, 9, 14, m[14], m[15])
            if round < 6 {
                m = permutation.map { m[$0] }
            }
        }
        return (0..<8).map { s[$0] ^ s[$0 + 8] }
    }

    private static func wordsToBytes(_ words: [UInt32]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: words.count * 4)
        for (i, w) in words.enumerated() {
            out[i * 4] = UInt8(truncatingIfNeeded: w)
            out[i * 4 + 1] = UInt8(truncatingIfNeeded: w >> 8)
            out[i * 4 + 2] = UInt8(truncatingIfNeeded: w >> 16)
            out[i * 4 + 3] = UInt8(truncatingIfNeeded: w >> 24)
        }
        return out
    }

    private struct Output {
        var inputCV: [UInt32]
        var block: [UInt8]
        var counter: UInt64
        var blockLen: UInt32
        var flags: UInt32

        func cv() -> [UInt32] {
            VLESSBlake3.compress(cv: inputCV, block: block, counter: counter,
                                 blockLen: blockLen, flags: flags)
        }

        func rootCV() -> [UInt32] {
            VLESSBlake3.compress(cv: inputCV, block: block, counter: counter,
                                 blockLen: blockLen, flags: flags | rootFlag)
        }
    }

    private struct Hasher {
        let keyWords: [UInt32]
        let flags: UInt32
        var chunkBuf: [UInt8] = []
        var chunkCounter: UInt64 = 0
        var stack: [[UInt32]] = []

        init(keyWords: [UInt32], flags: UInt32) {
            self.keyWords = keyWords
            self.flags = flags
        }

        mutating func update(_ bytes: [UInt8]) {
            var index = 0
            while index < bytes.count {
                if chunkBuf.count == chunkLength {
                    pushChunk()
                }
                let take = min(chunkLength - chunkBuf.count, bytes.count - index)
                chunkBuf.append(contentsOf: bytes[index..<(index + take)])
                index += take
            }
        }

        private func chunkOutput() -> Output {
            var cv = keyWords
            let blockCount = max(1, (chunkBuf.count + blockLength - 1) / blockLength)
            for blockIndex in 0..<(blockCount - 1) {
                let start = blockIndex * blockLength
                var block = [UInt8](repeating: 0, count: blockLength)
                block.replaceSubrange(0..<blockLength,
                                      with: chunkBuf[start..<(start + blockLength)])
                var blockFlags = flags
                if blockIndex == 0 { blockFlags |= chunkStart }
                cv = compress(cv: cv, block: block, counter: chunkCounter,
                             blockLen: UInt32(blockLength), flags: blockFlags)
            }
            let lastStart = (blockCount - 1) * blockLength
            let lastLen = chunkBuf.count - lastStart
            var lastBlock = [UInt8](repeating: 0, count: blockLength)
            if lastLen > 0 {
                lastBlock.replaceSubrange(0..<lastLen,
                                          with: chunkBuf[lastStart..<(chunkBuf.count)])
            }
            var lastFlags = flags | chunkEnd
            if blockCount == 1 { lastFlags |= chunkStart }
            return Output(inputCV: cv, block: lastBlock, counter: chunkCounter,
                          blockLen: UInt32(lastLen), flags: lastFlags)
        }

        private func parentOutput(left: [UInt32], right: [UInt32]) -> Output {
            Output(inputCV: keyWords, block: wordsToBytes(left + right),
                   counter: 0, blockLen: UInt32(blockLength),
                   flags: flags | parentFlag)
        }

        private mutating func pushChunk() {
            var current = chunkOutput().cv()
            var total = chunkCounter + 1
            while total % 2 == 0 {
                let left = stack.removeLast()
                current = parentOutput(left: left, right: current).cv()
                total >>= 1
            }
            stack.append(current)
            chunkCounter += 1
            chunkBuf = []
        }

        func finalizeRootCV() -> [UInt32] {
            var output = chunkOutput()
            for left in stack.reversed() {
                output = parentOutput(left: left, right: output.cv())
            }
            return output.rootCV()
        }

        func finalize32() -> [UInt8] {
            wordsToBytes(finalizeRootCV())
        }
    }

    /// `blake3.DeriveKey(out32, context, material)`：context 是原始字节（不是
    /// String 的 utf8），material 是密钥材料，输出固定 32 字节。
    static func deriveKey(context: [UInt8], material: [UInt8]) -> [UInt8] {
        var contextHasher = Hasher(keyWords: iv, flags: deriveContextFlag)
        contextHasher.update(context)
        let contextCV = contextHasher.finalizeRootCV()
        var materialHasher = Hasher(keyWords: contextCV, flags: deriveMaterialFlag)
        materialHasher.update(material)
        return materialHasher.finalize32()
    }
}

/// VLESS Encryption 客户端配置（Xray account 的 encryption/xorMode/seconds/
/// padding 解析后形态）。NFS 公钥长度决定 relay 类型：32 = X25519，
/// 1184 = ML-KEM-768 封装密钥。
struct VLESSEncryptionConfig {
    let xorMode: UInt32
    let seconds: UInt32
    let paddingLens: [[Int]]
    let paddingGaps: [[Int]]
    let nfsPKeys: [[UInt8]]
    let hash32s: [[UInt8]]
    let relaysLength: Int

    struct PaddingError: Error {
        let message: String
    }

    /// Xray `ParsePadding`：以 "." 分段、每段 "prob-min-max"；偶数段是长度
    /// 规则，奇数段是间隔规则。错误文案与上游一致的语义（本地化措辞）。
    static func parsePadding(_ padding: String)
        -> Result<(lens: [[Int]], gaps: [[Int]]), PaddingError> {
        if padding.isEmpty { return .success(([], [])) }
        var lens: [[Int]] = []
        var gaps: [[Int]] = []
        var maxLen = 0
        let segments = padding.split(separator: ".", omittingEmptySubsequences: false)
        for (i, segment) in segments.enumerated() {
            let parts = segment.split(separator: "-", omittingEmptySubsequences: false)
            guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty }),
                  let a = Int(parts[0]), let b = Int(parts[1]), let c = Int(parts[2]) else {
                return .failure(PaddingError(message: "padding 参数非法：\(segment)（须是 prob-min-max）"))
            }
            let y = [a, b, c]
            if i == 0, y[0] < 100 || y[1] < 35 || y[2] < 35 {
                return .failure(PaddingError(message: "第一段 padding 长度规则不合法：prob 须为 100、min/max 须不小于 35（\(segment)）"))
            }
            if i % 2 == 0 {
                lens.append(y)
                maxLen += max(y[1], y[2])
            } else {
                gaps.append(y)
            }
        }
        if maxLen > 18 + 65535 {
            return .failure(PaddingError(message: "padding 总长度超过 65553"))
        }
        return .success((lens, gaps))
    }

    /// Xray `CreatPadding` + `crypto.RandBetween`（[from, to)）语义。
    func createPadding() -> (length: Int, lens: [Int], gaps: [TimeInterval]) {
        var lensRules = paddingLens
        var gapRules = paddingGaps
        if lensRules.isEmpty {
            lensRules = [[100, 111, 1111], [50, 0, 3333]]
            gapRules = [[75, 0, 111]]
        }
        func randBetween(_ from: Int, _ to: Int) -> Int {
            let lo = min(from, to)
            let hi = max(from, to)
            if hi - lo <= 1 { return lo }
            return lo + Int.random(in: 0..<(hi - lo))
        }
        var length = 0
        var lens: [Int] = []
        for y in lensRules {
            var l = 0
            if y[0] >= randBetween(0, 100) {
                l = randBetween(y[1], y[2])
            }
            lens.append(l)
            length += l
        }
        var gaps: [TimeInterval] = []
        for y in gapRules {
            var g = 0
            if y[0] >= randBetween(0, 100) {
                g = randBetween(y[1], y[2])
            }
            gaps.append(TimeInterval(g) / 1000.0)
        }
        return (length, lens, gaps)
    }
}

/// 0-RTT ticket 缓存（Xray ClientInstance 的 PfsKey/Ticket/Expire 状态）。
final class VLESSEncryptionTicketStore: @unchecked Sendable {
    private let lock = NSLock()
    private var pfsKey: [UInt8]?
    private var ticket: [UInt8]?
    private var expire = Date.distantPast

    func validTicket() -> (pfsKey: [UInt8], ticket: [UInt8])? {
        lock.lock(); defer { lock.unlock() }
        guard let pfsKey, let ticket, Date() < expire else { return nil }
        return (pfsKey, ticket)
    }

    func store(pfsKey: [UInt8], ticket: [UInt8], seconds: Int) {
        lock.lock(); defer { lock.unlock() }
        self.pfsKey = pfsKey
        self.ticket = ticket
        self.expire = Date().addingTimeInterval(TimeInterval(seconds))
    }

    /// 首记录解码失败时与上游一致地让 ticket 立即过期
    /// （`bytes.HasPrefix(UnitedKey, PfsKey)` 才失效）。
    func expire(unitedKey: [UInt8]) {
        lock.lock(); defer { lock.unlock() }
        guard let pfsKey, unitedKey.starts(with: pfsKey) else { return }
        expire = Date.distantPast
    }
}

/// Xray encryption 的 AEAD 封装：key = BLAKE3.DeriveKey(32, context, material)，
/// nonce 从 12 字节 context 派生状态递增（首次 Seal/Open 先自增到 …01，
/// 服务端 PFS 公钥用显式 MaxNonce 全 0xFF），AES-256-GCM（本地固定用 AES；
/// 服务端首记录会先试 AES 再回落 ChaCha20-Poly1305，见 server.go）。
private struct VLESSEncryptionAEAD {
    private let key: SymmetricKey
    private(set) var nonce: [UInt8]

    var isMaxNonce: Bool { nonce.allSatisfy { $0 == 0xff } }

    init(context: [UInt8], material: [UInt8]) {
        key = SymmetricKey(data: Data(VLESSBlake3.deriveKey(context: context,
                                                            material: material)))
        nonce = [UInt8](repeating: 0, count: 12)
    }

    private mutating func nextNonce(explicit: [UInt8]?) -> [UInt8] {
        if let explicit {
            precondition(explicit.count == 12)
            return explicit
        }
        for i in stride(from: 11, through: 0, by: -1) {
            nonce[i] &+= 1
            if nonce[i] != 0 { break }
        }
        return nonce
    }

    mutating func seal(plaintext: [UInt8], aad: [UInt8]?) throws -> [UInt8] {
        let sealed = try AES.GCM.seal(Data(plaintext), using: key,
                                      nonce: AES.GCM.Nonce(data: Data(nextNonce(explicit: nil))),
                                      authenticating: aad.map(Data.init) ?? Data())
        return [UInt8](sealed.ciphertext) + [UInt8](sealed.tag)
    }

    mutating func open(sealed: [UInt8], aad: [UInt8]?,
                       explicitNonce: [UInt8]? = nil) throws -> [UInt8] {
        guard sealed.count >= 16 else {
            throw DialerError.transport("vless encryption 记录过短（\(sealed.count)B）")
        }
        let body = Data(sealed.dropLast(16))
        let tag = Data(sealed.suffix(16))
        let box = try AES.GCM.SealedBox(
            nonce: AES.GCM.Nonce(data: Data(nextNonce(explicit: explicitNonce))),
            ciphertext: body,
            tag: tag)
        let plain = try AES.GCM.open(box, using: key,
                                     authenticating: aad.map(Data.init) ?? Data())
        return [UInt8](plain)
    }
}

/// Xray encryption 的 CTR 流（xor.go `NewCTR`）：key =
/// BLAKE3.DeriveKey(32, "VLESS", key)，AES-256-CTR，IV 为给定的 16 字节。
/// 流式：只对实际 xor 的字节推进 keystream。
private final class VLESSEncryptionCTR: @unchecked Sendable {
    private var cryptor: CCCryptorRef?

    init?(keyMaterial: [UInt8], iv: [UInt8]) {
        guard iv.count == 16 else { return nil }
        let key = Blake3.deriveKey(context: "VLESS", material: keyMaterial)
        guard key.count == 32 else { return nil }
        var reference: CCCryptorRef?
        let status = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                CCCryptorCreateWithMode(CCOperation(kCCEncrypt),
                                        CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES),
                                        CCPadding(ccNoPadding),
                                        ivBytes.baseAddress, keyBytes.baseAddress,
                                        key.count, nil, 0, 0, 0, &reference)
            }
        }
        guard status == kCCSuccess, let reference else { return nil }
        cryptor = reference
    }

    deinit {
        if let cryptor { CCCryptorRelease(cryptor) }
    }

    /// 对一段字节做 in-place xor（只推进这段长度的 keystream）。
    func xor(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty, let cryptor else { return }
        var moved = 0
        let count = bytes.count
        bytes.withUnsafeMutableBytes { raw in
            _ = CCCryptorUpdate(cryptor, raw.baseAddress, count,
                                raw.baseAddress, count, &moved)
        }
    }
}

/// Xray `XorConn`（xor.go）：只 xor 每条 AEAD 记录的 5 字节头（23,3,3,len），
/// 记录体原样；头跨多次读写时用 OutHeader/InHeader 缓冲拼齐后解长度跳过体。
/// 初始 OutSkip/InSkip 是握手已收发字节的跳过量（0-RTT 的 PreWrite 与
/// 服务端随机数、1-RTT 的服务端 padding 都不 xor）。
private final class VLESSXorStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let work = DispatchQueue(label: "vless.encryption.xor")
    var uploadCTR: VLESSEncryptionCTR?
    var downloadCTR: VLESSEncryptionCTR?
    private var outSkip: Int
    private var inSkip: Int
    private var outHeader: [UInt8] = []
    private var inHeader: [UInt8] = []
    private var closed = false

    private let lock = NSLock()
    private var failureHandler: ((Error) -> Void)?

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return failureHandler }
        set {
            lock.lock(); failureHandler = newValue; lock.unlock()
            inner.onFailure = { [weak self] error in
                _ = self?.onFailure?(error)
            }
        }
    }

    init(inner: ProxyStream, uploadCTR: VLESSEncryptionCTR?,
         downloadCTR: VLESSEncryptionCTR?, outSkip: Int, inSkip: Int) {
        self.inner = inner
        self.uploadCTR = uploadCTR
        self.downloadCTR = downloadCTR
        self.outSkip = outSkip
        self.inSkip = inSkip
    }

    private static func decodeHeaderLength(_ header: [UInt8]) -> Int {
        guard header.count >= 5, header[0] == 23, header[1] == 3, header[2] == 3 else {
            return 0
        }
        let length = Int(header[3]) << 8 | Int(header[4])
        return (17...16640).contains(length) ? length : 0
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            if self.closed {
                completion(DialerError.transport("vless encryption xor 流已关闭"))
                return
            }
            var bytes = [UInt8](data)
            self.transformSend(&bytes)
            self.inner.send(Data(bytes), completion: completion)
        }
    }

    private func transformSend(_ bytes: inout [UInt8]) {
        guard let uploadCTR else { return }
        var start = bytes.startIndex
        while start < bytes.endIndex {
            if bytes.endIndex - start <= outSkip {
                outSkip -= bytes.endIndex - start
                return
            }
            start += outSkip
            outSkip = 0
            let need = 5 - outHeader.count
            if bytes.endIndex - start < need {
                outHeader.append(contentsOf: bytes[start..<bytes.endIndex])
                var segment = Array(bytes[start..<bytes.endIndex])
                uploadCTR.xor(&segment)
                bytes.replaceSubrange(start..<bytes.endIndex, with: segment)
                return
            }
            var head = outHeader
            head.append(contentsOf: bytes[start..<(start + need)])
            outSkip = Self.decodeHeaderLength(head)
            outHeader = []
            var headSegment = Array(bytes[start..<(start + need)])
            uploadCTR.xor(&headSegment)
            bytes.replaceSubrange(start..<(start + need), with: headSegment)
            start += need
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        inner.receive(maximumLength: maximumLength) { [weak self] data, done, error in
            guard let self else {
                completion(data, done, error)
                return
            }
            self.work.async {
                if let error {
                    completion(nil, done, error)
                    return
                }
                guard var data, !data.isEmpty else {
                    completion(data, done, error)
                    return
                }
                guard let downloadCTR = self.downloadCTR else {
                    // downloadCTR 未就绪时只可能在跳过区间（0-RTT 服务端随机数
                    // 由上层读满 16B 后才设置 PeerCTR）；只记账跳过量。
                    self.inSkip = max(0, self.inSkip - data.count)
                    completion(data, done, error)
                    return
                }
                var bytes = [UInt8](data)
                self.transformReceive(&bytes, downloadCTR: downloadCTR)
                data = Data(bytes)
                completion(data, done, error)
            }
        }
    }

    private func transformReceive(_ bytes: inout [UInt8],
                                  downloadCTR: VLESSEncryptionCTR) {
        var start = bytes.startIndex
        while start < bytes.endIndex {
            if bytes.endIndex - start <= inSkip {
                inSkip -= bytes.endIndex - start
                return
            }
            start += inSkip
            inSkip = 0
            let need = 5 - inHeader.count
            if bytes.endIndex - start < need {
                var segment = Array(bytes[start..<bytes.endIndex])
                downloadCTR.xor(&segment)
                bytes.replaceSubrange(start..<bytes.endIndex, with: segment)
                inHeader.append(contentsOf: bytes[start..<bytes.endIndex])
                return
            }
            var headSegment = Array(bytes[start..<(start + need)])
            downloadCTR.xor(&headSegment)
            bytes.replaceSubrange(start..<(start + need), with: headSegment)
            var head = inHeader
            head.append(contentsOf: bytes[start..<(start + need)])
            inSkip = Self.decodeHeaderLength(head)
            inHeader = []
            start += need
        }
    }

    func finishSend() { inner.finishSend() }

    func cancel() {
        work.async {
            self.closed = true
            self.inner.cancel()
        }
    }
}

/// VLESS Encryption 客户端流（Xray `proxy/vless/encryption` 的
/// ClientInstance.Handshake + CommonConn + XorConn 语义，逐字段对照
/// client.go/common.go/xor.go）：
///
/// 握手（1-RTT）：
///   client → iv(16) || relays || AEAD(nfsAEAD, len=1250-18) ||
///            AEAD(pfsPublicKey 1216) || AEAD(len) || AEAD(padding…)
///   server → AEAD(nfsAEAD, MaxNonce, pfsPublicKey应答 1120) ||
///            AEAD(peerAEAD, ticket 16) || AEAD(peerAEAD, len) ||
///            padding（首个 record 读时消费）
///   nfsAEAD.key = BLAKE3.DeriveKey(ctx=iv, nfsKey)；
///   unitedKey = pfsKey(MLKEM ss32||X25519 ss32) || nfsKey；
///   上行 AEAD ctx = pfsPublicKey、下行 ctx = 应答公开钥；
///   ticket 首 2 字节是秒数 u16，seconds>0 时才缓存供 0-RTT 复用。
///
/// 0-RTT（ticket 未过期）：client → iv||relays||AEAD(len=32)||AEAD(ticket16)
///   作为 PreWrite 随首条上行记录先行发出；下行 AEAD ctx = 服务端随机数 16B。
///
/// 数据面：每 ≤8192B 明文一记录：`23,3,3,len16 || AEAD(明文, aad=头5B)`，
/// nonce 每记录自增（大端从末字节加），nonce 到全 FF 时本条照常用（FF→00
/// 回绕由自增产生），下一条起换 key = DeriveKey(ctx=整条记录, unitedKey)。
/// xorMode=2（random）时记录头再经一层 XorConn 只 xor 头 5B（见 xor.go）。
final class VLESSEncryptionStream: ProxyStream, @unchecked Sendable {
    private let rawInner: ProxyStream
    private let config: VLESSEncryptionConfig
    private let tickets: VLESSEncryptionTicketStore
    private let work = DispatchQueue(label: "vless.encryption.stream")

    // 握手中间状态（都在 work 队列上读写；存属性避免 @Sendable 闭包捕获局部变量）。
    private var hsCompletion: ((Result<Void, Error>) -> Void)?
    private var hsNFSAD: VLESSEncryptionAEAD?
    private var hsNFSKey: [UInt8] = []
    private var hsIV: [UInt8] = []
    private var hsPfsPublicKey: [UInt8] = []
    private var hsHybridHandle: UnsafeMutableRawPointer?
    private var hsDownloadAEAD: VLESSEncryptionAEAD?
    private var hsTicketPlain: [UInt8] = []
    private var hsSharedKey: [UInt8] = []

    private func finishHandshake(_ result: Result<Void, Error>) {
        if let handle = hsHybridHandle {
            vless_hybrid_client_free(handle)
            hsHybridHandle = nil
        }
        let completion = hsCompletion
        hsCompletion = nil
        completion?(result)
    }

    private var xorStream: VLESSXorStream?
    private var unitedKey: [UInt8] = []
    private var uploadAEAD: VLESSEncryptionAEAD?
    private var downloadAEAD: VLESSEncryptionAEAD?
    private var peerPadding: Data?
    private var is0RTT = false
    private var handshakeDone = false
    private var closed = false
    private var failure: Error?

    private var inbound = Data()
    private var inboundOffset = 0
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var reading = false
    private var eof = false

    private let lock = NSLock()
    private var failureHandler: ((Error) -> Void)?

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return failureHandler }
        set {
            lock.lock(); let failed = failure; failureHandler = newValue; lock.unlock()
            if let failed { newValue?(failed) }
        }
    }

    private var recordStream: ProxyStream { xorStream ?? rawInner }

    private init(inner: ProxyStream, config: VLESSEncryptionConfig,
                 tickets: VLESSEncryptionTicketStore) {
        self.rawInner = inner
        self.config = config
        self.tickets = tickets
    }

    // MARK: - 握手入口

    static func handshake(inner: ProxyStream, config: VLESSEncryptionConfig,
                          tickets: VLESSEncryptionTicketStore,
                          queue: DispatchQueue,
                          completion: @escaping @Sendable
                          (Result<ProxyStream, Error>) -> Void) {
        let stream = VLESSEncryptionStream(inner: inner, config: config,
                                           tickets: tickets)
        inner.onFailure = { [weak stream] error in
            stream?.failFromInner(error)
        }
        stream.work.async {
            stream.runHandshake { result in
                queue.async {
                    switch result {
                    case .success:
                        completion(.success(stream))
                    case .failure(let error):
                        inner.cancel()
                        completion(.failure(error))
                    }
                }
            }
        }
    }

    private func failFromInner(_ error: Error) {
        work.async { self.fail(error) }
    }

    private func handshakeError(_ message: String) -> Error {
        DialerError.transport("vless encryption 握手失败（ML-KEM-768 handshake failed）：\(message)")
    }

    private func runHandshake(completion: @escaping (Result<Void, Error>) -> Void) {
        hsCompletion = completion
        let padding = config.createPadding()
        let ivAndRelaysLength = 16 + config.relaysLength
        let pfsKeyExchangeLength = 18 + 1184 + 32 + 16
        guard padding.length >= 34 else {
            finishHandshake(.failure(handshakeError(
                "padding 总长 \(padding.length)B 小于 34（上游实现在此会越界）")))
            return
        }
        var hello = [UInt8](repeating: 0,
                             count: ivAndRelaysLength + pfsKeyExchangeLength
                                 + padding.length)
        let iv = [UInt8](SSRandom.bytes(16))
        hello.replaceSubrange(0..<16, with: iv)

        var nfsKey: [UInt8] = []
        var lastCTR: VLESSEncryptionCTR?
        var relayOffset = 16
        for (j, pubkey) in config.nfsPKeys.enumerated() {
            let index = pubkey.count == 32 ? 32 : 1088
            if pubkey.count == 32 {
                do {
                    let privateKey = Curve25519.KeyAgreement.PrivateKey()
                    let publicKey = try Curve25519.KeyAgreement.PublicKey(
                        rawRepresentation: Data(pubkey))
                    let shared = try privateKey.sharedSecretFromKeyAgreement(with: publicKey)
                    hello.replaceSubrange(
                        relayOffset..<(relayOffset + 32),
                        with: [UInt8](privateKey.publicKey.rawRepresentation))
                    nfsKey = shared.withUnsafeBytes { [UInt8]($0) }
                } catch {
                    finishHandshake(.failure(handshakeError("X25519 relay 协商失败：\(error)")))
                    return
                }
            } else {
                var ciphertext = [UInt8](repeating: 0, count: 1088)
                var secret = [UInt8](repeating: 0, count: 32)
                let ciphertextCount = ciphertext.count
                let secretCount = secret.count
                let rc = ciphertext.withUnsafeMutableBufferPointer { ctBuf in
                    secret.withUnsafeMutableBufferPointer { ssBuf in
                        pubkey.withUnsafeBytes { pubRaw in
                            vless_mlkem768_encap(
                                pubRaw.baseAddress!.assumingMemoryBound(to: UInt8.self),
                                pubkey.count,
                                ctBuf.baseAddress, ciphertextCount,
                                ssBuf.baseAddress, secretCount)
                        }
                    }
                }
                guard rc == 0 else {
                    finishHandshake(.failure(handshakeError("ML-KEM-768 relay 封装失败（\(rc)）")))
                    return
                }
                hello.replaceSubrange(relayOffset..<(relayOffset + 1088),
                                      with: ciphertext)
                nfsKey = secret
            }
            if config.xorMode > 0 {
                guard let ctr = VLESSEncryptionCTR(keyMaterial: pubkey, iv: iv) else {
                    finishHandshake(.failure(handshakeError("xorpub CTR 初始化失败")))
                    return
                }
                var segment = Array(hello[relayOffset..<(relayOffset + index)])
                ctr.xor(&segment)
                hello.replaceSubrange(relayOffset..<(relayOffset + index),
                                      with: segment)
            }
            if let lastCTR {
                var segment = Array(hello[relayOffset..<(relayOffset + 32)])
                lastCTR.xor(&segment)
                hello.replaceSubrange(relayOffset..<(relayOffset + 32),
                                      with: segment)
            }
            if j == config.nfsPKeys.count - 1 { break }
            guard let ctr = VLESSEncryptionCTR(keyMaterial: nfsKey, iv: iv) else {
                finishHandshake(.failure(handshakeError("relay CTR 初始化失败")))
                return
            }
            lastCTR = ctr
            hello.replaceSubrange((relayOffset + index)..<(relayOffset + index + 32),
                                  with: config.hash32s[j + 1])
            var hashSegment = Array(hello[(relayOffset + index)..<(relayOffset + index + 32)])
            ctr.xor(&hashSegment)
            hello.replaceSubrange((relayOffset + index)..<(relayOffset + index + 32),
                                  with: hashSegment)
            relayOffset += index + 32
        }

        var nfsAEAD = VLESSEncryptionAEAD(context: iv, material: nfsKey)

        // 0-RTT：ticket 未过期时直接复用（Xray client.go 的 Seconds 分支）。
        if config.seconds > 0, let cached = tickets.validTicket() {
            let united = cached.pfsKey + nfsKey
            do {
                let sealedLen = try nfsAEAD.seal(
                    plaintext: [0, 32], aad: nil)
                hello.replaceSubrange(ivAndRelaysLength..<(ivAndRelaysLength + 18),
                                      with: sealedLen)
                let sealedTicket = try nfsAEAD.seal(
                    plaintext: cached.ticket, aad: nil)
                let ticketOffset = ivAndRelaysLength + 18
                hello.replaceSubrange(ticketOffset..<(ticketOffset + 32),
                                      with: sealedTicket)
            } catch {
                finishHandshake(.failure(handshakeError("0-RTT ticket 密封失败：\(error)")))
                return
            }
            let preWriteEnd = ivAndRelaysLength + 18 + 32
            let preWrite = Data(Array(hello[0..<preWriteEnd]))
            unitedKey = united
            uploadAEAD = VLESSEncryptionAEAD(
                context: Array(hello[(ivAndRelaysLength + 18)..<preWriteEnd]),
                material: united)
            is0RTT = true
            handshakeDone = true
            if config.xorMode == 2 {
                guard let uploadCTR = VLESSEncryptionCTR(keyMaterial: united, iv: iv) else {
                    finishHandshake(.failure(handshakeError("0-RTT xor CTR 初始化失败")))
                    return
                }
                let xor = VLESSXorStream(inner: rawInner, uploadCTR: uploadCTR,
                                         downloadCTR: nil,
                                         outSkip: preWrite.count, inSkip: 16)
                xorStream = xor
            }
            recordStream.send(preWrite) { [weak self] error in
                guard let self else { return }
                self.work.async {
                    if let error {
                        self.finishHandshake(.failure(self.handshakeError(
                            "0-RTT PreWrite 发送失败：\(error)")))
                    } else {
                        self.finishHandshake(.success(()))
                    }
                }
            }
            return
        }

        // 1-RTT：PFS 混合密钥（ML-KEM-768 decap key + X25519 临时私钥）
        // 由 shim 生成（client share 1216B），句柄存属性等解封后释放。
        let pfsOffset = ivAndRelaysLength
        var pfsPublicKey = [UInt8](repeating: 0, count: 1216)
        let pfsPublicKeyCount = pfsPublicKey.count
        let hybridHandle = pfsPublicKey.withUnsafeMutableBufferPointer { buf -> UnsafeMutableRawPointer? in
            guard let handle = vless_hybrid_client_keygen(buf.baseAddress, pfsPublicKeyCount) else {
                return nil
            }
            return UnsafeMutableRawPointer(handle)
        }
        guard let hybridHandle else {
            finishHandshake(.failure(handshakeError("X25519MLKEM768 密钥生成失败")))
            return
        }
        hsHybridHandle = hybridHandle
        hsNFSKey = nfsKey
        hsIV = iv
        hsPfsPublicKey = pfsPublicKey
        do {
            let sealedLen = try nfsAEAD.seal(
                plaintext: Self.encodeLength(pfsKeyExchangeLength - 18), aad: nil)
            hello.replaceSubrange(pfsOffset..<(pfsOffset + 18), with: sealedLen)
            let sealedPfs = try nfsAEAD.seal(plaintext: pfsPublicKey, aad: nil)
            hello.replaceSubrange((pfsOffset + 18)..<(pfsOffset + 18 + sealedPfs.count),
                                  with: sealedPfs)
            let paddingOffset = pfsOffset + pfsKeyExchangeLength
            let sealedPadLen = try nfsAEAD.seal(
                plaintext: Self.encodeLength(padding.length - 18), aad: nil)
            hello.replaceSubrange(paddingOffset..<(paddingOffset + 18),
                                  with: sealedPadLen)
            let padPlainCount = max(0, padding.length - 18 - 16)
            let sealedPad = try nfsAEAD.seal(
                plaintext: [UInt8](repeating: 0, count: padPlainCount), aad: nil)
            hello.replaceSubrange((paddingOffset + 18)..<(paddingOffset + 18 + sealedPad.count),
                                  with: sealedPad)
        } catch {
            finishHandshake(.failure(handshakeError("PFS 公钥密封失败：\(error)")))
            return
        }
        hsNFSAD = nfsAEAD
        var remaining = Data(hello)
        var fragmentLens = padding.lens
        if !fragmentLens.isEmpty {
            fragmentLens[0] += ivAndRelaysLength + pfsKeyExchangeLength
        } else {
            fragmentLens = [ivAndRelaysLength + pfsKeyExchangeLength + padding.length]
        }
        let gaps = padding.gaps
        func sendStep(_ index: Int) {
            guard index < fragmentLens.count else {
                self.readServerHello()
                return
            }
            let l = fragmentLens[index]
            if l > 0 {
                let chunk = remaining.prefix(l)
                remaining = Data(remaining.dropFirst(l))
                self.rawInner.send(chunk) { [weak self] error in
                    guard let self else { return }
                    self.work.async {
                        if let error {
                            self.finishHandshake(.failure(self.handshakeError(
                                "ClientHello 发送失败：\(error)")))
                            return
                        }
                        let gap = index < gaps.count ? gaps[index] : 0
                        if gap > 0 {
                            self.work.asyncAfter(deadline: .now() + gap) {
                                sendStep(index + 1)
                            }
                        } else {
                            sendStep(index + 1)
                        }
                    }
                }
            } else {
                let gap = index < gaps.count ? gaps[index] : 0
                if gap > 0 {
                    work.asyncAfter(deadline: .now() + gap) { sendStep(index + 1) }
                } else {
                    sendStep(index + 1)
                }
            }
        }
        sendStep(0)
    }

    private static func encodeLength(_ value: Int) -> [UInt8] {
        [UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)]
    }

    private static func decodeLength(_ bytes: ArraySlice<UInt8>) -> Int {
        Int(bytes[bytes.startIndex]) << 8 | Int(bytes[bytes.index(after: bytes.startIndex)])
    }

    private func readServerHello() {
        StreamRead.exactly(stream: rawInner, 1136) { [weak self] result in
            guard let self else { return }
            self.work.async { self.continueServerHello(result) }
        }
    }

    private func continueServerHello(_ result: Result<Data?, Error>) {
        let encryptedShare: [UInt8]
        switch result {
        case .failure(let error):
            finishHandshake(.failure(handshakeError("读取服务端 PFS 公钥失败：\(error)")))
            return
        case .success(.none):
            finishHandshake(.failure(handshakeError("服务端在 PFS 公钥处关闭了连接")))
            return
        case .success(.some(let data)):
            encryptedShare = [UInt8](data)
        }
        guard var nfsAEAD = hsNFSAD else {
            finishHandshake(.failure(handshakeError("nfsAEAD 未初始化")))
            return
        }
        let plainShare: [UInt8]
        do {
            plainShare = try nfsAEAD.open(
                sealed: encryptedShare, aad: nil,
                explicitNonce: [UInt8](repeating: 0xff, count: 12))
        } catch {
            finishHandshake(.failure(handshakeError("服务端 PFS 公钥解密失败：\(error)")))
            return
        }
        hsNFSAD = nfsAEAD
        guard plainShare.count >= 1120 else {
            finishHandshake(.failure(handshakeError("服务端 PFS 公钥长度不足（\(plainShare.count)B）")))
            return
        }
        guard let hybridHandle = hsHybridHandle else {
            finishHandshake(.failure(handshakeError("X25519MLKEM768 句柄缺失")))
            return
        }
        var shared = [UInt8](repeating: 0, count: 64)
        let sharedCount = shared.count
        let rc = shared.withUnsafeMutableBufferPointer { ssBuf in
            plainShare.withUnsafeBytes { shareRaw in
                vless_hybrid_client_shared(
                    hybridHandle,
                    shareRaw.baseAddress!.assumingMemoryBound(to: UInt8.self),
                    1120, ssBuf.baseAddress, sharedCount)
            }
        }
        guard rc == 0 else {
            finishHandshake(.failure(handshakeError("X25519MLKEM768 解封失败（\(rc)）")))
            return
        }
        hsSharedKey = shared
        let united = shared + hsNFSKey
        unitedKey = united
        uploadAEAD = VLESSEncryptionAEAD(context: hsPfsPublicKey,
                                         material: united)
        hsDownloadAEAD = VLESSEncryptionAEAD(
            context: Array(plainShare[0..<1120]), material: united)
        StreamRead.exactly(stream: rawInner, 32) { [weak self] ticketResult in
            guard let self else { return }
            self.work.async { self.continueTicket(ticketResult) }
        }
    }

    private func continueTicket(_ result: Result<Data?, Error>) {
        guard var download = hsDownloadAEAD else {
            finishHandshake(.failure(handshakeError("下行 AEAD 未初始化")))
            return
        }
        let ticketPlain: [UInt8]
        switch result {
        case .failure(let error):
            finishHandshake(.failure(handshakeError("读取 ticket 失败：\(error)")))
            return
        case .success(.none):
            finishHandshake(.failure(handshakeError("服务端在 ticket 处关闭了连接")))
            return
        case .success(.some(let data)):
            do {
                ticketPlain = try download.open(sealed: [UInt8](data), aad: nil)
            } catch {
                finishHandshake(.failure(handshakeError("ticket 解密失败：\(error)")))
                return
            }
        }
        hsDownloadAEAD = download
        hsTicketPlain = ticketPlain
        StreamRead.exactly(stream: rawInner, 18) { [weak self] lenResult in
            guard let self else { return }
            self.work.async { self.continuePaddingLength(lenResult) }
        }
    }

    private func continuePaddingLength(_ result: Result<Data?, Error>) {
        guard var download = hsDownloadAEAD else {
            finishHandshake(.failure(handshakeError("下行 AEAD 未初始化")))
            return
        }
        let paddingLength: Int
        switch result {
        case .failure(let error):
            finishHandshake(.failure(handshakeError("读取 padding 长度失败：\(error)")))
            return
        case .success(.none):
            finishHandshake(.failure(handshakeError("服务端在 padding 长度处关闭了连接")))
            return
        case .success(.some(let data)):
            do {
                let plain = try download.open(sealed: [UInt8](data), aad: nil)
                guard plain.count >= 2 else {
                    finishHandshake(.failure(handshakeError("padding 长度字段过短")))
                    return
                }
                paddingLength = Int(plain[0]) << 8 | Int(plain[1])
            } catch {
                finishHandshake(.failure(handshakeError("padding 长度解密失败：\(error)")))
                return
            }
        }
        downloadAEAD = download
        handshakeDone = true
        peerPadding = paddingLength > 0 ? Data(count: paddingLength) : nil
        let ticketPlain = hsTicketPlain
        if config.seconds > 0, ticketPlain.count >= 16 {
            let seconds = Int(ticketPlain[0]) << 8 | Int(ticketPlain[1])
            if seconds > 0 {
                tickets.store(pfsKey: hsSharedKey,
                              ticket: Array(ticketPlain[0..<16]),
                              seconds: seconds)
            }
        }
        if config.xorMode == 2 {
            guard let up = VLESSEncryptionCTR(keyMaterial: unitedKey, iv: hsIV),
                  ticketPlain.count >= 16,
                  let down = VLESSEncryptionCTR(
                      keyMaterial: unitedKey,
                      iv: Array(ticketPlain[0..<16]))
            else {
                finishHandshake(.failure(handshakeError("xor CTR 初始化失败")))
                return
            }
            xorStream = VLESSXorStream(
                inner: rawInner, uploadCTR: up,
                downloadCTR: down, outSkip: 0,
                inSkip: paddingLength)
        }
        finishHandshake(.success(()))
    }

    // MARK: - ProxyStream（记录层）

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            if let failure = self.failure {
                completion(failure)
                return
            }
            if self.closed {
                completion(DialerError.transport("vless encryption 流已关闭"))
                return
            }
            guard self.handshakeDone, var upload = self.uploadAEAD else {
                completion(self.handshakeError("握手未完成就发送数据"))
                return
            }
            guard !data.isEmpty else { completion(nil); return }
            var out = Data()
            var offset = data.startIndex
            do {
                while offset < data.endIndex {
                    let end = min(offset + 8192, data.endIndex)
                    let chunk = [UInt8](data[offset..<end])
                    offset = end
                    let header: [UInt8] = [23, 3, 3,
                                            UInt8((chunk.count + 16) >> 8),
                                            UInt8(truncatingIfNeeded: chunk.count + 16)]
                    let wasMax = upload.isMaxNonce
                    let sealed = try upload.seal(plaintext: chunk, aad: header)
                    var record = header
                    record += sealed
                    out.append(contentsOf: record)
                    if wasMax {
                        upload = VLESSEncryptionAEAD(context: record,
                                                     material: self.unitedKey)
                    }
                }
            } catch {
                completion(DialerError.transport("vless encryption 加密失败：\(error)"))
                return
            }
            self.uploadAEAD = upload
            self.recordStream.send(out, completion: completion)
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            if let failure = self.failure {
                completion(nil, false, failure)
                return
            }
            if self.inbound.count > self.inboundOffset {
                let chunk = self.consumeInbound(maximumLength: max(1, maximumLength))
                completion(chunk, false, nil)
                return
            }
            if self.eof {
                completion(nil, true, nil)
                return
            }
            if self.pendingReceive != nil {
                completion(nil, false, DialerError.transport("vless encryption 并发读取"))
                return
            }
            guard self.handshakeDone else {
                completion(nil, false, self.handshakeError("握手未完成就读取"))
                return
            }
            self.pendingReceive = completion
            self.pendingMaximum = max(1, maximumLength)
            self.pumpRead()
        }
    }

    private func consumeInbound(maximumLength: Int) -> Data {
        let available = inbound.count - inboundOffset
        let n = min(available, maximumLength)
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
        }
        return chunk
    }

    private func deliverPending() {
        guard let completion = pendingReceive else { return }
        if inbound.count > inboundOffset {
            let chunk = consumeInbound(maximumLength: pendingMaximum)
            pendingReceive = nil
            pendingMaximum = 0
            completion(chunk, false, nil)
        } else if let failure {
            pendingReceive = nil
            pendingMaximum = 0
            completion(nil, false, failure)
        } else if eof {
            pendingReceive = nil
            pendingMaximum = 0
            completion(nil, true, nil)
        }
    }

    private func pumpRead() {
        guard !closed, failure == nil, !reading, pendingReceive != nil else { return }
        reading = true
        if is0RTT, downloadAEAD == nil {
            readServerRandom()
            return
        }
        if let padding = peerPadding {
            peerPadding = nil
            readPeerPadding(padding)
            return
        }
        readRecord()
    }

    private func readServerRandom() {
        StreamRead.exactly(stream: recordStream, 16) { [weak self] result in
            guard let self else { return }
            self.work.async {
                self.reading = false
                switch result {
                case .failure(let error):
                    self.fail(error)
                case .success(.none):
                    self.eof = true
                    self.deliverPending()
                case .success(.some(let data)):
                    let random = [UInt8](data)
                    self.downloadAEAD = VLESSEncryptionAEAD(
                        context: random, material: self.unitedKey)
                    if let xor = self.xorStream {
                        xor.downloadCTR = VLESSEncryptionCTR(
                            keyMaterial: self.unitedKey, iv: random)
                    }
                    self.pumpRead()
                }
            }
        }
    }

    private func readPeerPadding(_ padding: Data) {
        StreamRead.exactly(stream: recordStream, padding.count) { [weak self] result in
            guard let self else { return }
            self.work.async {
                self.reading = false
                switch result {
                case .failure(let error):
                    self.fail(error)
                case .success(.none):
                    self.eof = true
                    self.deliverPending()
                case .success(.some(let data)):
                    guard var download = self.downloadAEAD else {
                        self.fail(self.handshakeError("下行 AEAD 未初始化"))
                        return
                    }
                    do {
                        _ = try download.open(sealed: [UInt8](data), aad: nil)
                        self.downloadAEAD = download
                    } catch {
                        self.fail(DialerError.transport(
                            "vless encryption 服务端 padding 解密失败：\(error)"))
                        return
                    }
                    self.pumpRead()
                }
            }
        }
    }

    private func readRecord() {
        StreamRead.exactly(stream: recordStream, 5) { [weak self] headerResult in
            guard let self else { return }
            self.work.async {
                self.reading = false
                let header: [UInt8]
                switch headerResult {
                case .failure(let error):
                    self.fail(error)
                    return
                case .success(.none):
                    self.eof = true
                    self.deliverPending()
                    return
                case .success(.some(let data)):
                    header = [UInt8](data)
                }
                let length = Int(header[3]) << 8 | Int(header[4])
                guard header[0] == 23, header[1] == 3, header[2] == 3,
                      (17...16640).contains(length) else {
                    if self.is0RTT {
                        self.tickets.expire(unitedKey: self.unitedKey)
                        self.fail(DialerError.transport(
                            "vless encryption 0-RTT 记录头非法（new handshake needed）：\(header)"))
                    } else {
                        self.fail(DialerError.transport(
                            "vless encryption 记录头非法：\(header)"))
                    }
                    return
                }
                self.reading = true
                StreamRead.exactly(stream: self.recordStream, length) { [weak self] bodyResult in
                    guard let self else { return }
                    self.work.async {
                        self.reading = false
                        let body: [UInt8]
                        switch bodyResult {
                        case .failure(let error):
                            self.fail(error)
                            return
                        case .success(.none):
                            self.fail(DialerError.transport("vless encryption 记录被截断"))
                            return
                        case .success(.some(let data)):
                            body = [UInt8](data)
                        }
                        guard var download = self.downloadAEAD else {
                            self.fail(self.handshakeError("下行 AEAD 未初始化"))
                            return
                        }
                        let wasMax = download.isMaxNonce
                        do {
                            let plain = try download.open(sealed: body, aad: header)
                            if wasMax {
                                download = VLESSEncryptionAEAD(
                                    context: header + body,
                                    material: self.unitedKey)
                            }
                            self.downloadAEAD = download
                            if self.inboundOffset == self.inbound.count {
                                self.inbound = Data(plain)
                                self.inboundOffset = 0
                            } else {
                                self.inbound.append(contentsOf: plain)
                            }
                        } catch {
                            self.fail(DialerError.transport(
                                "vless encryption 记录解密失败：\(error)"))
                            return
                        }
                        self.deliverPending()
                        if self.pendingReceive != nil || self.inbound.count > self.inboundOffset {
                            self.pumpRead()
                        }
                    }
                }
            }
        }
    }

    func finishSend() {
        recordStream.finishSend()
    }

    func cancel() {
        work.async {
            self.closed = true
            let pending = self.pendingReceive
            self.pendingReceive = nil
            self.pendingMaximum = 0
            self.rawInner.cancel()
            pending?(nil, false, DialerError.transport("vless encryption 流已关闭"))
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pendingMaximum = 0
        pending?(nil, false, error)
        lock.lock(); let handler = failureHandler; lock.unlock()
        handler?(error)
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
                     wrapStream: (@Sendable (ProxyStream,
                         @escaping @Sendable (Result<ProxyStream, Error>) -> Void) -> Void)? = nil,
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
                        // VLESS Encryption：101 之后先握手再发请求头
                        //（wrapStream 为 nil 时保持原有直发）。
                        let sendHeader: @Sendable (ProxyStream) -> Void = { stream in
                            stream.send(header) { error in
                                if let error {
                                    stream.cancel()
                                    completion(.failure(error))
                                    return
                                }
                                completion(.success(VLESSStream(inner: stream)))
                            }
                        }
                        if let wrapStream {
                            wrapStream(buffered) { wrapped in
                                switch wrapped {
                                case .failure(let e):
                                    buffered.cancel()
                                    completion(.failure(e))
                                case .success(let encrypted):
                                    sendHeader(encrypted)
                                }
                            }
                        } else {
                            sendHeader(buffered)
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
    private static let streamInitialWindow = 4 * 1024 * 1024
    private static let connInitialWindowBoost = 8 * 1024 * 1024
    private static let windowUpdateThreshold = 512 * 1024
    private static let highWatermark = 2 * 1024 * 1024
    private static let readChunkSize = 256 * 1024

    private let inner: ProxyStream
    private let queue: DispatchQueue
    private let requestLabel: String
    private let lock = NSLock()
    private var sendQueue: [(Data, (Error?) -> Void)] = []
    private var sendQueueHead = 0
    private var sendQueueOffset = 0
    private var connWindow = 65535
    private var streamWindow = 65535
    private var peerWindow = 65535
    private var maxFrame = 16384
    private var rxWindowPending = 0
    private var sendEof = false
    private var endSent = false
    private var inbound = Data()
    private var inboundOffset = 0
    private var raw = Data()
    private var rawOffset = 0
    private var pending: ((Data?, Bool, Error?) -> Void)?
    private var pendingMax = 0
    private var reading = false
    private var eof = false
    private var failed: Error?
    private var closed = false
    private var onFailureStorage: ((Error) -> Void)?

    private var inboundAvailable: Int { inbound.count - inboundOffset }
    private var rawAvailable: Int { raw.count - rawOffset }

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return onFailureStorage }
        set {
            lock.lock(); let err = failed; onFailureStorage = newValue; lock.unlock()
            if let err { newValue?(err) }
        }
    }

    private init(inner: ProxyStream, queue: DispatchQueue, requestLabel: String) {
        self.inner = inner
        self.queue = queue
        self.requestLabel = requestLabel
        inner.onFailure = { [weak self] error in self?.fail(error) }
    }

    static func open(conn: ProxyStream, path: String, host: String,
                     method: String, scheme: String = "https",
                     headers: [(String, String)],
                     stats: VLESSXHTTPStatsBox? = nil,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable
                     (Result<ProxyStream, Error>) -> Void) {
        let stream = VLESSXHTTPH2Stream(inner: conn, queue: queue,
                                        requestLabel: "\(method) \(path)")
        stats?.requestIssued()
        var initial = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        var settingsPayload = Data(capacity: 6)
        settingsPayload.append(contentsOf: [0x00, 0x04]) // SETTINGS_INITIAL_WINDOW_SIZE
        settingsPayload.append(Self.uint32(Self.streamInitialWindow))
        initial.append(Self.frame(type: 0x4, flags: 0, stream: 0, payload: settingsPayload))
        initial.append(Self.frame(type: 0x8, flags: 0, stream: 0,
                             payload: Self.uint32(Self.connInitialWindowBoost)))
        // HTTP/2 要求 header name 全小写（Go net/http 会以 PROTOCOL_ERROR
        // 拒绝大写名），配置里写成 User-Agent / X-Foo 也要先归一化。
        let fields: [(String, String)] = [
            (":method", method), (":scheme", scheme),
            (":path", path), (":authority", host),
        ] + headers.map { ($0.0.lowercased(), $0.1) }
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

    private func consumeInboundLocked(maximumLength: Int) -> Data {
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

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if inboundAvailable > 0 {
            let chunk = consumeInboundLocked(maximumLength: max(1, maximumLength))
            // 关键：上次 pump 可能因为「inbound 达到背压水位」停止读底层。
            // 消费掉一段后必须重新拉起读取，否则大传输会停在水位上收不到 EOF。
            let needResume = inboundAvailable < Self.highWatermark
            lock.unlock(); completion(chunk, false, nil)
            if needResume { pump() }
            return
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
        let q = sendQueueHead < sendQueue.count ? Array(sendQueue[sendQueueHead...]) : []
        sendQueue.removeAll(); sendQueueHead = 0; sendQueueOffset = 0; lock.unlock()
        for (_, c) in q { c(DialerError.transport("vless xhttp H2 已取消")) }
        inner.send(Self.frame(type: 0x3, flags: 0, stream: 1, payload: Self.uint32(8)), completion: { _ in })
        inner.cancel()
    }

    private func flushSend() {
        var batch = Data()
        var finishedCompletions: [(Error?) -> Void] = []
        lock.lock()
        guard failed == nil, !closed, !endSent else { lock.unlock(); return }
        while sendQueueHead < sendQueue.count {
            let allowance = min(connWindow, streamWindow)
            if allowance <= 0 { break }
            let (data, completion) = sendQueue[sendQueueHead]
            let remaining = data.count - sendQueueOffset
            let n = min(remaining, min(maxFrame, allowance))
            if n <= 0 { break }
            let start = data.startIndex + sendQueueOffset
            sendQueueOffset += n
            let itemDone = sendQueueOffset >= data.count
            let last = itemDone && (sendQueueHead + 1 == sendQueue.count) && sendEof
            connWindow -= n; streamWindow -= n
            let flags: UInt8 = last ? 0x1 : 0
            Self.appendFrameHeader(type: 0x0, flags: flags, stream: 1, length: n, to: &batch)
            batch.append(data[start..<(start + n)])
            if itemDone {
                sendQueueHead += 1
                sendQueueOffset = 0
                finishedCompletions.append(completion)
                if last { endSent = true }
            }
        }
        if sendQueueHead == sendQueue.count {
            sendQueue.removeAll(keepingCapacity: true)
            sendQueueHead = 0
            sendQueueOffset = 0
        } else if sendQueueHead >= 64 && sendQueueHead * 2 >= sendQueue.count {
            sendQueue.removeFirst(sendQueueHead)
            sendQueueHead = 0
        }
        if sendEof && sendQueueHead == sendQueue.count && !endSent {
            endSent = true
            Self.appendFrameHeader(type: 0x0, flags: 0x1, stream: 1, length: 0, to: &batch)
        }
        lock.unlock()
        guard !batch.isEmpty else { return }
        inner.send(batch) { [weak self] error in
            if let error {
                for c in finishedCompletions { c(error) }
                self?.fail(error)
                return
            }
            for c in finishedCompletions { c(nil) }
        }
    }

    private func pump() {
        lock.lock()
        guard !closed, failed == nil, !reading else { lock.unlock(); return }
        if eof {
            // 对端已经关闭：不要再 read，否则底层可能立刻重复返回 done，
            // parseFrames → pump 形成忙循环。有 pending 且无缓冲时直接 EOF。
            let p = (pending != nil && inboundAvailable == 0) ? pending : nil
            if p != nil { pending = nil }
            lock.unlock()
            p?(nil, true, nil)
            return
        }
        // 必须一直读控制帧（WINDOW_UPDATE/SETTINGS），不能只在 receive
        // 挂起时才读；否则 64KB 上传会在 65535 窗口处等不到窗口更新。
        if pending == nil && inboundAvailable >= Self.highWatermark { lock.unlock(); return }
        reading = true
        lock.unlock()
        inner.receive(maximumLength: Self.readChunkSize) { [weak self] data, done, error in
            guard let self else { return }
            self.queue.async {
                self.lock.lock(); self.reading = false
                if let error { self.lock.unlock(); self.fail(error); return }
                if let data, !data.isEmpty {
                    if self.rawOffset == self.raw.count {
                        self.raw = data
                        self.rawOffset = 0
                    } else {
                        self.raw.append(data)
                    }
                }
                if done { self.eof = true }
                self.lock.unlock()
                self.parseFrames()
            }
        }
    }

    private func parseFrames() {
        var wuBatch = Data()
        var needFlushSend = false
        var pendingToDeliver: ((Data?, Bool, Error?) -> Void)?
        var chunkToDeliver: Data?
        var deliverEOFNow = false
        var controlFramesToSend = Data()

        lock.lock()
        guard failed == nil, !closed else { lock.unlock(); return }
        while rawAvailable >= 9 {
            let base = raw.startIndex + rawOffset
            let length = Int(raw[base]) << 16
                | Int(raw[base + 1]) << 8 | Int(raw[base + 2])
            guard length <= 16 * 1024 * 1024, rawAvailable >= 9 + length else { break }
            let type = raw[base + 3]
            let flags = raw[base + 4]
            let streamID = (UInt32(raw[base + 5]) << 24
                | UInt32(raw[base + 6]) << 16
                | UInt32(raw[base + 7]) << 8
                | UInt32(raw[base + 8])) & 0x7FFF_FFFF
            let payloadStart = base + 9
            let payloadEnd = payloadStart + length
            rawOffset += 9 + length
            switch type {
            case 0x0: // DATA
                var bodyStart = payloadStart
                var bodyEnd = payloadEnd
                if flags & 0x8 != 0 {
                    guard length >= 1 else {
                        lock.unlock()
                        fail(DialerError.transport("vless xhttp H2 PADDED DATA 帧为空"))
                        return
                    }
                    let pad = Int(raw[payloadStart])
                    guard length >= 1 + pad else {
                        lock.unlock()
                        fail(DialerError.transport("vless xhttp H2 PADDED DATA 填充越界"))
                        return
                    }
                    bodyStart = payloadStart + 1
                    bodyEnd = payloadEnd - pad
                }
                if length > 0 {
                    rxWindowPending += length
                }
                if bodyEnd > bodyStart {
                    let slice = raw[bodyStart..<bodyEnd]
                    if inboundOffset == inbound.count {
                        inbound = Data(slice)
                        inboundOffset = 0
                    } else {
                        inbound.append(contentsOf: slice)
                    }
                }
                if flags & 0x1 != 0 { eof = true }
            case 0x1: // HEADERS
                let payload = Data(raw[payloadStart..<payloadEnd])
                if let status = XHTTPH2Wire.extractStatus(flags: flags, payload: payload),
                   status != "200" {
                    lock.unlock()
                    fail(DialerError.transport("vless xhttp 响应状态码非 200：\(status)"))
                    return
                }
                if flags & 0x1 != 0 { eof = true }
            case 0x4: // SETTINGS
                var i = payloadStart
                while i + 6 <= payloadEnd {
                    let id = UInt16(raw[i]) << 8 | UInt16(raw[i + 1])
                    let v = Int(UInt32(raw[i+2]) << 24 | UInt32(raw[i+3]) << 16
                        | UInt32(raw[i+4]) << 8 | UInt32(raw[i+5]))
                    if id == 4 { streamWindow += v - peerWindow; peerWindow = v; needFlushSend = true }
                    if id == 5 { maxFrame = max(16384, v) }
                    i += 6
                }
                if flags & 0x1 == 0 {
                    Self.appendFrameHeader(type: 0x4, flags: 0x1, stream: 0, length: 0, to: &controlFramesToSend)
                }
            case 0x6: // PING：必须回 ACK，否则服务端会在几秒后关闭连接
                if flags & 0x1 == 0 {
                    Self.appendFrameHeader(type: 0x6, flags: 0x1, stream: 0, length: length, to: &controlFramesToSend)
                    controlFramesToSend.append(raw[payloadStart..<payloadEnd])
                }
            case 0x8: // WINDOW_UPDATE
                if length >= 4 {
                    let inc = Int(UInt32(raw[payloadStart] & 0x7f) << 24
                        | UInt32(raw[payloadStart + 1]) << 16
                        | UInt32(raw[payloadStart + 2]) << 8
                        | UInt32(raw[payloadStart + 3]))
                    if inc > 0 {
                        if streamID == 0 { connWindow += inc; needFlushSend = true }
                        else if streamID == 1 { streamWindow += inc; needFlushSend = true }
                    }
                }
            case 0x3:
                if !(eof || closed) {
                    let code = length >= 4
                        ? (Int(raw[payloadStart]) << 24
                            | Int(raw[payloadStart + 1]) << 16
                            | Int(raw[payloadStart + 2]) << 8
                            | Int(raw[payloadStart + 3]))
                        : -1
                    let label = self.requestLabel
                    lock.unlock()
                    fail(DialerError.transport(
                        "vless xhttp H2 RST_STREAM code=\(code) on \(label)"))
                    return
                }
            case 0x7:
                lock.unlock()
                fail(DialerError.transport("vless xhttp H2 GOAWAY"))
                return
            default: break
            }
        }
        if rawOffset == raw.count {
            if !raw.isEmpty { raw = Data(); rawOffset = 0 }
        } else if rawOffset >= 65536 && rawOffset * 2 >= raw.count {
            raw.removeFirst(rawOffset)
            rawOffset = 0
        }
        if rxWindowPending >= Self.windowUpdateThreshold && !eof {
            let inc = rxWindowPending
            rxWindowPending = 0
            Self.appendWindowUpdate(stream: 0, increment: inc, to: &wuBatch)
            Self.appendWindowUpdate(stream: 1, increment: inc, to: &wuBatch)
        }
        if let p = pending {
            if inboundAvailable > 0 {
                chunkToDeliver = consumeInboundLocked(maximumLength: max(1, pendingMax))
                pendingToDeliver = p
                pending = nil
            } else if eof && rawAvailable == 0 {
                pendingToDeliver = p
                deliverEOFNow = true
                pending = nil
            }
        }
        lock.unlock()

        if !controlFramesToSend.isEmpty || !wuBatch.isEmpty {
            if controlFramesToSend.isEmpty {
                inner.send(wuBatch, completion: { _ in })
            } else if wuBatch.isEmpty {
                inner.send(controlFramesToSend, completion: { _ in })
            } else {
                controlFramesToSend.append(wuBatch)
                inner.send(controlFramesToSend, completion: { _ in })
            }
        }
        if needFlushSend { flushSend() }
        if let p = pendingToDeliver {
            if let chunk = chunkToDeliver { p(chunk, false, nil) }
            else if deliverEOFNow { p(nil, true, nil) }
        }
        pump()
    }

    private func fail(_ error: Error) {
        lock.lock()
        guard failed == nil else { lock.unlock(); return }
        failed = error; let p = pending; pending = nil; let handler = onFailureStorage
        let q = sendQueueHead < sendQueue.count ? Array(sendQueue[sendQueueHead...]) : []
        sendQueue.removeAll(); sendQueueHead = 0; sendQueueOffset = 0
        lock.unlock()
        p?(nil, false, error)
        for (_, c) in q { c(error) }
        handler?(error)
        inner.cancel()
    }

    @inline(__always)
    private static func appendFrameHeader(type: UInt8, flags: UInt8, stream: UInt32,
                                          length: Int, to out: inout Data) {
        var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            UInt8((length >> 16) & 0xff),
            UInt8((length >> 8) & 0xff),
            UInt8(length & 0xff),
            type,
            flags,
            UInt8((stream >> 24) & 0xff),
            UInt8((stream >> 16) & 0xff),
            UInt8((stream >> 8) & 0xff),
            UInt8(stream & 0xff)
        )
        withUnsafeBytes(of: &hdr) { out.append(contentsOf: $0) }
    }

    @inline(__always)
    private static func appendWindowUpdate(stream: UInt32, increment: Int, to out: inout Data) {
        appendFrameHeader(type: 0x8, flags: 0, stream: stream, length: 4, to: &out)
        let v = UInt32(increment)
        var val: (UInt8, UInt8, UInt8, UInt8) = (
            UInt8((v >> 24) & 0x7f),
            UInt8((v >> 16) & 0xff),
            UInt8((v >> 8) & 0xff),
            UInt8(v & 0xff)
        )
        withUnsafeBytes(of: &val) { out.append(contentsOf: $0) }
    }

    private static func frame(type: UInt8, flags: UInt8, stream: UInt32,
                              payload: Data) -> Data {
        var out = Data(capacity: 9 + payload.count)
        appendFrameHeader(type: type, flags: flags, stream: stream, length: payload.count, to: &out)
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
    private let openRequest: (@Sendable (String, String, [(String, String)],
                              @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
                              -> Void)
    private let stats: VLESSXHTTPStatsBox?
    private let scheme: String
    private let uploadQueue = DispatchQueue(label: "vless.xhttp.packet.upload")
    private let callbackQueue = DispatchQueue(label: "vless.xhttp.packet.callback")
    private let lock = NSLock()
    private var jobs: [(Data, (Error?) -> Void)] = []
    private var jobsHead = 0
    private var draining = false
    private var finished = false
    private var closed = false
    private var failedStorage: Error?
    private var seq = 0
    private var onFailureStorage: ((Error) -> Void)?
    private static let chunkSize = 32 * 1024

    init(download: ProxyStream, opts: VLESSDialer.XHTTPOptions,
         session: String, queue: DispatchQueue, scheme: String,
         stats: VLESSXHTTPStatsBox?,
         openRequest: @escaping @Sendable (String, String, [(String, String)],
                    @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
                    -> Void) {
        self.download = download
        self.opts = opts
        self.session = session
        self.queue = queue
        self.scheme = scheme
        self.stats = stats
        self.openRequest = openRequest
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
        let remaining = jobsHead < jobs.count ? Array(jobs[jobsHead...]) : []
        jobs.removeAll()
        jobsHead = 0
        lock.unlock()
        for (_, c) in remaining { c(DialerError.transport("vless xhttp packet-up 已取消")) }
        download.cancel()
    }

    private func drain() {
        lock.lock()
        guard !draining, jobsHead < jobs.count else { lock.unlock(); return }
        draining = true
        lock.unlock()
        uploadQueue.async { [weak self] in self?.processNext() }
    }

    private func processNext() {
        lock.lock()
        if let failedStorage {
            let remaining = jobsHead < jobs.count ? Array(jobs[jobsHead...]) : []
            jobs.removeAll(); jobsHead = 0; draining = false; lock.unlock()
            for (_, c) in remaining { c(failedStorage) }
            return
        }
        guard jobsHead < jobs.count else {
            jobs.removeAll(keepingCapacity: true); jobsHead = 0; draining = false; lock.unlock(); return
        }
        let (data, completion) = jobs[jobsHead]
        jobs[jobsHead] = (Data(), { _ in })
        jobsHead += 1
        if jobsHead == jobs.count {
            jobs.removeAll(keepingCapacity: true)
            jobsHead = 0
        } else if jobsHead >= 64 && jobsHead * 2 >= jobs.count {
            jobs.removeFirst(jobsHead)
            jobsHead = 0
        }
        lock.unlock()

        var error: Error?
        var offset = 0
        while offset < data.count {
            if isClosed || failedStorage != nil { break }
            let n = min(Self.chunkSize, data.count - offset)
            let chunk: Data
            if offset == 0 && n == data.count {
                chunk = data
            } else {
                let s = data.startIndex + offset
                chunk = Data(data[s..<(s + n)])
            }
            let seq: Int
            lock.lock(); seq = self.seq; self.seq += 1; lock.unlock()
            if let e = post(chunk: chunk, seq: seq) { error = e; break }
            offset += n
        }
        completion(error)
        if let error {
            fail(error)
            return
        }
        processNext()
    }

    private func post(chunk: Data, seq: Int) -> Error? {
        let path = VLESSDialer.xhttpSessionPath(opts.path, session: session, seq: seq)
        var headers: [(String, String)] = [
            ("user-agent", "SDP"),
            ("referer", referer),
            ("content-length", "\(chunk.count)"),
        ]
        headers = VLESSDialer.mergeXHTTPHeaders(headers, custom: opts.headers)
        let openSem = DispatchSemaphore(value: 0)
        let openedBox = VLESSResultBox<Result<ProxyStream, Error>>()
        openRequest(path, opts.method, headers) { result in
            openedBox.value = result
            openSem.signal()
        }
        guard openSem.wait(timeout: .now() + 15) == .success,
              let opened = openedBox.value else {
            return DialerError.transport("vless xhttp packet-up POST 打开超时")
        }
        let request: ProxyStream
        switch opened {
        case .failure(let error): return error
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
        // 循环排空任意非空响应体直到 EOF 或错误，避免只读 1 次时卡死 15s。
        let deadline = Date().addingTimeInterval(15)
        var drainError: Error?
        while true {
            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0 else {
                request.cancel()
                return DialerError.transport("vless xhttp packet-up POST 响应超时")
            }
            let eofSem = DispatchSemaphore(value: 0)
            let resultBox = VLESSResultBox<(Bool, Error?)>()
            request.receive(maximumLength: 65_536) { _, done, error in
                resultBox.value = (done, error)
                eofSem.signal()
            }
            guard eofSem.wait(timeout: .now() + remaining) == .success,
                  let (done, error) = resultBox.value else {
                request.cancel()
                return DialerError.transport("vless xhttp packet-up POST 响应超时")
            }
            if let error {
                drainError = error
                break
            }
            if done { break }
        }
        request.cancel()
        return drainError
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
        let remaining = jobsHead < jobs.count ? Array(jobs[jobsHead...]) : []
        jobs.removeAll()
        jobsHead = 0
        let handler = onFailureStorage
        lock.unlock()
        download.cancel()
        for (_, c) in remaining { c(error) }
        handler?(error)
    }
}

/// 已经消费过一段前缀字节的流；后续读写全部转发到 inner。
final class VLESSBufferedStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private var prefix: Data
    private var prefixOffset = 0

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
        let avail = prefix.count - prefixOffset
        if avail > 0 {
            let maxLen = max(1, maximumLength)
            let chunk: Data
            if prefixOffset == 0 && avail <= maxLen {
                chunk = prefix
                prefix = Data()
            } else {
                let n = min(maxLen, avail)
                let s = prefix.startIndex + prefixOffset
                chunk = Data(prefix[s..<(s + n)])
                prefixOffset += n
                if prefixOffset == prefix.count {
                    prefix = Data()
                    prefixOffset = 0
                }
            }
            completion(chunk, false, nil)
            return
        }
        inner.receive(maximumLength: maximumLength, completion: completion)
    }

    func finishSend() { inner.finishSend() }
    func cancel() { inner.cancel() }
}

// MARK: - XHTTP xmux：HTTP/2 多路复用连接 + 连接池
//
// Xray 的 xmux 把「每条代理会话一条 HTTP/2 连接」改成「一条 HTTP/2 连接上
// 并发多个请求」。复用语义对齐 Xray transport/internet/splithttp/mux.go：
//   - max-concurrency：单连接同时打开的请求数上限；打满后新建连接；
//   - max-connections：建连时优先把连接数铺到该值（不是硬上限，Xray 在
//     并发打满时仍会新建连接）；
//   - c-max-reuse-times：一条连接最多服务多少条代理会话，超了新建；
//   - h-max-request-times：一条连接最多发多少个 HTTP 请求，超了新建；
//   - h-max-reusable-secs：连接创建 N 秒后不再服务新会话/请求；
//   - h-keep-alive-period：空闲 N 秒发 HTTP/2 PING 保活。
// 未实现的 xhttp-opts 键在 xhttpUnsupportedReason() 里明确拒绝。

/// xhttp 用到的 HTTP/2 帧编解码（只覆盖需要的类型；HPACK 只发 literal）。
enum XHTTPH2Wire {
    static func frame(type: UInt8, flags: UInt8, stream: UInt32,
                      payload: Data) -> Data {
        var out = Data(capacity: payload.count + 9)
        let length = payload.count
        out.append(UInt8((length >> 16) & 0xff))
        out.append(UInt8((length >> 8) & 0xff))
        out.append(UInt8(length & 0xff))
        out.append(type)
        out.append(flags)
        out.append(UInt8((stream >> 24) & 0xff))
        out.append(UInt8((stream >> 16) & 0xff))
        out.append(UInt8((stream >> 8) & 0xff))
        out.append(UInt8(stream & 0xff))
        out.append(payload)
        return out
    }

    static func uint32(_ value: UInt32) -> Data {
        var out = Data(capacity: 4)
        out.append(UInt8((value >> 24) & 0xff))
        out.append(UInt8((value >> 16) & 0xff))
        out.append(UInt8((value >> 8) & 0xff))
        out.append(UInt8(value & 0xff))
        return out
    }

    /// HPACK literal（不压缩）。HTTP/2 要求头名全小写。
    static func headerBlock(_ fields: [(String, String)]) -> Data {
        var out = Data()
        for (name, value) in fields {
            out.append(0x00)
            appendString(name.lowercased(), to: &out)
            appendString(value, to: &out)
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

    /// 解析固定 9 字节帧头；返回 nil 表示数据还不够。
    static func frameHeader(_ data: Data) -> (length: Int, type: UInt8,
                                             flags: UInt8, stream: UInt32)? {
        guard data.count >= 9 else { return nil }
        let base = data.startIndex
        let length = Int(data[base]) << 16 | Int(data[base + 1]) << 8
            | Int(data[base + 2])
        let type = data[base + 3]
        let flags = data[base + 4]
        let stream = (UInt32(data[base + 5]) << 24 | UInt32(data[base + 6]) << 16
            | UInt32(data[base + 7]) << 8 | UInt32(data[base + 8])) & 0x7FFF_FFFF
        guard data.count >= 9 + length else { return nil }
        return (9 + length, type, flags, stream)
    }

    /// 从 HEADERS 帧载荷中提取 `:status`（剥离 PADDED / PRIORITY，兼容静态索引与非压缩字面量）。
    static func extractStatus(flags: UInt8, payload: Data) -> String? {
        var slice = payload
        if flags & 0x8 != 0 {
            guard !slice.isEmpty else { return nil }
            let pad = Int(slice[slice.startIndex])
            guard slice.count >= 1 + pad else { return nil }
            slice = Data(slice.dropFirst(1).dropLast(pad))
        }
        if flags & 0x20 != 0 {
            guard slice.count >= 5 else { return nil }
            slice = Data(slice.dropFirst(5))
        }
        guard !slice.isEmpty else { return nil }
        let b0 = slice[slice.startIndex]
        switch b0 {
        case 0x88: return "200"
        case 0x89: return "204"
        case 0x8a: return "206"
        case 0x8b: return "304"
        case 0x8c: return "400"
        case 0x8d: return "404"
        case 0x8e: return "500"
        case 0x48, 0x08, 0x18:
            guard slice.count >= 2 else { return nil }
            let lb = slice[slice.startIndex + 1]
            guard lb & 0x80 == 0 else { return nil }
            let len = Int(lb & 0x7f)
            guard slice.count >= 2 + len else { return nil }
            return String(data: slice[(slice.startIndex + 2)..<(slice.startIndex + 2 + len)],
                          encoding: .utf8)
        default:
            return nil
        }
    }
}

/// 一条多路复用的 HTTP/2 连接：xhttp 的三种 mode 都把请求跑到这条连接上。
final class VLESSXHTTPH2Connection: @unchecked Sendable {
    private static let streamInitialWindow = 4 * 1024 * 1024
    private static let connInitialWindowBoost = 8 * 1024 * 1024
    private static let windowUpdateThreshold = 512 * 1024
    private static let readChunkSize = 256 * 1024

    struct Options: Sendable {
        let keepAlivePeriod: Int
        let maxConcurrency: Int
    }

    final class StreamState: @unchecked Sendable {
        let sessionQueue: DispatchQueue
        let label: String
        var inbound = Data()
        var inboundOffset = 0
        var pending: ((Data?, Bool, Error?) -> Void)?
        var pendingMax = 0
        var eof = false
        var failure: Error?
        var sendWindow: Int
        var sendQueue: [(Data, (Error?) -> Void)] = []
        var sendQueueHead = 0
        var sendQueueOffset = 0
        var rxWindowPending = 0
        var sendEof = false
        var endSent = false
        var closed = false
        var onFailure: ((Error) -> Void)?

        var inboundAvailable: Int { inbound.count - inboundOffset }

        init(sessionQueue: DispatchQueue, label: String, sendWindow: Int = 65535) {
            self.sessionQueue = sessionQueue
            self.label = label
            self.sendWindow = sendWindow
        }

        func consumeInbound(maximumLength: Int) -> Data {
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
    }

    private let inner: ProxyStream
    private let queue: DispatchQueue
    private let options: Options
    private let stats: VLESSXHTTPStatsBox
    private let lock = NSLock()
    private var streams: [UInt32: StreamState] = [:]
    private var nextStreamID: UInt32 = 1
    private var raw = Data()
    private var rawOffset = 0
    private var connSendWindow = 65535
    private var connRxWindowPending = 0
    private var peerMaxFrame = 16384
    private var peerInitialWindow = 65535
    private var reading = false
    private var closed = false
    private var failed: Error?
    private var pingTimer: DispatchSourceTimer?
    private var pendingPings: [Data: Date] = [:]
    private var lastSent = Date()
    private var activeRequests = 0
    private var countedClosed = false
    private let onClosed: @Sendable () -> Void

    var isClosed: Bool { lock.lock(); defer { lock.unlock() }; return closed }
    var activeRequestCount: Int {
        lock.lock(); defer { lock.unlock() }; return activeRequests
    }

    init(inner: ProxyStream, queue: DispatchQueue, options: Options,
         stats: VLESSXHTTPStatsBox,
         onClosed: @escaping @Sendable () -> Void) {
        self.inner = inner
        self.queue = queue
        self.options = options
        self.stats = stats
        self.onClosed = onClosed
        stats.connectionCreated()
        inner.onFailure = { [weak self] error in self?.failConnection(error) }
        bootstrap()
    }

    private func bootstrap() {
        var preface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        var settingsPayload = Data(capacity: 6)
        settingsPayload.append(contentsOf: [0x00, 0x04]) // SETTINGS_INITIAL_WINDOW_SIZE
        settingsPayload.append(XHTTPH2Wire.uint32(UInt32(Self.streamInitialWindow)))
        preface.append(XHTTPH2Wire.frame(type: 0x4, flags: 0, stream: 0,
                                         payload: settingsPayload))
        preface.append(XHTTPH2Wire.frame(type: 0x8, flags: 0, stream: 0,
                                         payload: XHTTPH2Wire.uint32(UInt32(Self.connInitialWindowBoost))))
        inner.send(preface) { [weak self] error in
            guard let self else { return }
            if let error { self.failConnection(error); return }
            self.startPingTimer()
            self.pump()
        }
    }

    // MARK: 请求

    func openRequest(method: String, path: String, scheme: String, host: String,
                     headers: [(String, String)],
                     sessionQueue: DispatchQueue, label: String)
        -> VLESSXHTTPH2Request? {
        lock.lock()
        guard !closed, failed == nil else { lock.unlock(); return nil }
        if options.maxConcurrency > 0, activeRequests >= options.maxConcurrency {
            lock.unlock()
            return nil
        }
        let streamID = nextStreamID
        nextStreamID += 2
        let state = StreamState(sessionQueue: sessionQueue, label: label,
                                sendWindow: peerInitialWindow)
        streams[streamID] = state
        activeRequests += 1
        lock.unlock()
        stats.requestIssued()
        let fields: [(String, String)] = [
            (":method", method), (":scheme", scheme),
            (":path", path), (":authority", host),
        ] + headers
        let frame = XHTTPH2Wire.frame(type: 0x1, flags: 0x4, stream: streamID,
                                      payload: XHTTPH2Wire.headerBlock(fields))
        inner.send(frame) { [weak self] error in
            if let error { self?.failStream(streamID, error) }
        }
        return VLESSXHTTPH2Request(connection: self, stream: streamID,
                                   sessionQueue: sessionQueue, label: label)
    }

    func sendData(stream: UInt32, data: Data,
                  completion: @escaping (Error?) -> Void) {
        lock.lock()
        guard let state = streams[stream], !state.closed,
              state.failure == nil, !closed else {
            let error = streams[stream]?.failure ?? failed
                ?? DialerError.transport("vless xhttp H2 写侧已关闭")
            let q = streams[stream]?.sessionQueue
            lock.unlock()
            if let q { q.async { completion(error) } } else { completion(error) }
            return
        }
        let sessionQueue = state.sessionQueue
        lock.unlock()
        guard !data.isEmpty else { sessionQueue.async { completion(nil) }; return }
        lock.lock()
        if let state = streams[stream] {
            state.sendQueue.append((data, completion))
        }
        lock.unlock()
        flush(stream: stream)
    }

    func receive(stream: UInt32, maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        guard let state = streams[stream] else {
            lock.unlock()
            completion(nil, false,
                       DialerError.transport("vless xhttp H2 流不存在"))
            return
        }
        let q = state.sessionQueue
        if let error = state.failure {
            lock.unlock(); q.async { completion(nil, false, error) }; return
        }
        if state.inboundAvailable > 0 {
            let chunk = state.consumeInbound(maximumLength: max(1, maximumLength))
            lock.unlock(); q.async { completion(chunk, false, nil) }; return
        }
        if state.eof {
            lock.unlock(); q.async { completion(nil, true, nil) }; return
        }
        state.pending = completion
        state.pendingMax = maximumLength
        lock.unlock()
    }

    func finishSend(stream: UInt32) {
        lock.lock()
        if let state = streams[stream] { state.sendEof = true }
        lock.unlock()
        flush(stream: stream)
    }

    func setFailureHandler(stream: UInt32, handler: ((Error) -> Void)?) {
        lock.lock()
        let failedHere = streams[stream]?.failure
        if streams[stream] != nil { streams[stream]?.onFailure = handler }
        lock.unlock()
        if let failedHere { handler?(failedHere) }
    }

    func reset(stream: UInt32) {
        lock.lock()
        if let removed = streams.removeValue(forKey: stream) {
            activeRequests = max(0, activeRequests - 1)
            if removed.sendQueueHead < removed.sendQueue.count {
                for i in removed.sendQueueHead..<removed.sendQueue.count {
                    let c = removed.sendQueue[i].1
                    let q = removed.sessionQueue
                    q.async { c(DialerError.transport("vless xhttp H2 请求已取消")) }
                }
            }
        }
        lock.unlock()
        inner.send(XHTTPH2Wire.frame(type: 0x3, flags: 0, stream: stream,
                                     payload: XHTTPH2Wire.uint32(0x8))) { _ in }
    }

    func cancel() {
        failConnection(DialerError.transport("vless xhttp H2 连接已关闭"))
    }

    // MARK: 发送与流控

    @inline(__always)
    private static func appendFrameHeader(type: UInt8, flags: UInt8, stream: UInt32,
                                          length: Int, to out: inout Data) {
        var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            UInt8((length >> 16) & 0xff),
            UInt8((length >> 8) & 0xff),
            UInt8(length & 0xff),
            type,
            flags,
            UInt8((stream >> 24) & 0xff),
            UInt8((stream >> 16) & 0xff),
            UInt8((stream >> 8) & 0xff),
            UInt8(stream & 0xff)
        )
        withUnsafeBytes(of: &hdr) { out.append(contentsOf: $0) }
    }

    @inline(__always)
    private static func appendWindowUpdate(stream: UInt32, increment: Int, to out: inout Data) {
        appendFrameHeader(type: 0x8, flags: 0, stream: stream, length: 4, to: &out)
        let v = UInt32(increment)
        var val: (UInt8, UInt8, UInt8, UInt8) = (
            UInt8((v >> 24) & 0x7f),
            UInt8((v >> 16) & 0xff),
            UInt8((v >> 8) & 0xff),
            UInt8(v & 0xff)
        )
        withUnsafeBytes(of: &val) { out.append(contentsOf: $0) }
    }

    private func flush(stream: UInt32) {
        var batch = Data()
        var completions: [(DispatchQueue, (Error?) -> Void)] = []
        lock.lock()
        guard let state = streams[stream], !state.closed,
              state.failure == nil else { lock.unlock(); return }
        while state.sendQueueHead < state.sendQueue.count {
            let allowance = min(connSendWindow, state.sendWindow, peerMaxFrame)
            if allowance <= 0 { break }
            let (data, completion) = state.sendQueue[state.sendQueueHead]
            let remaining = data.count - state.sendQueueOffset
            let n = min(remaining, allowance)
            let start = data.startIndex + state.sendQueueOffset
            state.sendQueueOffset += n
            let itemDone = state.sendQueueOffset >= data.count
            let willEnd = itemDone && (state.sendQueueHead + 1 == state.sendQueue.count) && state.sendEof
            let flags: UInt8 = willEnd ? 0x1 : 0
            Self.appendFrameHeader(type: 0x0, flags: flags, stream: stream, length: n, to: &batch)
            batch.append(data[start..<(start + n)])
            connSendWindow -= n
            state.sendWindow -= n
            if itemDone {
                state.sendQueueHead += 1
                state.sendQueueOffset = 0
                if willEnd { state.endSent = true }
                completions.append((state.sessionQueue, completion))
            }
        }
        if state.sendQueueHead == state.sendQueue.count {
            state.sendQueue.removeAll(keepingCapacity: true)
            state.sendQueueHead = 0
            state.sendQueueOffset = 0
        } else if state.sendQueueHead >= 64 && state.sendQueueHead * 2 >= state.sendQueue.count {
            state.sendQueue.removeFirst(state.sendQueueHead)
            state.sendQueueHead = 0
        }
        if state.sendQueueHead == state.sendQueue.count && state.sendEof && !state.endSent {
            state.endSent = true
            Self.appendFrameHeader(type: 0x0, flags: 0x1, stream: stream, length: 0, to: &batch)
        }
        if !batch.isEmpty { lastSent = Date() }
        lock.unlock()
        guard !batch.isEmpty else { return }
        inner.send(batch) { [weak self] error in
            if let error {
                for (q, completion) in completions { q.async { completion(error) } }
                self?.failStream(stream, error)
                return
            }
            for (q, completion) in completions { q.async { completion(nil) } }
        }
    }

    private func flushAll() {
        lock.lock(); let ids = Array(streams.keys); lock.unlock()
        for id in ids { flush(stream: id) }
    }

    // MARK: 接收

    private func pump() {
        lock.lock()
        if reading || closed { lock.unlock(); return }
        reading = true
        lock.unlock()
        inner.receive(maximumLength: Self.readChunkSize) { [weak self] chunk, isDone, error in
            guard let self else { return }
            self.queue.async {
                self.handleRead(chunk: chunk, isDone: isDone, error: error)
            }
        }
    }

    private func handleRead(chunk: Data?, isDone: Bool, error: Error?) {
        if let error { failConnection(error); return }
        lock.lock()
        reading = false
        if let chunk, !chunk.isEmpty {
            if rawOffset == raw.count {
                raw = chunk
                rawOffset = 0
            } else {
                raw.append(chunk)
            }
        }
        lock.unlock()
        processFrames()
        if isDone { connectionEnded() } else { pump() }
    }

    private func processFrames() {
        var wuBatch = Data()
        var streamsToDeliver = Set<UInt32>()
        while true {
            lock.lock()
            let available = raw.count - rawOffset
            guard available >= 9 else {
                if rawOffset == raw.count {
                    if !raw.isEmpty { raw = Data(); rawOffset = 0 }
                } else if rawOffset >= 65536 && rawOffset * 2 >= raw.count {
                    raw.removeFirst(rawOffset)
                    rawOffset = 0
                }
                lock.unlock()
                break
            }
            let base = raw.startIndex + rawOffset
            let payloadLen = Int(raw[base]) << 16 | Int(raw[base + 1]) << 8 | Int(raw[base + 2])
            let total = 9 + payloadLen
            guard available >= total else {
                if rawOffset >= 65536 && rawOffset * 2 >= raw.count {
                    raw.removeFirst(rawOffset)
                    rawOffset = 0
                }
                lock.unlock()
                break
            }
            let type = raw[base + 3]
            let flags = raw[base + 4]
            let stream = (UInt32(raw[base + 5]) << 24 | UInt32(raw[base + 6]) << 16
                | UInt32(raw[base + 7]) << 8 | UInt32(raw[base + 8])) & 0x7FFF_FFFF
            let payloadStart = base + 9
            let payloadEnd = payloadStart + payloadLen
            rawOffset += total

            if type == 0x0 {
                // DATA 热路径：持锁内直接切片入队并合并 WINDOW_UPDATE，省掉每帧中间 Data 分配与重复加锁
                var bodyStart = payloadStart
                var bodyEnd = payloadEnd
                if flags & 0x8 != 0 {
                    guard payloadLen >= 1 else {
                        lock.unlock()
                        failConnection(DialerError.transport("vless xhttp H2 PADDED DATA 帧为空"))
                        return
                    }
                    let pad = Int(raw[payloadStart])
                    guard payloadLen >= 1 + pad else {
                        lock.unlock()
                        failConnection(DialerError.transport("vless xhttp H2 PADDED DATA 填充越界"))
                        return
                    }
                    bodyStart = payloadStart + 1
                    bodyEnd = payloadEnd - pad
                }
                if payloadLen > 0 {
                    connRxWindowPending += payloadLen
                    if connRxWindowPending >= Self.windowUpdateThreshold {
                        Self.appendWindowUpdate(stream: 0, increment: connRxWindowPending, to: &wuBatch)
                        connRxWindowPending = 0
                    }
                }
                if let state = streams[stream] {
                    if payloadLen > 0 {
                        state.rxWindowPending += payloadLen
                        if state.rxWindowPending >= Self.windowUpdateThreshold && (flags & 0x1 == 0) {
                            Self.appendWindowUpdate(stream: stream, increment: state.rxWindowPending, to: &wuBatch)
                            state.rxWindowPending = 0
                        }
                    }
                    if bodyEnd > bodyStart {
                        let slice = raw[bodyStart..<bodyEnd]
                        if state.inboundOffset == state.inbound.count {
                            state.inbound = Data(slice)
                            state.inboundOffset = 0
                        } else {
                            state.inbound.append(contentsOf: slice)
                        }
                        streamsToDeliver.insert(stream)
                    }
                    if flags & 0x1 != 0 {
                        state.eof = true
                        streamsToDeliver.insert(stream)
                    }
                }
                lock.unlock()
                continue
            }
            let payload = payloadLen > 0 ? Data(raw[payloadStart..<payloadEnd]) : Data()
            lock.unlock()
            switch type {
            case 0x1: handleHeaders(stream: stream, flags: flags, payload: payload)
            case 0x3: handleReset(stream: stream, payload: payload)
            case 0x4: handleSettings(flags: flags, payload: payload)
            case 0x6: handlePing(flags: flags, payload: payload)
            case 0x7: handleGoAway()
            case 0x8: handleWindowUpdate(stream: stream, payload: payload)
            default: break
            }
        }
        if !wuBatch.isEmpty {
            inner.send(wuBatch) { _ in }
        }
        for sid in streamsToDeliver {
            deliverData(stream: sid)
        }
    }

    private func deliverData(stream: UInt32) {
        var chunk: Data?
        var pending: ((Data?, Bool, Error?) -> Void)?
        var q: DispatchQueue?
        var done = false
        lock.lock()
        if let state = streams[stream], let p = state.pending {
            if state.inboundAvailable > 0 {
                chunk = state.consumeInbound(maximumLength: max(1, state.pendingMax))
                state.pending = nil
                pending = p
                q = state.sessionQueue
            } else if state.eof {
                state.pending = nil
                pending = p
                q = state.sessionQueue
                done = true
            }
        }
        lock.unlock()
        guard let pending, let q else { return }
        if let chunk { q.async { pending(chunk, false, nil) } }
        else { q.async { pending(nil, done, nil) } }
    }

    private func handleHeaders(stream: UInt32, flags: UInt8, payload: Data) {
        if let status = XHTTPH2Wire.extractStatus(flags: flags, payload: payload),
           status != "200" {
            failStream(stream, DialerError.transport("vless xhttp 响应状态码非 200：\(status)"))
            return
        }
        var done = false
        lock.lock()
        if let state = streams[stream], flags & 0x1 != 0 {
            state.eof = true
            done = true
        }
        lock.unlock()
        if done { deliverData(stream: stream) }
    }

    private func handleReset(stream: UInt32, payload: Data) {
        let code: Int
        if payload.count >= 4 {
            let b = payload.startIndex
            code = Int(payload[b]) << 24 | Int(payload[b + 1]) << 16
                | Int(payload[b + 2]) << 8 | Int(payload[b + 3])
        } else {
            code = -1
        }
        var error: Error?
        var pending: ((Data?, Bool, Error?) -> Void)?
        var q: DispatchQueue?
        var handler: ((Error) -> Void)?
        var completions: [(DispatchQueue, (Error?) -> Void)] = []
        lock.lock()
        if let state = streams.removeValue(forKey: stream) {
            activeRequests = max(0, activeRequests - 1)
            if !(state.eof || state.closed) {
                let failure = DialerError.transport(
                    "vless xhttp H2 RST_STREAM code=\(code) on \(state.label)")
                state.failure = failure
                error = failure
                pending = state.pending
                state.pending = nil
                q = state.sessionQueue
                handler = state.onFailure
                if state.sendQueueHead < state.sendQueue.count {
                    for i in state.sendQueueHead..<state.sendQueue.count {
                        completions.append((state.sessionQueue, state.sendQueue[i].1))
                    }
                }
                state.sendQueue.removeAll()
                state.sendQueueHead = 0
                state.sendQueueOffset = 0
            }
        }
        lock.unlock()
        if let error, let q, let pending { q.async { pending(nil, false, error) } }
        for (cq, c) in completions {
            guard let error else { continue }
            cq.async { c(error) }
        }
        if let error { handler?(error) }
    }

    private func handleSettings(flags: UInt8, payload: Data) {
        guard flags & 0x1 == 0 else { return }
        lock.lock()
        var newInitial = peerInitialWindow
        var newMaxFrame = peerMaxFrame
        lock.unlock()
        var index = payload.startIndex
        while payload.count - (index - payload.startIndex) >= 6 {
            let id = Int(payload[index]) << 8 | Int(payload[index + 1])
            let value = UInt32(payload[index + 2]) << 24
                | UInt32(payload[index + 3]) << 16
                | UInt32(payload[index + 4]) << 8
                | UInt32(payload[index + 5])
            if id == 0x4 {
                guard value <= 0x7fff_ffff else {
                    failConnection(DialerError.transport("XHTTP H2 INITIAL_WINDOW_SIZE 溢出"))
                    return
                }
                newInitial = Int(value)
            }
            if id == 0x5 {
                guard value >= 16384 && value <= 16_777_215 else {
                    failConnection(DialerError.transport("XHTTP H2 MAX_FRAME_SIZE 非法"))
                    return
                }
                newMaxFrame = Int(value)
            }
            index += 6
        }
        lock.lock()
        let delta = newInitial - peerInitialWindow
        peerInitialWindow = newInitial
        peerMaxFrame = newMaxFrame
        if delta != 0 {
            for (_, state) in streams { state.sendWindow += delta }
        }
        lock.unlock()
        inner.send(XHTTPH2Wire.frame(type: 0x4, flags: 0x1, stream: 0,
                                     payload: Data())) { _ in }
        flushAll()
    }

    private func handleWindowUpdate(stream: UInt32, payload: Data) {
        guard payload.count >= 4 else { return }
        let b = payload.startIndex
        let increment = Int(((UInt32(payload[b] & 0x7f) << 24)
            | (UInt32(payload[b + 1]) << 16)
            | (UInt32(payload[b + 2]) << 8)
            | UInt32(payload[b + 3])))
        lock.lock()
        if stream == 0 {
            connSendWindow += increment
        } else if let state = streams[stream] {
            state.sendWindow += increment
        }
        lock.unlock()
        if stream == 0 { flushAll() } else { flush(stream: stream) }
    }

    private func handlePing(flags: UInt8, payload: Data) {
        if flags & 0x1 != 0 {
            lock.lock(); pendingPings.removeValue(forKey: payload); lock.unlock()
            return
        }
        inner.send(XHTTPH2Wire.frame(type: 0x6, flags: 0x1, stream: 0,
                                     payload: payload)) { _ in }
    }

    private func handleGoAway() {
        failConnection(DialerError.transport("vless xhttp H2 GOAWAY"))
    }

    // MARK: 保活与失败

    private func startPingTimer() {
        guard options.keepAlivePeriod > 0 else { return }
        let interval = DispatchTimeInterval.seconds(max(1, options.keepAlivePeriod))
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + interval, repeating: interval)
        timer.setEventHandler { [weak self] in self?.keepAliveTick() }
        timer.resume()
        pingTimer = timer
    }

    private func keepAliveTick() {
        let now = Date()
        lock.lock()
        if closed { lock.unlock(); return }
        let timeout = Double(max(3, options.keepAlivePeriod) * 3)
        if let (_, sentAt) = pendingPings.first,
           now.timeIntervalSince(sentAt) > timeout {
            lock.unlock()
            failConnection(DialerError.transport("vless xhttp H2 PING 超时"))
            return
        }
        let idle = now.timeIntervalSince(lastSent)
        if idle >= Double(max(1, options.keepAlivePeriod)) {
            var payload = Data(count: 8)
            for i in 0..<8 { payload[i] = UInt8.random(in: 0...255) }
            pendingPings[payload] = now
            lock.unlock()
            inner.send(XHTTPH2Wire.frame(type: 0x6, flags: 0, stream: 0,
                                         payload: payload)) { _ in }
        } else {
            lock.unlock()
        }
    }

    private func connectionEnded() {
        failConnection(DialerError.transport("vless xhttp H2 连接已结束"))
    }

    private func failStream(_ stream: UInt32, _ error: Error) {
        var pending: ((Data?, Bool, Error?) -> Void)?
        var q: DispatchQueue?
        var handler: ((Error) -> Void)?
        var completions: [(DispatchQueue, (Error?) -> Void)] = []
        lock.lock()
        if let state = streams[stream], state.failure == nil {
            state.failure = error
            pending = state.pending
            state.pending = nil
            q = state.sessionQueue
            handler = state.onFailure
            if state.sendQueueHead < state.sendQueue.count {
                for i in state.sendQueueHead..<state.sendQueue.count {
                    completions.append((state.sessionQueue, state.sendQueue[i].1))
                }
            }
            state.sendQueue.removeAll()
            state.sendQueueHead = 0
            state.sendQueueOffset = 0
        }
        lock.unlock()
        if let q, let pending { q.async { pending(nil, false, error) } }
        for (cq, c) in completions { cq.async { c(error) } }
        handler?(error)
    }

    func failConnection(_ error: Error) {
        lock.lock()
        guard !closed else { lock.unlock(); return }
        closed = true
        failed = error
        let states = streams
        streams.removeAll()
        activeRequests = 0
        pingTimer?.cancel()
        pingTimer = nil
        let shouldCount = !countedClosed
        countedClosed = true
        lock.unlock()
        inner.cancel()
        if shouldCount { stats.connectionClosed() }
        for (_, state) in states {
            if let pending = state.pending {
                let q = state.sessionQueue
                q.async { pending(nil, false, error) }
            }
            if state.sendQueueHead < state.sendQueue.count {
                for i in state.sendQueueHead..<state.sendQueue.count {
                    let completion = state.sendQueue[i].1
                    let q = state.sessionQueue
                    q.async { completion(error) }
                }
            }
            state.onFailure?(error)
        }
        onClosed()
    }
}

/// 多路复用连接上的单个 xhttp 请求（对上层仍是一条字节流）。
final class VLESSXHTTPH2Request: ProxyStream, @unchecked Sendable {
    private let connection: VLESSXHTTPH2Connection
    private let stream: UInt32
    private let sessionQueue: DispatchQueue
    let label: String
    private let lock = NSLock()
    private var failedStorage: Error?
    private var onFailureStorage: ((Error) -> Void)?
    private var cancelled = false

    init(connection: VLESSXHTTPH2Connection, stream: UInt32,
         sessionQueue: DispatchQueue, label: String) {
        self.connection = connection
        self.stream = stream
        self.sessionQueue = sessionQueue
        self.label = label
    }

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return onFailureStorage }
        set {
            lock.lock()
            let failed = failedStorage
            onFailureStorage = newValue
            lock.unlock()
            connection.setFailureHandler(stream: stream, handler: newValue)
            if let failed { newValue?(failed) }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        let failed = failedStorage
        let isCancelled = cancelled
        lock.unlock()
        if let failed { completion(failed); return }
        if isCancelled {
            completion(DialerError.transport("vless xhttp H2 请求已取消"))
            return
        }
        connection.sendData(stream: stream, data: data) { [weak self] error in
            if let error { self?.markFailed(error) }
            completion(error)
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        let failed = failedStorage
        let isCancelled = cancelled
        lock.unlock()
        if let failed { completion(nil, false, failed); return }
        if isCancelled { completion(nil, true, nil); return }
        connection.receive(stream: stream, maximumLength: maximumLength) {
            [weak self] chunk, done, error in
            if let error { self?.markFailed(error) }
            completion(chunk, done, error)
        }
    }

    func finishSend() { connection.finishSend(stream: stream) }

    func cancel() {
        lock.lock()
        if cancelled { lock.unlock(); return }
        cancelled = true
        lock.unlock()
        connection.reset(stream: stream)
    }

    private func markFailed(_ error: Error) {
        lock.lock()
        if failedStorage == nil { failedStorage = error }
        let handler = onFailureStorage
        lock.unlock()
        handler?(error)
    }
}

/// xhttp 连接池（xmux）。连接由 factory 按需创建，语义见文件头注释。
final class VLESSXHTTPPool: @unchecked Sendable {
    struct Settings: Sendable {
        let maxConcurrency: Int
        let maxConnections: Int
        let cMaxReuseTimes: Int
        let hMaxRequestTimes: Int
        let hMaxReusableSecs: Int
        let keepAlivePeriod: Int
    }

    final class Entry: @unchecked Sendable {
        let connection: VLESSXHTTPH2Connection
        var sessions = 0
        var requests = 0
        let createdAt = Date()
        var closed = false
        init(connection: VLESSXHTTPH2Connection) {
            self.connection = connection
        }
    }

    final class SessionLease: @unchecked Sendable {
        let entry: Entry
        init(entry: Entry) { self.entry = entry }
    }

    private let settings: Settings
    private let stats: VLESSXHTTPStatsBox
    private let queueLabel: String
    private let factory: @Sendable (DispatchQueue, @escaping @Sendable
        (Result<ProxyStream, Error>) -> Void) -> Void
    private let lock = NSLock()
    private var entries: [Entry] = []
    private var pendingCreates = 0
    private var nextEntryID = 0
    /// 有连接正在异步创建时的等待者：创建完成后重试选择（Xray 在锁内
    /// 同步建连，这里必须显式排队，否则并发首连会一人建一条）。
    private var waiters: [@Sendable (Error?) -> Void] = []

    func closeAll() {
        lock.lock()
        let snapshot = entries
        entries.removeAll()
        let waiting = waiters
        waiters.removeAll()
        lock.unlock()
        let err = DialerError.transport("network reset")
        for w in waiting { w(err) }
        for entry in snapshot {
            entry.closed = true
            entry.connection.cancel()
        }
    }

    init(settings: Settings, stats: VLESSXHTTPStatsBox, queueLabel: String,
         factory: @escaping @Sendable (DispatchQueue, @escaping @Sendable
            (Result<ProxyStream, Error>) -> Void) -> Void) {
        self.settings = settings
        self.stats = stats
        self.queueLabel = queueLabel
        self.factory = factory
    }

    // MARK: 会话

    /// 取一条会话可用的连接。maxConnections 的语义与 Xray 一致：连接数还没
    /// 铺到该值就优先新建；铺满后按会话复用上限/concurrency 选择。
    func beginSession(completion: @escaping @Sendable
                      (Result<SessionLease, Error>) -> Void) {
        lock.lock()
        let victims = reapLocked()
        let now = Date()
        let fillPool = settings.maxConnections > 0
            && entries.count + pendingCreates < settings.maxConnections
        if !fillPool,
           let entry = entries.first(where: { canServeSession($0, now: now) }) {
            entry.sessions += 1
            if entry.sessions > 1 { stats.connectionReused() }
            lock.unlock()
            cancelOutside(victims)
            completion(.success(SessionLease(entry: entry)))
            return
        }
        if pendingCreates > 0 {
            waiters.append { [weak self] error in
                if let error {
                    completion(.failure(error))
                } else {
                    self?.beginSession(completion: completion)
                }
            }
            lock.unlock()
            cancelOutside(victims)
            return
        }
        pendingCreates += 1
        lock.unlock()
        cancelOutside(victims)
        createEntry { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.lock.lock()
                self.pendingCreates -= 1
                let pending = self.waiters
                self.waiters.removeAll()
                self.lock.unlock()
                completion(.failure(error))
                for waiter in pending { waiter(error) }
            case .success(let entry):
                self.lock.lock()
                self.pendingCreates -= 1
                self.entries.append(entry)
                entry.sessions += 1
                let pending = self.waiters
                self.waiters.removeAll()
                self.lock.unlock()
                completion(.success(SessionLease(entry: entry)))
                for waiter in pending { waiter(nil) }
            }
        }
    }

    // MARK: 请求

    func openRequest(preferred: Entry?, method: String, path: String,
                     scheme: String, host: String,
                     headers: [(String, String)], sessionQueue: DispatchQueue,
                     label: String,
                     completion: @escaping @Sendable
                     (Result<ProxyStream, Error>) -> Void) {
        openRequestAttempt(preferred: preferred, method: method, path: path,
                          scheme: scheme, host: host, headers: headers,
                          sessionQueue: sessionQueue, label: label,
                          attempt: 0, completion: completion)
    }

    private func openRequestAttempt(preferred: Entry?, method: String,
                                    path: String, scheme: String, host: String,
                                    headers: [(String, String)],
                                    sessionQueue: DispatchQueue, label: String,
                                    attempt: Int,
                                    completion: @escaping @Sendable
                                    (Result<ProxyStream, Error>) -> Void) {
        guard attempt < 200 else {
            completion(.failure(DialerError.transport(
                "vless xhttp xmux 等待连接容量超时（\(label)）")))
            return
        }
        lock.lock()
        let victims = reapLocked()
        let now = Date()
        var selected: Entry?
        if let preferred, canServeRequest(preferred, now: now) {
            selected = preferred
        } else {
            selected = entries.first(where: { canServeRequest($0, now: now) })
        }
        if let entry = selected {
            lock.unlock()
            cancelOutside(victims)
            if let request = entry.connection.openRequest(
                method: method, path: path, scheme: scheme, host: host,
                headers: headers, sessionQueue: sessionQueue, label: label) {
                lock.lock()
                entry.requests += 1
                lock.unlock()
                completion(.success(request))
                return
            }
            // 并发窗口在 check 和 open 之间被别的请求占满：重新选择/新建。
            openRequestAttempt(preferred: nil, method: method, path: path,
                              scheme: scheme, host: host, headers: headers,
                              sessionQueue: sessionQueue, label: label,
                              attempt: attempt + 1, completion: completion)
            return
        }
        if pendingCreates > 0 {
            waiters.append { [weak self] error in
                if let error {
                    completion(.failure(error))
                    return
                }
                self?.openRequestAttempt(preferred: nil, method: method,
                                         path: path, scheme: scheme, host: host,
                                         headers: headers,
                                         sessionQueue: sessionQueue, label: label,
                                         attempt: attempt + 1,
                                         completion: completion)
            }
            lock.unlock()
            cancelOutside(victims)
            return
        }
        pendingCreates += 1
        lock.unlock()
        cancelOutside(victims)
        createEntry { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                self.lock.lock()
                self.pendingCreates -= 1
                let pending = self.waiters
                self.waiters.removeAll()
                self.lock.unlock()
                completion(.failure(error))
                for waiter in pending { waiter(error) }
            case .success(let entry):
                self.lock.lock()
                self.pendingCreates -= 1
                self.entries.append(entry)
                let pending = self.waiters
                self.waiters.removeAll()
                self.lock.unlock()
                for waiter in pending { waiter(nil) }
                self.openRequestAttempt(preferred: entry, method: method,
                                        path: path, scheme: scheme, host: host,
                                        headers: headers,
                                        sessionQueue: sessionQueue, label: label,
                                        attempt: attempt + 1,
                                        completion: completion)
            }
        }
    }

    // MARK: 内部

    private func createEntry(completion: @escaping @Sendable
                             (Result<Entry, Error>) -> Void) {
        lock.lock()
        let id = nextEntryID
        nextEntryID += 1
        lock.unlock()
        let connQueue = DispatchQueue(label: "\(queueLabel).conn.\(id)")
        let holder = EntryHolder()
        factory(connQueue) { [weak self, holder] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                let connection = VLESSXHTTPH2Connection(
                    inner: base, queue: connQueue,
                    options: .init(
                        keepAlivePeriod: self.settings.keepAlivePeriod,
                        maxConcurrency: self.settings.maxConcurrency),
                    stats: self.stats,
                    onClosed: { [weak self, holder] in
                        guard let self, let entry = holder.entry else { return }
                        holder.entry = nil
                        self.connectionClosed(entry: entry)
                    })
                let entry = Entry(connection: connection)
                holder.entry = entry
                completion(.success(entry))
            }
        }
    }

    private final class EntryHolder: @unchecked Sendable {
        weak var entry: Entry?
    }

    private func connectionClosed(entry: Entry) {
        lock.lock()
        entry.closed = true
        entries.removeAll { $0 === entry }
        lock.unlock()
    }

    private func canServeSession(_ entry: Entry, now: Date) -> Bool {
        guard !entry.closed, !entry.connection.isClosed else { return false }
        if settings.cMaxReuseTimes > 0 && entry.sessions >= settings.cMaxReuseTimes {
            return false
        }
        if settings.hMaxReusableSecs > 0,
           now.timeIntervalSince(entry.createdAt) >= Double(settings.hMaxReusableSecs) {
            return false
        }
        if settings.hMaxRequestTimes > 0 && entry.requests >= settings.hMaxRequestTimes {
            return false
        }
        if settings.maxConcurrency > 0,
           entry.connection.activeRequestCount >= settings.maxConcurrency {
            return false
        }
        return true
    }

    private func canServeRequest(_ entry: Entry, now: Date) -> Bool {
        guard !entry.closed, !entry.connection.isClosed else { return false }
        if settings.hMaxRequestTimes > 0 && entry.requests >= settings.hMaxRequestTimes {
            return false
        }
        if settings.hMaxReusableSecs > 0,
           now.timeIntervalSince(entry.createdAt) >= Double(settings.hMaxReusableSecs) {
            return false
        }
        if settings.maxConcurrency > 0,
           entry.connection.activeRequestCount >= settings.maxConcurrency {
            return false
        }
        return true
    }

    /// 必须在持锁时调用；返回回收站里待关闭的连接，由调用方解锁后 cancel。
    private func reapLocked() -> [Entry] {
        entries.removeAll { $0.closed }
        var victims: [Entry] = []
        let now = Date()
        for entry in entries {
            if entry.closed { continue }
            if entry.connection.isClosed {
                entry.closed = true
                continue
            }
            guard entry.connection.activeRequestCount == 0 else { continue }
            // 刚创建/刚租给会话、还没发过任何请求的连接不能回收：那是
            // 本会话正要用的连接（stream-one 的 lease 与 request 是两步）。
            guard entry.requests > 0 else { continue }
            let reusableForSession = canServeSession(entry, now: now)
            let reusableForRequest = canServeRequest(entry, now: now)
            if !reusableForSession || !reusableForRequest
                || (settings.maxConnections > 0
                    && entries.count > settings.maxConnections
                    && entry.sessions == 0 && entry.requests == 0) {
                entry.closed = true
                victims.append(entry)
            }
        }
        entries.removeAll { $0.closed }
        return victims
    }

    private func cancelOutside(_ entries: [Entry]) {
        for entry in entries { entry.connection.cancel() }
    }
}

/// `client-fingerprint: chrome` 用：把自建引擎的 `RealityTLSStream` 适配成
/// `ProxyStream`。
///
/// 与 `RealityVision.swift` 里的 `RealityTLSProxyStream` 语义一致，这里内联是
/// 为了让只编译 VLESSDialer.swift 的自检探针（mkcp/mekya/grpc/ws-headers…）
/// 不必额外拉 `RealityVision.swift`；生产 target 里两者并存没有行为差异。
final class VLESSChromeTLSStream: ProxyStream, @unchecked Sendable {
    private let stream: RealityTLSStream
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard onFailure != nil else { return }
            stream.failureHandler = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.onFailure?(error) }
            }
        }
    }

    init(stream: RealityTLSStream, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        stream.sendBytes(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        stream.receiveMaximumLength(UInt(maximumLength)) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() { stream.finishSend() }
    func cancel() { stream.cancel() }
}
