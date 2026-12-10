import CommonCrypto
import CryptoKit
import FlameShared
import Foundation
import Network

/// VMess 客户端（AEAD 请求头，TCP，无 mux）。
///
/// 请求头（AEAD，alterId = 0）：
///
///     authID(16) | AEAD(头长度)(18) | connectionNonce(8) | AEAD(头)(N+16)
///
/// 头明文：`version | requestNonce(16) | requestKey(16) | responseV |
///          option | paddingLen<<4|security | 0 | cmd | port(2) | atyp | addr |
///          padding | fnv1a32`
///
/// 数据（security ≠ none）：`u16 明文长度+16 | AEAD(明文)`，
/// 长度字段不用 chunk masking（option 只声明 ChunkStream），记录 nonce 是
/// `[u16 计数器][nonce[2..12]]`。
///
/// alterId > 0 走旧认证头（没有 AEAD 头，也没有 AEAD 长度记录）：
///
///     authID(16) = HMAC-MD5(alterKey, timestamp BE64)
///     AES-128-CFB(cmdKey, IV=MD5(timestamp BE64 ×4))(请求头明文)
///
/// 请求头明文与 AEAD 版相同；数据层仍按 `cipher` 选择（auto→aes-128-gcm），
/// 与 sing-vmess 的 legacy 客户端一致。响应方向是 4 字节旧响应头
/// （AES-128-CFB，key/IV = MD5(requestKey/requestNonce)），之后才是数据，
/// 且数据密钥也改用 MD5 派生（AEAD 版是 SHA256 前 16 字节）。
///
/// 传输层：
///   - `tcp` / `ws` / `grpc` / `h2` 复用 `TransportLayer`；h2/grpc 的 ALPN 固定 h2。
///   - `http` 是 Xray/V2Ray 的 HTTP transport（HTTP/2 PUT，自定义 method/path/headers）。
///   - `v2ray-http-upgrade` 是 ws 的 HTTP Upgrade 变体，升级后直接搬字节。
///   - ws early data：把头 N 字节以 base64url 放进握手请求，剩余字节升级后发送。
/// 未实现的子变体（如 HTTP 传输的自定义 headers 数组）会明确报错/记录，不静默降级。
///
/// UDP（见 `VMessUDPTransport.swift` 与本文件的 VM-2 transport）：
///   - 默认走 CommandUDP（cmd=0x02）：请求头里带目标，每条数据报一条 chunk 记录，
///     与 mihomo 不开 `xudp` 时的行为一致；
///   - `xudp: true`（或 `packet-encoding: xudp`）走 CommandMux（cmd=0x03）上的
///     mux.cool XUDP 关联（xudp 优先于 packet-addr，与 mihomo 一致）；
///   - `packet-addr` / `packet-encoding: packetaddr` 走本文件的
///     VMessPacketAddrTransport（magic 目标 + 每包地址前缀）。
///
/// VM-1：`mux: true` 时 TCP 走 mux.cool 连接池（CommandMux 物理连接 +
/// VLESSMuxSession 帧流，见 vmessMuxPool）；UDP 在 xudp 时挂同一池。
///
/// VM-2 数据层（option 位驱动，见 declaredOption 与 VMessStream）：
///   - AEAD cipher 恒声明 ChunkMasking；global-padding /
///     authenticated-length 按节点配置声明并在 TCP/mux/XUDP 与
///     CommandUDP（framed transport）上完整编解码；
///   - `cipher: aes-128-cfb` 旧数据层已实现：security 字节 1、
///     CFB 流（SSRCFB = Go CFB128）+ len||fnv1a||明文 chunk；
///     与 alterId>0 的组合明确拒绝（见 vm2ComboError）。
final class VMessDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["vmess"] }

    /// VMess 请求头里的 command 字节（与 sing-vmess `protocol.go` 一致）。
    static let commandTCP: UInt8 = 0x01
    static let commandUDP: UInt8 = 0x02
    /// mux.cool：UDP 目标在第一条 New 帧里，请求头不带地址。
    static let commandMux: UInt8 = 0x03

    /// 当前 VMess 实现没有接的 TLS/transport 修饰器。
    /// 这些字段一旦存在，节点就不是普通 VMess；忽略它们会静默走错握手，
    /// 所以 supports()/init 必须明确拒绝。`reality-opts` / `shadow-tls-opts` /
    /// `restls-opts` / `tlsmirror-opts` / `jls-opts` 已接线（见 `realityConfig` /
    /// `shadowTLSError` / `restlsError` / `tlsMirrorError` / `jlsError`）。
    static func unsupportedModifier(config: [String: String],
                                    maps: [String: [String: String]]) -> String? {
        // 平铺的 `jls` 没有语义（mihomo 的字段是 `jls-opts`），按未支持修饰器
        // 拒绝，与 VLESS/Trojan 同一套文案。
        let flatKeys = ["jls", "ech"]
        for key in flatKeys where config.bool(key) { return key }
        // `mux`（mux.cool over VMess，VM-1）已在 VMessDialer 内实现
        // （见 muxConfig / vmessMuxPool），不再拒绝。
        if UnsupportedSmux.isEnabled(maps: maps) { return "smux" }
        return nil
    }

    /// REALITY 客户端配置（与 VLESS/Trojan 同一套字段语义）。
    ///
    /// `server-name` 优先取 reality-opts 内的 `server-name`/`serverName`（Xray
    /// JSON 形态），其次节点 `sni`/`servername`（mihomo 形态）。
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

    struct RealityConfig {
        let publicKey: Data
        let shortId: Data
        let serverName: String
    }

    /// ShadowTLS v3 的组合校验；返回错误说明，nil 表示可用。
    ///
    /// VMess 的 `tls` 可选，mihomo 只在 `tls: true` 分支里用 ShadowTLS 取代
    /// TLS，所以配了 shadow-tls-opts 但没有 tls: true 必须拒绝（否则节点实际
    /// 是明文 VMess，shadow-tls 会被静默忽略）。同时与 REALITY / 通用 TLS
    /// 修饰器 / gRPC 连接池互斥。
    static func shadowTLSError(config: [String: String],
                               maps: [String: [String: String]],
                               reality: RealityConfig?) -> String? {
        let parsed = ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "")
        if let error = parsed.error {
            return "shadow-tls-opts 配置无效：\(error)"
        }
        guard parsed.options != nil else { return nil }
        if !config.bool("tls") {
            return "shadow-tls-opts 需要 tls: true（ShadowTLS 取代节点的 TLS 层）"
        }
        if reality != nil {
            return "ShadowTLS 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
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
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            return "ShadowTLS + gRPC 连接池未实现"
        }
        return nil
    }

    /// Restls 的组合校验；返回错误说明，nil 表示可用。
    ///
    /// Restls 与 ShadowTLS 一样**取代**节点的 TLS 层：mihomo 的 vmess outbound
    /// 里 `securityMode != "" && !option.TLS` 直接报 "Restls requires TLS"，
    /// 所以必须 `tls: true`。互斥关系也照 mihomo：ShadowTLS / REALITY /
    /// mTLS·ECH·pinning 都是另一套外层 TLS 安全模式（mihomo 的
    /// "security modes are mutually exclusive"）。mKCP 与 Mekya 的传输层
    /// 各自带 TLS 语义（mKCP 可选 TLS-over-KCP、Mekya 用 URLSession），
    /// 没有接 Restls；gRPC 连接池的底层连接由池统一构造，也没有接入。
    /// 这些组合全部明确拒绝，不静默降级成普通 TLS。
    static func restlsError(config: [String: String],
                            maps: [String: [String: String]],
                            reality: RealityConfig?) -> String? {
        let parsed = RestlsClientOptions.parse(config: config, maps: maps)
        if let error = parsed.error { return "restls-opts 配置无效：\(error)" }
        guard parsed.options != nil else { return nil }
        if !config.bool("tls") {
            return "restls-opts 需要 tls: true（Restls 取代节点的 TLS 层）"
        }
        if reality != nil || config.bool("reality") || maps["reality-opts"] != nil {
            return "Restls 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
        }
        if ShadowTLSClientOptions.parse(config: config, maps: maps,
                                        server: config["server"] ?? "").options != nil {
            return "ShadowTLS 与 Restls 互斥（两者都取代 TLS 外层）"
        }
        let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                maps: maps)
        if tls.needsBoringTLS {
            return "Restls 不能与 mTLS/ECH/pinning/name-cert-verify 叠加"
        }
        let network = (config["network"] ?? "tcp").lowercased()
        if MKCP.isKCPNetwork(network) {
            return "Restls 与 mKCP 组合未实现（mKCP 的传输层不走本仓库的 TLS 栈）"
        }
        if Mekya.isMekyaNetwork(network) {
            return "Restls 与 Mekya 组合未实现（Mekya 用 URLSession 自带 TLS）"
        }
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            return "Restls + gRPC 连接池未实现（池的底层连接没有接入 Restls）"
        }
        // Restls 的 ClientHello 是 Chrome 形态（与 REALITY / ShadowTLS 共用
        // RealityTLS 的 plain 模式）；mihomo 会把 client-fingerprint 当作
        // uTLS ClientHello ID，这里只有 chrome 与实现一致。
        if let fingerprint = config["client-fingerprint"],
           !fingerprint.trimmingCharacters(in: .whitespaces).isEmpty,
           ClientFingerprint.normalize(fingerprint) == nil {
            return "Restls 的 client-fingerprint=\(fingerprint) 未实现"
        }
        return nil
    }

    /// TLSMirror（`tlsmirror-opts`）的组合校验；返回错误说明，nil 表示可用。
    ///
    /// TLSMirror 与 ShadowTLS / Restls 一样**取代**节点的 TLS 层：mihomo 只在
    /// `tls: true` 的分支里走 tlsmirror，所以必须 `tls: true`。REALITY /
    /// ShadowTLS / Restls / JLS 都是另一种外层 TLS 安全模式（mihomo 服务端的
    /// "security modes are mutually exclusive"），这里互斥。mKCP 与 Mekya 的
    /// 传输层各自带 TLS/可靠层语义、不走本仓库的 TLS 栈；gRPC 连接池的底层
    /// 连接由池统一构造，也没有接 tlsmirror——这些组合明确拒绝，不静默降级。
    ///
    /// 与 Restls 不同，TLSMirror 的载体 TLS 用 BoringTLS（README/CLAUDE 的
    /// 通用 TLS 修饰器路径），因此 mTLS/ECH/pinning/name-cert-verify 可以和
    /// tlsmirror 叠加（mihomo 的 tlsmirror 载体同样复用这些配置）。
    static func tlsMirrorError(config: [String: String],
                               maps: [String: [String: String]],
                               reality: RealityConfig?) -> String? {
        let parsed = TLSMirrorClientOptions.parse(config: config, maps: maps)
        if let error = parsed.error { return "tlsmirror-opts 配置无效：\(error)" }
        guard parsed.options != nil else { return nil }
        if !config.bool("tls") {
            return "tlsmirror-opts 需要 tls: true（TLSMirror 取代节点的 TLS 层）"
        }
        if reality != nil || config.bool("reality") || maps["reality-opts"] != nil {
            return "TLSMirror 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
        }
        if ShadowTLSClientOptions.parse(config: config, maps: maps,
                                        server: config["server"] ?? "").options != nil {
            return "TLSMirror 与 ShadowTLS 互斥（两者都是外层 TLS 安全模式）"
        }
        if RestlsClientOptions.parse(config: config, maps: maps).options != nil {
            return "TLSMirror 与 Restls 互斥（两者都是外层 TLS 安全模式）"
        }
        if let jls = maps["jls-opts"], !jls.isEmpty {
            return "TLSMirror 与 JLS 互斥（两者都是外层 TLS 安全模式）"
        }
        let network = (config["network"] ?? "tcp").lowercased()
        if MKCP.isKCPNetwork(network) {
            return "TLSMirror 与 mKCP 组合未实现（mKCP 的传输层不走本仓库的 TLS 栈）"
        }
        if Mekya.isMekyaNetwork(network) {
            return "TLSMirror 与 Mekya 组合未实现（Mekya 用 URLSession 自带 TLS）"
        }
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            return "TLSMirror + gRPC 连接池未实现（池的底层连接没有接入 TLSMirror）"
        }
        // 载体的 TLS 指纹是 BoringSSL 形态；mihomo 的 client-fingerprint 是
        // uTLS ClientHello ID，两者不能假装等价。
        if let fingerprint = config["client-fingerprint"],
           !fingerprint.trimmingCharacters(in: .whitespaces).isEmpty {
            return "TLSMirror 的 client-fingerprint 未实现（载体是 BoringSSL，不是 uTLS）"
        }
        return nil
    }

    /// JLS（`jls-opts`）的组合校验；返回错误说明，nil 表示可用。
    ///
    /// 与 VLESS/Trojan 的 JLS 接线同一语义：JLS 接管节点的 TLS 外层（必须
    /// `tls: true`），之后 ws/grpc/h2/http/httpupgrade 照常封装（它们只认
    /// 字节流）。明确拒绝（依据见 `ne/Proxy/Core/JLS.swift` 顶部与
    /// mihomo v1.19.34）：
    ///   - 与 ShadowTLS / Restls / TLSMirror / REALITY 叠加：mihomo 客户端
    ///     `adapter/outbound/vmess.go` 把 ShadowTLS/Restls/JLS/REALITY/TLSMirror
    ///     放进同一个 `securityModes` 列表，长度 > 1 直接报
    ///     "security modes are mutually exclusive"；五者都取代外层 TLS。
    ///   - mTLS/ECH/pinning/name-cert-verify：这些是 BoringTLS 的自定义
    ///     ClientHello，JLS 的 TLS 1.3 由自写 plain 引擎完成；ECH 还会被
    ///     jls-tls 直接拒绝（"tls: jls cannot be used with encrypted client hello"）。
    ///   - mKCP / Mekya：mihomo 客户端对 `network: mkcp|kcp` 与这些安全模式
    ///     组合直接报 "<mode> only supports TCP transports"；服务端同样把 JLS
    ///     标成 tcpOnlySecurityMode（mkcp-config 与它组合直接拒绝）。Mekya 的
    ///     传输层自带 HTTPS 会话（URLSession/HTTP2），也没有 JLS 位置。
    ///   - gRPC 连接池：池的建连工厂走 ProxyTransport，JLS 是另一条 TLS 路径。
    static func jlsError(config: [String: String],
                         maps: [String: [String: String]],
                         reality: RealityConfig?) -> String? {
        let parsed = JLSClientOptions.parse(config: config, maps: maps)
        if let error = parsed.error { return "jls-opts 配置无效：\(error)" }
        guard parsed.options != nil else { return nil }
        if !config.bool("tls") {
            return "jls-opts 需要 tls: true（JLS 取代节点的 TLS 层）"
        }
        if ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: config["server"] ?? "").options != nil {
            return "JLS 与 ShadowTLS 互斥（两者都取代 TLS 外层）"
        }
        if RestlsClientOptions.parse(config: config, maps: maps).options != nil {
            return "JLS 与 Restls 互斥（两者都取代 TLS 外层）"
        }
        if TLSMirrorClientOptions.parse(config: config, maps: maps).options != nil {
            return "JLS 与 TLSMirror 互斥（两者都是外层 TLS 安全模式）"
        }
        if reality != nil || config.bool("reality") || maps["reality-opts"] != nil {
            return "JLS 与 REALITY 互斥（两者都是外层 TLS 安全模式）"
        }
        let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                maps: maps)
        if tls.needsBoringTLS {
            return "JLS 不能与 mTLS/ECH/pinning/name-cert-verify 叠加（JLS 的"
                + " TLS 1.3 由自写 plain 引擎完成，且 ECH 与 JLS 不兼容）"
        }
        let network = (config["network"] ?? "tcp").lowercased()
        if MKCP.isKCPNetwork(network) {
            return "JLS 与 mKCP 互斥（mihomo：JLS only supports TCP transports）"
        }
        if Mekya.isMekyaNetwork(network) {
            return "JLS 与 Mekya 互斥（JLS 只支持 TCP 传输；Mekya 自带 HTTPS 会话）"
        }
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            return "JLS + gRPC 连接池未实现（池的建连工厂走 ProxyTransport，"
                + "JLS 是另一条 TLS 路径）"
        }
        return nil
    }

    /// REALITY 配置里的 base64url 编码（标准库 base64 的 URL 变体、无填充）。
    static func base64URLDecode(_ text: String) -> [UInt8]? {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        s = s.replacingOccurrences(of: "-", with: "+")
             .replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        guard let data = Data(base64Encoded: s) else { return nil }
        return [UInt8](data)
    }

    /// REALITY short-id 的十六进制（0~8 字节）。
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

    /// UDP 变体选择（VM-2 packet-addr 已接线，不再拒绝）。
    ///
    /// - xudp 优先：同时写了 xudp 与 packetaddr 时按 xudp 走（mihomo
    ///   `if option.XUDP { option.PacketAddr = false }`），packetaddr 关闭；
    /// - `packet-addr` / `packet-encoding: packetaddr|packet`：走
    ///   VMessPacketAddrTransport（magic 目标 + 每包地址前缀，见文件内实现）；
    /// - 未知 packet-encoding 值 mihomo 自己也是忽略，这里保持一致。
    static func unsupportedUDPVariant(config: [String: String]) -> String? {
        return nil
    }

    /// packet-addr 是否生效（xudp 优先时关闭，与 mihomo 一致）。
    static func packetAddrEnabled(config: [String: String]) -> Bool {
        if xudpEnabled(config: config) { return false }
        if config.bool("packet-addr") { return true }
        let encoding = (config["packet-encoding"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        return encoding == "packetaddr" || encoding == "packet"
    }

    /// VMess mux.cool 配置（VM-1）：`mux: true` / `mux-concurrency: 8`，
    /// 或 Xray JSON 风格 `mux: {enabled: true, concurrency: 8}`。
    /// 语义与 VLESSDialer.muxConfig 一致（本地既有约定）；未启用时零值。
    static func muxConfig(config: [String: String],
                          maps: [String: [String: String]])
        -> (enabled: Bool, concurrency: Int, error: String?) {
        let nested = maps["mux"]
        let enabled = nested.map { $0.bool("enabled") } ?? config.bool("mux")
        guard enabled else { return (false, 8, nil) }
        let text = (nested?["concurrency"] ?? config["mux-concurrency"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if text.isEmpty { return (true, 8, nil) }
        guard let concurrency = Int(text) else {
            return (true, 8, "mux-concurrency 不是整数：\(text)")
        }
        return (true, concurrency, nil)
    }

    /// VM-2 可选混淆对 cipher 的组合校验（返回错误说明，nil = 可用）。
    ///
    /// authenticated-length / global-padding 只对 AEAD cipher
    /// （aes-128-gcm / chacha20-poly1305）有定义：Xray outbound 对
    /// masking/global-padding/authenticated-length 的设置条件
    /// （proxy/vmess/outbound/outbound.go）、sing-vmess client 对
    /// legacy 不设这些位（client.go dialRaw），据此明确拒绝而不是
    /// 静默忽略配置。aes-128-cfb 与 alterId>0 的组合亦拒绝：旧响应头
    /// 走一条 CFB 流、旧数据走 CFB 流，两条流的续接本地未实现。
    static func vm2ComboError(config: [String: String]) -> String? {
        let authLen = config.bool("authenticated-length")
        let globalPadding = config.bool("global-padding")
        guard authLen || globalPadding else { return nil }
        switch cipherKind(named: config["cipher"] ?? "auto") {
        case nil, .some(.aes128gcm), .some(.chacha20poly1305):
            return nil
        case .some(.aes128cfb):
            return "vmess authenticated-length/global-padding 不适用于 cipher=aes-128-cfb（旧数据层）"
        case .some(.none):
            return "vmess authenticated-length/global-padding 不适用于 cipher=none"
        }
    }

    /// UDP 走 xudp（CommandMux + mux.cool）还是默认的 CommandUDP。
    static func xudpEnabled(config: [String: String]) -> Bool {
        if config.bool("xudp") { return true }
        return (config["packet-encoding"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased() == "xudp"
    }

    /// `network: kcp` / `mkcp` 的 mKCP 参数与组合校验。
    ///
    /// 返回 `(nil, nil)` = 不是 mKCP 节点；`(nil, error)` = 是 mKCP 节点但
    /// 参数或组合不支持；`(options, nil)` = 可用。注册（supports）与建连
    /// （init/openTunnel）共用同一套判定，不在两处各写一遍。
    static func mkcpConfig(config: [String: String],
                           maps: [String: [String: String]])
        -> (options: MKCPOptions?, error: String?) {
        let network = (config["network"] ?? "tcp").lowercased()
        let isKCP = MKCP.isKCPNetwork(network)
        let hasKCPOptions = maps["mkcp-opts"] != nil || maps["kcp-opts"] != nil
            || config.keys.contains { $0.hasPrefix("mkcp-") }
        guard isKCP else {
            if hasKCPOptions {
                return (nil, "vmess 配置了 mkcp-opts，但 network=\(network) 不是 kcp/mkcp")
            }
            return (nil, nil)
        }
        if Self.realityConfig(config: config, maps: maps) != nil
            || config.bool("reality") || maps["reality-opts"] != nil {
            return (nil, "vmess mKCP 与 REALITY 组合未实现（REALITY 需要裸 TCP 连接）")
        }
        if ShadowTLSClientOptions.parse(config: config, maps: maps,
                                        server: config["server"] ?? "").options != nil {
            return (nil, "vmess mKCP 与 ShadowTLS 组合未实现")
        }
        if config.bool("tls") {
            let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                    maps: maps)
            if tls.needsBoringTLS {
                return (nil, "vmess mKCP 的 TLS 只支持系统 TLS："
                    + "mTLS/ECH/pinning/name-cert-verify 未实现")
            }
            if let tlsError = tls.configError {
                return (nil, "vmess mKCP 的 TLS 修饰器配置无效：\(tlsError)")
            }
        }
        switch MKCPOptions.parse(config: config, maps: maps) {
        case .failure(let error):
            return (nil, "vmess mKCP 参数无效：\(error.message)")
        case .success(let options):
            return (options, nil)
        }
    }

    /// `network: mekya` 的参数与组合校验。
    ///
    /// 返回 `(nil, nil)` = 不是 mekya 节点；`(nil, error)` = 是 mekya 节点但
    /// 参数/组合不支持；`(options, nil)` = 可用。注册（supports）与建连
    /// （init/openTunnel）共用同一套判定。
    ///
    /// Mekya 是「mKCP over HTTPS 会话」（见 Mekya.swift 文件头），原生实现的
    /// 传输层基于系统 URLSession：因此只支持系统 TLS，且 url 的 host:port 必须
    /// 与节点 server:port 一致。这些限制都在这里变成明确错误，不静默降级。
    static func mekyaConfig(config: [String: String],
                            maps: [String: [String: String]])
        -> (options: MekyaOptions?, error: String?) {
        let network = (config["network"] ?? "tcp").lowercased()
        let isMekya = Mekya.isMekyaNetwork(network)
        let hasMekyaOptions = maps["mekya-opts"] != nil
            || config.keys.contains { $0.hasPrefix("mekya-") }
        guard isMekya else {
            if hasMekyaOptions {
                return (nil, "vmess 配置了 mekya-opts，但 network=\(network) 不是 mekya")
            }
            return (nil, nil)
        }
        guard config.bool("tls") else {
            return (nil, "vmess mekya 需要 tls: true：原生实现用系统 TLS + HTTP/2"
                + "（mihomo 的 mekya 客户端 url 也必须是 https）")
        }
        let server = config["server"] ?? ""
        let port = UInt16(config["port"] ?? "") ?? 0
        if Self.realityConfig(config: config, maps: maps) != nil
            || config.bool("reality") || maps["reality-opts"] != nil {
            return (nil, "vmess mekya 与 REALITY 组合未实现（REALITY 需要自建 TLS 流）")
        }
        if ShadowTLSClientOptions.parse(config: config, maps: maps,
                                        server: server).options != nil {
            return (nil, "vmess mekya 与 ShadowTLS 组合未实现")
        }
        let tls = ProxyTLS.from(config: config, server: server, maps: maps)
        if let error = tls.configError {
            return (nil, "vmess mekya 的 TLS 修饰器配置无效：\(error)")
        }
        if tls.needsBoringTLS {
            return (nil, "vmess mekya 的 TLS 只支持系统 TLS："
                + "mTLS/ECH/pinning/name-cert-verify 未实现")
        }
        for protocolName in tls.alpn where protocolName != "h2"
            && protocolName != "http/1.1" {
            return (nil, "vmess mekya 的 alpn 只支持 h2/http/1.1（系统 TLS 自动协商）；"
                + "收到 \(protocolName)")
        }
        guard !server.isEmpty, port > 0 else {
            return (nil, "vmess mekya 需要 server 与 port")
        }
        switch MekyaOptions.parse(maps: maps, server: server, port: port) {
        case .failure(let error):
            return (nil, "vmess mekya 参数无效：\(error.message)")
        case .success(let options):
            return (options, nil)
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        guard Self.unsupportedModifier(config: config, maps: maps) == nil else {
            return false
        }
        // 通用 TLS 修饰器（mTLS / ECH / pinning / name-cert-verify）由
        // BoringTLSStream 实现；VMess 只有 tls: true 时才有 TLS 可修饰。
        let tlsModifiers = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                         maps: maps)
        if tlsModifiers.configError != nil { return false }
        if tlsModifiers.needsBoringTLS && !config.bool("tls") { return false }
        guard Self.unsupportedUDPVariant(config: config) == nil else { return false }
        let network = (config["network"] ?? "tcp").lowercased()
        let allowed = ["", "tcp", "ws", "grpc", "h2", "http", "httpupgrade",
                       "kcp", "mkcp", "mekya"]
        guard allowed.contains(network) else { return false }
        // mKCP：参数/组合校验（同时拒绝「network 不是 kcp 却写了 mkcp-opts」）。
        if Self.mkcpConfig(config: config, maps: maps).error != nil { return false }
        // Mekya：参数/组合校验（同时拒绝「network 不是 mekya 却写了 mekya-opts」）。
        if Self.mekyaConfig(config: config, maps: maps).error != nil { return false }
        // REALITY：按 VLESS 的用法接 —— 只做 raw tcp（ws/grpc/h2/http/
        // httpupgrade 的 REALITY 未实现），且 REALITY 用自写 TLS，不能与
        // BoringTLS 的通用 TLS 修饰器叠加、不能与 ShadowTLS 叠加。
        let reality = Self.realityConfig(config: config, maps: maps)
        if reality == nil, config.bool("reality") || maps["reality-opts"] != nil {
            // 有 reality 字段但参数不合法：拒绝，不能按普通 TLS 连接。
            return false
        }
        if Self.shadowTLSError(config: config, maps: maps, reality: reality) != nil {
            return false
        }
        if Self.restlsError(config: config, maps: maps, reality: reality) != nil {
            return false
        }
        if Self.tlsMirrorError(config: config, maps: maps,
                               reality: reality) != nil {
            return false
        }
        if Self.jlsError(config: config, maps: maps, reality: reality) != nil {
            return false
        }
        if NetOptions.parse(config: config).error != nil { return false }
        if reality != nil {
            guard network == "tcp" || network.isEmpty else { return false }
            if tlsModifiers.needsBoringTLS { return false }
            if let fingerprint = config["client-fingerprint"],
               !fingerprint.trimmingCharacters(in: .whitespaces).isEmpty {
                guard ClientFingerprint.normalize(fingerprint) != nil else { return false }
            }
        }
        // HTTP/1.1 obfs（mihomo/Xray 的 `network: http`）：首包是 HTTP 请求
        // body，响应头之后是裸 VMess 流（见 VMessHTTP11）。http-opts 里有
        // 无法安全写进请求头的取值时明确拒绝，不能静默改成别的请求。
        if network == "http",
           Self.httpObfsValidationError(config: config, maps: maps) != nil {
            return false
        }

        let early = Self.earlyData(config: config, maps: maps)
        if early.max < 0 { return false }
        if early.max > 0 {
            // Early data 是 ws/httpupgrade 的握手优化；其他 transport 没有
            // 这个语义，不能假装支持。
            guard network == "ws" || network == "httpupgrade" else { return false }
        }
        if !early.headerName.isEmpty && early.max <= 0 { return false }

        if Self.httpUpgrade(config: config, maps: maps) {
            guard network == "ws" || network == "httpupgrade" else { return false }
        }
        // h2 必须是 TLS + ALPN h2；`network: http` 是 HTTP/1.1 obfs，
        // 可以是明文 HTTP，也可以是 TLS。不能再把 http 当成 h2c。
        if network == "h2" && !config.bool("tls") { return false }
        // ws 的自定义 headers 走传输层原生发送（ws-opts.headers），不再拒绝。
        // grpc 的 gun 连接池参数没有实现，必须拒绝而不是按单流跑。
        if network == "grpc", GRPCOptions.make(config: config, maps: maps).rejection != nil {
            return false
        }
        // ws early data 的取值必须自洽（负数、超过 Upgrade 请求上限）。
        if network == "ws" {
            let wsOptions = WebSocketOptions.make(config: config, maps: maps,
                                                  server: config["server"] ?? "",
                                                  sni: config["sni"] ?? "")
            if wsOptions.validationError != nil { return false }
        }

        let alterId = Int(config["alterId"] ?? config["alter-id"] ?? "0") ?? 0
        guard alterId >= 0, alterId <= 65535 else { return false }
        guard Self.cipherKind(named: config["cipher"] ?? "auto") != nil else { return false }
        if Self.vm2ComboError(config: config) != nil { return false }
        if Self.cipherKind(named: config["cipher"] ?? "auto") == .aes128cfb,
           alterId > 0 { return false }
        if Self.muxConfig(config: config, maps: maps).error != nil { return false }
        guard let uuid = config["uuid"], VLESSUUID.bytes(uuid) != nil else { return false }
        return true
    }

    /// ws/httpupgrade 的 early data 配置。平铺字段和 `ws-opts` 内字段都接受。
    static func earlyData(config: [String: String],
                          maps: [String: [String: String]]) -> (max: Int, headerName: String) {
        let ws = maps["ws-opts"] ?? [:]
        let rawMax = config["max-early-data"] ?? ws["max-early-data"] ?? ""
        var max = Int(rawMax.trimmingCharacters(in: .whitespaces)) ?? 0
        if max < 0 { max = 0 }
        let header = (config["early-data-header-name"]
            ?? ws["early-data-header-name"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        return (max, header)
    }

    /// `v2ray-http-upgrade` 平铺或在 `ws-opts` 内；仅在 `v2ray-http-upgrade: true` 时启用。
    static func httpUpgrade(config: [String: String],
                            maps: [String: [String: String]]) -> Bool {
        if config.bool("v2ray-http-upgrade") { return true }
        guard let ws = maps["ws-opts"] else { return false }
        return ws["v2ray-http-upgrade"]?.lowercased() == "true"
    }

    /// Clash 的 `cipher` 字段 → 请求头里的 security 字节。
    static func security(named name: String) -> VMessSecurity? {
        switch name.lowercased() {
        case "auto", "aes-128-gcm": return .aes128gcm
        case "chacha20-poly1305": return .chacha20poly1305
        // 注意：返回类型是 VMessSecurity?，`.none` 会被当成 Optional.none！
        case "none", "zero": return VMessSecurity.none
        default: return nil
        }
    }

    /// Clash 的 `cipher` 字段 → VMessDialer 内部数据层种类。
    ///
    /// `aes-128-cfb` 是旧数据层（security 字节 1，sing-vmess
    /// SecurityTypeLegacy）：请求头仍可走 AEAD（alterId=0）或旧认证头
    /// （alterId>0），数据层是 AES-128-CFB 流 + chunk + FNV 校验和，
    /// 与 AEAD 记录层完全不同。VMessSecurity 枚举（VMessCrypto.swift，
    /// 不在本文件独占范围）没有这个 case，所以 Dialer 内用 legacyCFB
    /// 标记单独承载，`security` 属性对它返回占位 .aes128gcm（只作
    /// Tunnel 兼容字段，数据路径必须先判 legacyCFB）。
    enum CipherKind {
        case aes128gcm
        case chacha20poly1305
        case none
        case aes128cfb

        var rawSecurityByte: UInt8 {
            switch self {
            case .aes128gcm: return 3
            case .chacha20poly1305: return 4
            case .none: return 5
            case .aes128cfb: return 1
            }
        }
    }

    static func cipherKind(named name: String) -> CipherKind? {
        switch name.lowercased() {
        case "auto", "aes-128-gcm": return .aes128gcm
        case "chacha20-poly1305": return .chacha20poly1305
        case "aes-128-cfb": return .aes128cfb
        case "none", "zero": return .none
        default: return nil
        }
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let uuid: String
    private let security: VMessSecurity
    /// cipher=aes-128-cfb（旧数据层）标记；security 此时是占位值（见 CipherKind）。
    private let legacyCFB: Bool
    /// VM-2：authenticated-length / global-padding 配置（只对 AEAD 生效，
    /// 组合校验见 vm2ComboError；实际声明位按 command 在 buildHandshake 算）。
    private let authenticatedLength: Bool
    private let globalPadding: Bool
    /// VM-1：mux.cool over VMess 的启用与上限。
    private let muxEnabled: Bool
    private let muxConcurrency: Int
    private let alterId: Int
    private let config: [String: String]
    private let maps: [String: [String: String]]
    private let xudp: Bool
    /// REALITY 客户端配置（nil = 不是 REALITY 节点）。
    private let reality: RealityConfig?
    /// ShadowTLS v3 外层（nil = 普通系统 TLS / BoringTLS / REALITY 路径）。
    private let shadowTLS: ShadowTLSClientOptions?
    /// Restls 外层（nil = 普通系统 TLS / BoringTLS / REALITY / ShadowTLS / TLSMirror 路径）。
    private let restls: RestlsClientOptions?
    /// TLSMirror 外层（nil = 普通系统 TLS / BoringTLS / REALITY / ShadowTLS / Restls 路径）。
    private let tlsMirror: TLSMirrorClientOptions?
    /// JLS 外层（nil = 普通系统 TLS / BoringTLS / REALITY / ShadowTLS / Restls /
    /// TLSMirror 路径）。
    private let jls: JLSClientOptions?
    /// network=kcp 的 mKCP 参数（nil = 不是 mKCP 节点，或参数不合法）。
    private let mkcpOptions: MKCPOptions?
    /// network=mekya 的 Mekya 参数（nil = 不是 mekya 节点，或参数不合法）。
    private let mekyaOptions: MekyaOptions?
    private let net: NetOptions
    private let configError: String?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.maps = maps
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.uuid = config["uuid"] ?? ""
        self.security = Self.security(named: config["cipher"] ?? "auto") ?? .aes128gcm
        self.legacyCFB = Self.cipherKind(named: config["cipher"] ?? "auto") == .aes128cfb
        self.authenticatedLength = config.bool("authenticated-length")
        self.globalPadding = config.bool("global-padding")
        let muxParsed = Self.muxConfig(config: config, maps: maps)
        self.muxEnabled = muxParsed.enabled
        self.muxConcurrency = muxParsed.concurrency
        self.alterId = Int(config["alterId"] ?? config["alter-id"] ?? "0") ?? 0
        self.xudp = Self.xudpEnabled(config: config)
        let network = (config["network"] ?? "tcp").lowercased()
        let realityValue = Self.realityConfig(config: config, maps: maps)
        self.reality = realityValue
        let shadowParsed = ShadowTLSClientOptions.parse(
            config: config, maps: maps, server: self.server)
        self.shadowTLS = shadowParsed.options
        let restlsParsed = RestlsClientOptions.parse(config: config, maps: maps)
        self.restls = restlsParsed.options
        let tlsMirrorParsed = TLSMirrorClientOptions.parse(config: config, maps: maps)
        self.tlsMirror = tlsMirrorParsed.options
        let jlsParsed = JLSClientOptions.parse(config: config, maps: maps)
        self.jls = jlsParsed.options
        let grpcRejection = network == "grpc"
            ? GRPCOptions.make(config: config, maps: maps).rejection : nil
        let wsError = network == "ws"
            ? WebSocketOptions.make(config: config, maps: maps,
                                    server: config["server"] ?? "",
                                    sni: config["sni"] ?? "").validationError
            : nil
        let tlsModifiers = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                         maps: maps)
        let tlsModifiersError: String?
        if let tlsError = tlsModifiers.configError {
            tlsModifiersError = "vmess TLS 修饰器配置无效：\(tlsError)"
        } else if tlsModifiers.needsBoringTLS && !config.bool("tls") {
            tlsModifiersError = "vmess 配置了 TLS 修饰器但没有 tls: true"
        } else {
            tlsModifiersError = nil
        }
        // REALITY 的参数/组合错误（与 supports() 同一套判定）。
        let realityError: String?
        if realityValue != nil {
            if network != "tcp" && !network.isEmpty {
                realityError = "vmess REALITY 当前只支持 network=tcp（收到 \(network)）"
            } else if tlsModifiers.needsBoringTLS {
                realityError = "vmess REALITY 的 TLS 不支持 mTLS/ECH/pinning/name-cert-verify"
            } else if let fingerprint = config["client-fingerprint"],
                      !fingerprint.trimmingCharacters(in: .whitespaces).isEmpty,
                      ClientFingerprint.normalize(fingerprint) == nil {
                realityError = "vmess REALITY 的 client-fingerprint=\(fingerprint) 未实现"
            } else {
                realityError = nil
            }
        } else if config.bool("reality") || maps["reality-opts"] != nil {
            realityError = "vmess reality-opts 参数不合法"
        } else {
            realityError = nil
        }
        let shadowError = Self.shadowTLSError(config: config, maps: maps,
                                              reality: realityValue)
        let mkcp = Self.mkcpConfig(config: config, maps: maps)
        self.mkcpOptions = mkcp.options
        let mekya = Self.mekyaConfig(config: config, maps: maps)
        self.mekyaOptions = mekya.options
        let netParsed = NetOptions.parse(config: config)
        self.net = netParsed.options
        if let netError = netParsed.error {
            self.configError = "vmess 网络选项无效：\(netError)"
        } else if let muxError = muxParsed.error {
            self.configError = "vmess mux 配置无效：\(muxError)"
        } else if let vm2Error = Self.vm2ComboError(config: config) {
            self.configError = vm2Error
        } else if legacyCFB, alterId > 0 {
            self.configError = "vmess cipher=aes-128-cfb 与 alterId>0 组合未实现"
                + "（旧响应头 CFB 流与旧数据 CFB 流的续接未接）"
        } else if let modifier = Self.unsupportedModifier(config: config, maps: maps) {
            self.configError = "vmess 暂不支持修饰器 \(modifier)"
        } else if let realityError {
            self.configError = realityError
        } else if let shadowError {
            self.configError = "vmess \(shadowError)"
        } else if let restlsError = Self.restlsError(
            config: config, maps: maps, reality: realityValue) {
            self.configError = "vmess \(restlsError)"
        } else if let tlsMirrorError = Self.tlsMirrorError(
            config: config, maps: maps, reality: realityValue) {
            self.configError = "vmess \(tlsMirrorError)"
        } else if let jlsError = Self.jlsError(
            config: config, maps: maps, reality: realityValue) {
            self.configError = "vmess \(jlsError)"
        } else if let kcpError = mkcp.error {
            self.configError = kcpError
        } else if let mekyaError = mekya.error {
            self.configError = mekyaError
        } else if let tlsModifiersError {
            self.configError = tlsModifiersError
        } else if let variant = Self.unsupportedUDPVariant(config: config) {
            self.configError = "vmess 暂不支持 UDP 形态 \(variant)"
        } else if let grpcRejection {
            self.configError = grpcRejection
        } else if let wsError {
            self.configError = wsError
        } else {
            self.configError = nil
        }
    }

    private var network: String {
        (config["network"] ?? "tcp").lowercased()
    }

    private var isHTTPUpgrade: Bool {
        Self.httpUpgrade(config: config, maps: maps)
    }

    private var earlyData: (max: Int, headerName: String) {
        Self.earlyData(config: config, maps: maps)
    }

    /// HTTP/1.1 伪装传输的请求行/目标/额外头。
    ///
    /// `http-opts` 的 `method` / `path` / `host` 是保留键；`headers` 因为
    /// Profile 的 maps 只有两层，被解析器拍平成 `headers.<Name>`（见
    /// ProfileYAML 的 FlowMap），这里按前缀还原成真正的请求头。`headers.Host`
    /// 按 mihomo 的语义覆盖请求行的 Host，不再多写一个 Host 头。
    private var httpObfsOptions: (method: String, path: String, host: String,
                                  headers: [(String, String)]) {
        let opts = maps["http-opts"] ?? [:]
        var method = (opts["method"] ?? config["http-method"] ?? "GET")
            .trimmingCharacters(in: .whitespaces)
        if method.isEmpty { method = "GET" }
        var path = (opts["path"] ?? config["http-path"] ?? "/")
            .trimmingCharacters(in: .whitespaces)
        if path.isEmpty { path = "/" }
        if let comma = path.firstIndex(of: ",") { path = String(path[..<comma]) }
        if !path.hasPrefix("/") { path = "/" + path }
        var host = (opts["host"] ?? config["http-host"] ?? "").trimmingCharacters(in: .whitespaces)
        if host.isEmpty { host = config["sni"] ?? config["servername"] ?? server }

        var headers: [(String, String)] = []
        let reserved = ["method", "path", "host", "headers"]
        for (key, value) in opts.sorted(by: { $0.key < $1.key }) {
            // 注意 String.contains("\r")：CRLF 是一个 grapheme cluster，单字符
            // 的 "\r" 匹配不到它；必须按 Character.isNewline / 字符集判断。
            guard !value.isEmpty,
                  value.rangeOfCharacter(from: .newlines) == nil else { continue }
            if key.lowercased().hasPrefix("headers.") {
                let name = String(key.dropFirst("headers.".count))
                guard !name.isEmpty, !name.contains(":"), !name.contains(" "),
                      name.rangeOfCharacter(from: .newlines) == nil else { continue }
                if name.lowercased() == "host" {
                    host = value
                } else {
                    headers.append((name, value))
                }
                continue
            }
            guard !reserved.contains(key.lowercased()) else { continue }
            headers.append((key, value))
        }
        return (method, path, host, headers)
    }

    /// `http-opts` 里有不能安全写进 HTTP 请求头的取值时返回错误描述。
    static func httpObfsValidationError(config: [String: String],
                                       maps: [String: [String: String]]) -> String? {
        let opts = maps["http-opts"] ?? [:]
        for (key, value) in opts {
            let lower = key.lowercased()
            if lower == "method" || lower == "path" || lower == "host"
                || lower.hasPrefix("headers.") {
                if value.rangeOfCharacter(from: .newlines) != nil {
                    return "http-opts.\(key) 含换行"
                }
            }
            if lower == "method", value.trimmingCharacters(in: .whitespaces).isEmpty {
                return "http-opts.method 为空"
            }
        }
        return nil
    }

    /// 请求头明文（AEAD 与旧认证共用）。
    ///
    /// `version | requestNonce(16) | requestKey(16) | responseHeader |
    ///  option | paddingLen<<4|security | 0 | cmd | port(2) | atyp | addr |
    ///  padding | fnv1a32`
    static func requestHeader(requestNonce: Data, requestKey: Data,
                              responseHeader: UInt8, option: UInt8,
                              securityByte: UInt8, paddingLength: Int,
                              command: UInt8 = VMessDialer.commandTCP,
                              address: [UInt8]?) -> Data {
        var header = Data()
        header.append(0x01)                        // version
        header.append(requestNonce)                // 16
        header.append(requestKey)                  // 16
        header.append(responseHeader)              // 1
        header.append(option)                      // 1
        header.append(UInt8(paddingLength << 4) | securityByte)
        header.append(0x00)                        // reserved
        header.append(command)
        // CommandMux 的目标地址在第一条 mux New 帧里；其余命令写在请求头。
        if let address {
            header.append(contentsOf: address)     // port + atyp + addr
        }
        header.append(SSRandom.bytes(paddingLength))
        let checksum = VMessCrypto.fnv1a32(header)
        appendUInt32BE(&header, checksum)
        return header
    }

    /// alterId > 0 的旧认证握手：
    /// HMAC-MD5(alterKey, timestamp BE64) + AES-128-CFB(cmdKey, MD5(timestamp×4))(头)。
    static func legacyHandshake(cmdKey: Data, uuid: [UInt8], header: Data,
                                timestamp: UInt64) -> Data? {
        let alterKey = VMessCrypto.alterKey(uuid: uuid)
        var timestampBytes = Data()
        appendUInt64BE(&timestampBytes, timestamp)
        var wire = Data(HMAC<Insecure.MD5>.authenticationCode(
            for: timestampBytes, using: SymmetricKey(data: alterKey)))
        guard let cfb = SSRCFB(key: cmdKey,
                               iv: VMessCrypto.legacyHeaderIV(timestamp: timestamp),
                               encrypt: true) else { return nil }
        wire.append(cfb.process(header))
        return wire
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        // VM-1：mux.enabled 时走 mux.cool 连接池（cmd=CommandMux 的物理
        // 连接之上是帧流，逻辑 TCP 流是 mux session）。
        if muxEnabled {
            if let configError {
                completion(.failure(DialerError.badConfig(configError)))
                return
            }
            guard let pool = vmessMuxPool else {
                completion(.failure(DialerError.badConfig("vmess mux 会话池不可用")))
                return
            }
            pool.openStream(host: host, port: targetPort, queue: queue,
                            completion: completion)
            return
        }
        guard let address = V2RayAddress.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        openTunnel(command: Self.commandTCP, address: address, queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let tunnel):
                completion(.success(Self.makeStream(tunnel: tunnel)))
            }
        }
    }

    // MARK: - VM-1 mux.cool 连接池

    private let vmessMuxPoolLock = NSLock()
    private var vmessMuxPoolStorage: VLESSMuxPool?

    /// mux 物理连接工厂：CommandMux 握手 + VMessStream（数据层 options
    /// 按 commandMux 声明），之后就是 mux.cool 帧流（VLESSMuxSession 直接
    /// 复用，与 VLESS 的 mux 帧格式完全相同）。池在调用方 queue 上回调
    /// listener 流，物理连接的 idleTimeout 与本地既有用法一致（60s）。
    private var vmessMuxPool: VLESSMuxPool? {
        guard muxEnabled, configError == nil else { return nil }
        vmessMuxPoolLock.lock()
        defer { vmessMuxPoolLock.unlock() }
        if let vmessMuxPoolStorage { return vmessMuxPoolStorage }
        let pool = VLESSMuxPool(maxConcurrency: muxConcurrency,
                                idleTimeout: 60) { [weak self] queue, completion in
            guard let self else {
                completion(.failure(DialerError.transport("vmess dialer 已释放")))
                return
            }
            self.openMuxPhysical(queue: queue, completion: completion)
        }
        vmessMuxPoolStorage = pool
        return pool
    }

    private func openMuxPhysical(queue: DispatchQueue,
                                 completion: @escaping @Sendable
                                 (Result<ProxyStream, Error>) -> Void) {
        openTunnel(command: Self.commandMux, address: nil, queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let tunnel):
                completion(.success(Self.makeStream(tunnel: tunnel)))
            }
        }
    }

    func resetPooledConnections() {
        vmessMuxPoolLock.lock()
        let pool = vmessMuxPoolStorage
        vmessMuxPoolStorage = nil
        vmessMuxPoolLock.unlock()
        pool?.closeAll()
    }

    /// 在 CommandMux tunnel 上建 XUDP 关联（与 VMessUDPTransport.swift 的
    /// VMessXUDPTransport.open 同构，但把 VM-2 选项传进 VMessStream——
    /// commandMux 的握手声明了 masking 等位，缺省构造会与声明不一致）。
    private func openMuxXUDPVia(tunnel: Tunnel, host: String, port: UInt16,
                                queue: DispatchQueue) -> UDPFlowTransport? {
        let stream = VMessStream(
            inner: tunnel.stream, requestKey: tunnel.requestKey,
            requestNonce: tunnel.requestNonce, security: tunnel.security,
            legacyHeader: tunnel.legacyHeader,
            responseHeader: tunnel.responseHeader,
            option: tunnel.option, legacyCFB: tunnel.legacyCFB)
        stream.start()
        let session = VLESSMuxSession(inner: stream, queue: queue,
                                      maxConcurrency: 1, idleTimeout: 60)
        session.start()
        guard let transport = session.openXUDP(host: host, port: port,
                                               ownsSession: true) else {
            stream.cancel()
            return nil
        }
        return transport
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    /// REALITY 节点可以叠在已有代理流上（dialer-proxy / underlying-proxy）：
    /// 自写 TLS 1.3 通过 `RealityOverStream`（socketpair + fd 传输）跑在前置
    /// 流上，之后的 VMess 请求头与数据层与直连完全一致。VMess 的 REALITY
    /// 只支持 network=tcp（init 的 configError 已校验），其余变体不参与链式。
    var supportsChaining: Bool {
        guard reality != nil else { return false }
        guard network == "tcp" || network.isEmpty else { return false }
        return configError == nil
    }

    /// 在已有代理流上完成 VMess 握手（REALITY 外层）。
    ///
    /// base 已经通过前置代理到达**本节点的服务器**；这里只做 REALITY TLS
    /// 握手 + VMess 请求头。非 REALITY 的 VMess 变体仍走各自的建连路径，
    /// 明确拒绝链式而不是静默直连。
    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable
                     (Result<ProxyStream, Error>) -> Void) {
        if let configError {
            base.cancel()
            completion(.failure(DialerError.badConfig(configError)))
            return
        }
        if muxEnabled {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "vmess 链式拨号：mux 节点不支持在已有流上建链（mux 池需要自拨物理连接）")))
            return
        }
        guard let reality else {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "vmess 链式拨号：只支持 REALITY 节点（当前节点不是 REALITY）")))
            return
        }
        guard let address = V2RayAddress.encode(host: host, port: targetPort) else {
            base.cancel()
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        let built: BuiltHandshake
        switch buildHandshake(command: Self.commandTCP, address: address) {
        case .failure(let error):
            base.cancel()
            completion(.failure(error))
            return
        case .success(let value):
            built = value
        }
        let sni = reality.serverName.isEmpty ? server : reality.serverName
        let once = OnceFlag()
        RealityOverStream.connect(base: base, sni: sni,
                                  publicKey: reality.publicKey,
                                  shortId: reality.shortId.isEmpty
                                      ? nil : reality.shortId,
                                  alpn: realityALPN, queue: queue) { [self] result in
            switch result {
            case .failure(let error):
                if once.fire() { completion(.failure(error)) }
            case .success(let realityStream):
                guard once.fire() else { return }
                realityStream.send(built.handshake) { error in
                    if let error {
                        realityStream.cancel()
                        completion(.failure(error))
                        return
                    }
                    let tunnel = self.makeTunnel(stream: realityStream, built: built)
                    completion(.success(Self.makeStream(tunnel: tunnel)))
                }
            }
        }
    }

    /// VMess 的 REALITY 节点请求的 ALPN（配置里的 `alpn`，未配置则不请求）。
    private var realityALPN: [String]? {
        let alpn = (config["alpn"] ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        return alpn.isEmpty ? nil : alpn
    }

    private static func makeStream(tunnel: Tunnel) -> VMessStream {
        let stream = VMessStream(
            inner: tunnel.stream, requestKey: tunnel.requestKey,
            requestNonce: tunnel.requestNonce, security: tunnel.security,
            legacyHeader: tunnel.legacyHeader,
            responseHeader: tunnel.responseHeader,
            option: tunnel.option, legacyCFB: tunnel.legacyCFB)
        stream.start()
        return stream
    }

    /// 建链的一次性结果：传输层已包装好、VMess 请求头也已写出。
    /// 响应头和数据层由调用方按 command 自己驱动（TCP/ws 字节流或 UDP 数据报）。
    struct Tunnel {
        let stream: ProxyStream
        let requestKey: Data
        let requestNonce: Data
        let responseHeader: UInt8
        let security: VMessSecurity
        let legacyHeader: Bool
        /// 请求头里实际声明的 option 位（VM-2 数据层按此驱动；
        /// 默认值保持 VMessUDPTransport.swift 等既有构造点可编译）。
        var option: UInt8 = 0x01
        /// cipher=aes-128-cfb 旧数据层标记（security 此时为占位 .aes128gcm）。
        var legacyCFB: Bool = false
    }

    /// buildHandshake 的结果：握手字节 + 数据层驱动参数（option 按 command
    /// 在 buildHandshake 内算出，见 declaredOption）。
    typealias BuiltHandshake = (handshake: Data, requestKey: Data,
                                requestNonce: Data, responseHeader: UInt8,
                                option: UInt8)

    /// 按 command 与 cipher 算请求头 option 位（VM-2，上游语义）：
    ///   - ChunkStream 0x01：除 none+TCP/mux 外恒设（sing-vmess 对
    ///     CommandUDP && option==0 直接拒绝；TCP 的 none 用 0 走原始字节，
    ///     与现有行为一致）；
    ///   - aes-128-cfb：恒 0x01（sing-vmess dialRaw 的 Legacy 分支）；
    ///   - AEAD：ChunkMasking 0x04 恒设（Xray outbound 与 sing-vmess
    ///     client 均对 AEAD 无条件置 masking 位），唯独 CommandUDP 且
    ///     未开 authenticated-length/global-padding 时例外——那条路径
    ///     仍走 VMessCommandUDPTransport（不支持 masking），声明无
    ///     masking 它就按明文长度读，与既有行为一致；
    ///   - GlobalPadding 0x08：仅在 masking 置位且配置了 global-padding
    ///     时（Xray：`shouldEnablePadding && masking`）；
    ///   - AuthenticatedLength 0x10：配置了 authenticated-length 且
    ///     本条命令的数据层支持（TCP/mux，或 UDP 的 VM-2 新 transport）。
    private func declaredOption(command: UInt8) -> UInt8 {
        if legacyCFB { return 0x01 }
        if security == .none {
            return command == Self.commandUDP ? 0x01 : 0
        }
        var option: UInt8 = 0x01
        let vm2UDP = command == Self.commandUDP && (authenticatedLength || globalPadding)
        if command != Self.commandUDP || vm2UDP {
            option |= 0x04
        }
        if globalPadding, option & 0x04 != 0 {
            option |= 0x08
        }
        if authenticatedLength, command != Self.commandUDP || vm2UDP {
            option |= 0x10
        }
        return option
    }

    /// 本条连接的数据层是否需要 VM-2 新 UDP transport（VMessUDPTransport
    /// 里的既有 CommandUDP 不支持 masking/authlen/legacyCFB）。
    private var needsFramedUDPTransport: Bool {
        legacyCFB || authenticatedLength || globalPadding
    }

    /// 生成请求头 + 握手字节（AEAD 头或 alterId>0 的旧认证头）。
    private func buildHandshake(command: UInt8, address: [UInt8]?)
        -> Result<BuiltHandshake, Error> {
        guard !server.isEmpty, port > 0 else {
            return .failure(DialerError.badConfig("vmess 需要 server 与 port"))
        }
        guard let uuidBytes = VLESSUUID.bytes(uuid) else {
            return .failure(DialerError.badConfig("vmess 需要合法 UUID"))
        }

        let cmdKey = VMessCrypto.commandKey(uuid: uuidBytes)
        let requestKey = SSRandom.bytes(16)
        let requestNonce = SSRandom.bytes(16)
        let responseHeader = SSRandom.bytes(1)[0]
        // option 位语义见 declaredOption（VM-2）。
        let option = declaredOption(command: command)
        let paddingLength = Int.random(in: 0...15)

        let header = Self.requestHeader(
            requestNonce: requestNonce, requestKey: requestKey,
            responseHeader: responseHeader, option: option,
            securityByte: legacyCFB ? CipherKind.aes128cfb.rawSecurityByte
                                    : security.rawValue,
            paddingLength: paddingLength,
            command: command, address: address)

        if alterId > 0 {
            guard let legacy = Self.legacyHandshake(
                cmdKey: cmdKey, uuid: uuidBytes, header: header,
                timestamp: UInt64(Date().timeIntervalSince1970)) else {
                return .failure(DialerError.transport("vmess 旧请求头初始化失败"))
            }
            return .success((legacy, requestKey, requestNonce, responseHeader, option))
        }

        guard let authID = VMessCrypto.authID(key: cmdKey) else {
            return .failure(DialerError.transport("vmess authID 生成失败"))
        }
        let connectionNonce = SSRandom.bytes(8)
        let lengthKey = Data(VMessCrypto.kdf(key: cmdKey, salt: VMessCrypto.headerLengthKeySalt,
                                             path: [authID, connectionNonce]).prefix(16))
        let lengthNonce = Data(VMessCrypto.kdf(key: cmdKey, salt: VMessCrypto.headerLengthNonceSalt,
                                               path: [authID, connectionNonce]).prefix(12))
        let headerKey = Data(VMessCrypto.kdf(key: cmdKey, salt: VMessCrypto.headerKeySalt,
                                             path: [authID, connectionNonce]).prefix(16))
        let headerNonce = Data(VMessCrypto.kdf(key: cmdKey, salt: VMessCrypto.headerNonceSalt,
                                               path: [authID, connectionNonce]).prefix(12))
        do {
            var lengthPlain = Data()
            appendUInt16BE(&lengthPlain, UInt16(header.count))
            let encryptedLength = try VMessCrypto.sealHeader(
                key: lengthKey, nonce: lengthNonce, plaintext: lengthPlain, aad: authID)
            let encryptedHeader = try VMessCrypto.sealHeader(
                key: headerKey, nonce: headerNonce, plaintext: header, aad: authID)
            var wire = Data()
            wire.append(authID)
            wire.append(encryptedLength)
            wire.append(connectionNonce)
            wire.append(encryptedHeader)
            return .success((wire, requestKey, requestNonce, responseHeader, option))
        } catch {
            return .failure(DialerError.transport("vmess 头加密失败：\(error)"))
        }
    }

    /// 拨到 VMess 服务端、按 `network` 包装传输、写完请求头。
    private func openTunnel(command: UInt8, address: [UInt8]?, queue: DispatchQueue,
                            completion: @escaping @Sendable (Result<Tunnel, Error>) -> Void) {
        if let configError {
            completion(.failure(DialerError.badConfig(configError)))
            return
        }
        let built: BuiltHandshake
        switch buildHandshake(command: command, address: address) {
        case .success(let value): built = value
        case .failure(let error): completion(.failure(error)); return
        }

        // mKCP（network: kcp / mkcp）：UDP 上的可靠字节流。mihomo 的
        // vmess outbound 在 `case "mkcp", "kcp"` 里用 mkcp.Dial 建流，之后
        // （可选）TLS 与 VMess 请求头都跑在这条流上——这里同一结构。
        if let mkcpOptions {
            openMKCPTunnel(built: built, options: mkcpOptions, queue: queue,
                           completion: completion)
            return
        }
        // Mekya（network: mekya）：mKCP over HTTPS 会话，传输层自带 TLS。
        if let mekyaOptions {
            openMekyaTunnel(built: built, options: mekyaOptions, queue: queue,
                            completion: completion)
            return
        }
        // gun 连接池：配置了 max-connections/min-streams/max-streams 时，
        // 底层 H2 连接按池复用（TransportLayer.openPooledGRPC）。默认路径
        // （没有任何 pool 参数）仍走下面的一次性连接。
        if network == "grpc",
           TransportLayer.grpcPoolingEnabled(config: config, maps: maps) {
            var pooledTLS = config.bool("tls")
                ? ProxyTLS.from(config: config, server: server, maps: maps) : nil
            pooledTLS?.alpn = ["h2"]
            let pooledTLSOptions = pooledTLS
            let base = GRPCBaseFactory(
                key: TransportLayer.grpcBaseKey(server: server, port: port,
                                                tls: pooledTLSOptions),
                open: { [server, port, pooledTLSOptions, net] baseQueue, done in
                    ProxyTransport.connectStream(server: server, port: port,
                                                 tls: pooledTLSOptions, net: net,
                                                 queue: baseQueue, completion: done)
                })
            TransportLayer.openPooledGRPC(
                config: config, maps: maps, server: server,
                sni: pooledTLSOptions?.serverName ?? "",
                scheme: pooledTLSOptions == nil ? "http" : "https",
                base: base, queue: queue
            ) { [weak self] wrapped in
                guard let self else { return }
                switch wrapped {
                case .failure(let error):
                    completion(.failure(error))
                case .success(let inner):
                    self.sendHandshake(inner: inner, remaining: built.handshake) { error in
                        if let error { completion(.failure(error)); return }
                        completion(.success(Tunnel(
                            stream: inner,
                            requestKey: built.requestKey,
                            requestNonce: built.requestNonce,
                            responseHeader: built.responseHeader,
                            security: self.security,
                            legacyHeader: self.alterId > 0,
                            option: built.option, legacyCFB: self.legacyCFB)))
                    }
                }
            }
            return
        }
        // TLSMirror：真 TLS 1.3 载体 + 记录层镜像；之后照常套 ws/grpc/h2/
        // http/httpupgrade（与 ShadowTLS/Restls 路径同一结构：传输层只认字节流）。
        if let tlsMirror {
            openTLSMirrorTunnel(built: built, options: tlsMirror, queue: queue,
                                completion: completion)
            return
        }
        // JLS：与 Restls / ShadowTLS / TLSMirror 同一位置，取代节点的 TLS 外层
        //（五者互斥，见 `jlsError`）。JLS 的认证在 TLS 1.3 握手层（ClientHello /
        // ServerHello.random），握手后**仍是普通 TLS 记录层**，所以之后的
        // ws/grpc/h2/http/httpupgrade 与普通 TLS 路径共用 wrapTransport。
        // SNI 必须等于服务端 `jls-config.sni`（未配置时是 `jls-config.dest`
        // 的主机名），否则服务端认证失败并回落伪装站点、客户端明确报
        // 「JLS 认证失败」。
        if let jls {
            openJLSTunnel(built: built, options: jls, queue: queue,
                          completion: completion)
            return
        }
        // Restls：取代普通 TLS 作为外层；之后照常套 ws/grpc/h2/http/
        // httpupgrade（与 ShadowTLS/REALITY 路径同一结构：传输层只认字节流）。
        if let restls {
            openRestlsTunnel(built: built, options: restls, queue: queue,
                             completion: completion)
            return
        }
        // ShadowTLS v3：取代普通 TLS 作为外层，之后照常套 ws/grpc/h2/http/
        // httpupgrade（与 REALITY 路径同一结构：传输层只认字节流）。
        if let shadowTLS {
            openShadowTunnel(built: built, config: shadowTLS, queue: queue,
                             completion: completion)
            return
        }
        // REALITY：自写 TLS 1.3 + REALITY 认证，之上直接跑 VMess（只支持裸 tcp）。
        if let reality {
            openRealityTunnel(built: built, reality: reality, queue: queue,
                              completion: completion)
            return
        }
        var tls = config.bool("tls")
            ? ProxyTLS.from(config: config, server: server, maps: maps) : nil
        if network == "grpc" || network == "h2" {
            tls?.alpn = ["h2"]
        } else if network == "ws" || network == "httpupgrade" {
            if tls?.alpn.isEmpty == true {
                tls?.alpn = ["http/1.1"]
            }
        }
        // mihomo：没有显式 servername 时，ws headers 的 Host 是 TLS SNI 的默认值。
        if network == "ws", tls != nil,
           let hostHeader = WebSocketOptions.hostHeader(config: config, maps: maps) {
            tls?.serverName = hostHeader
        }
        let tlsOptions = tls
        ProxyTransport.connectStream(server: server, port: port, tls: tlsOptions,
                                     net: net, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let base):
                self.wrapTransport(base: base, tls: tlsOptions, handshake: built.handshake,
                                   queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        completion(.failure(e))
                    case .success(let (inner, remainingHandshake)):
                        self.sendHandshake(inner: inner, remaining: remainingHandshake) { error in
                            if let error { completion(.failure(error)); return }
                            completion(.success(Tunnel(
                                stream: inner, requestKey: built.requestKey,
                                requestNonce: built.requestNonce,
                                responseHeader: built.responseHeader,
                                security: self.security,
                                legacyHeader: self.alterId > 0,
                            option: built.option, legacyCFB: self.legacyCFB)))
                        }
                    }
                }
            }
        }
    }

    /// 建链结果：传输层已包装好、VMess 请求头也已写出。
    private func makeTunnel(
        stream: ProxyStream,
        built: BuiltHandshake
    ) -> Tunnel {
        Tunnel(stream: stream, requestKey: built.requestKey,
               requestNonce: built.requestNonce,
               responseHeader: built.responseHeader,
               security: security, legacyHeader: alterId > 0,
               option: built.option, legacyCFB: legacyCFB)
    }

    /// TLSMirror：与 mihomo vmess inbound 的 `tlsmirror-config` 建链。
    ///
    /// 两层结构（见 TLSMirror.swift 文件头）：
    ///   1. 载体 TLS：与 listener 的 `tlsmirror-config.dest` 做真 TLS 1.3 握手
    ///      （记录经 listener 镜像转发给 dest），通用 TLS 修饰器在这一层生效；
    ///   2. hidden 流：AES-128-GCM 记录（primary-key 派生），VMess 请求头与
    ///      ws/grpc/h2/http/httpupgrade 传输都跑在它上面。
    ///
    /// 载体 ALPN 与 mihomo vmess 的分支一致：h2/grpc 用 h2；ws 场景下没有显式
    /// `servername` 时用 ws 的 Host 头作为 SNI（mihomo ws 分支的 serverName
    /// 取值顺序）；其余（tcp/http/httpupgrade）用节点 `alpn`，不强制。
    private func openTLSMirrorTunnel(
        built: BuiltHandshake,
        options: TLSMirrorClientOptions, queue: DispatchQueue,
        completion: @escaping @Sendable (Result<Tunnel, Error>) -> Void
    ) {
        var carrierTLS = ProxyTLS.from(config: config, server: server, maps: maps)
        switch network {
        case "h2", "grpc":
            carrierTLS.alpn = ["h2"]
        case "ws":
            let explicitName = (config["sni"] ?? config["servername"] ?? "")
                .trimmingCharacters(in: .whitespaces)
            if explicitName.isEmpty,
               let hostHeader = WebSocketOptions.hostHeader(config: config,
                                                            maps: maps),
               !hostHeader.isEmpty {
                carrierTLS.serverName = hostHeader
            }
        default:
            break
        }
        let carrier = carrierTLS
        TLSMirrorClient.connect(server: server, port: port, tls: carrier,
                                options: options, queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                // hidden 层之上就是明文字节流；transport 只认 SNI/skip 来保持
                // ws 的 Host 与 h2/grpc 的 :scheme 语义（不会再套 TLS）。
                let transportTLS = ProxyTLS(serverName: carrier.serverName,
                                            skipVerify: carrier.skipVerify,
                                            alpn: [])
                self.wrapTransport(base: base, tls: transportTLS,
                                   handshake: built.handshake, queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        base.cancel()
                        completion(.failure(e))
                    case .success(let (inner, remainingHandshake)):
                        self.sendHandshake(inner: inner,
                                           remaining: remainingHandshake) { error in
                            if let error {
                                inner.cancel()
                                completion(.failure(error))
                                return
                            }
                            completion(.success(self.makeTunnel(stream: inner,
                                                                built: built)))
                        }
                    }
                }
            }
        }
    }

    /// JLS 外层握手的 TLS 参数：与普通 TLS 路径同一套推导（JLS 认证只与
    /// 实际发出的 ClientHello 字节有关，与 ALPN 无关；这里对齐 mihomo vmess
    /// 客户端按 network 选 ALPN 的行为）。
    ///   - grpc/h2 请求 h2；http（HTTP/1.1 obfs）与 httpupgrade 请求 http/1.1；
    ///   - ws 没有显式 SNI 时用 ws headers 的 Host 作为 SNI（mihomo vmess 的
    ///     ws 分支同样用 servername || ws Host header 决定握手目标名）。
    private func jlsHandshakeTLS() -> ProxyTLS {
        var tls = ProxyTLS.from(config: config, server: server, maps: maps)
        switch network {
        case "grpc", "h2":
            tls.alpn = ["h2"]
        case "httpupgrade":
            if tls.alpn.isEmpty { tls.alpn = ["http/1.1"] }
        case "ws":
            if tls.alpn.isEmpty { tls.alpn = ["http/1.1"] }
            if let hostHeader = WebSocketOptions.hostHeader(config: config,
                                                            maps: maps) {
                tls.serverName = hostHeader
            }
        default:
            break
        }
        return tls
    }

    /// JLS：与 mihomo vmess inbound 的 `jls-config` 建链。
    ///
    /// JLS 是「真 TLS 1.3 握手 + ClientHello/ServerHello.random 的 AES-256-GCM
    /// 认证」（见 JLS.swift 文件头），握手完成后这条流上是普通 TLS 记录层，
    /// 所以 `wrapTransport` 用一份只带 SNI/skip 的 ProxyTLS 保持 ws Host 与
    /// h2/grpc 的 :scheme 语义（不会再套 TLS），与 ShadowTLS 路径同一结构。
    private func openJLSTunnel(
        built: BuiltHandshake,
        options: JLSClientOptions, queue: DispatchQueue,
        completion: @escaping @Sendable (Result<Tunnel, Error>) -> Void
    ) {
        let handshakeTLS = jlsHandshakeTLS()
        let sni = handshakeTLS.serverName.isEmpty ? server : handshakeTLS.serverName
        JLSStream(host: server, port: port, sni: sni,
                  username: options.username, password: options.password,
                  alpn: handshakeTLS.alpn) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                let transportTLS = ProxyTLS(serverName: sni,
                                            skipVerify: handshakeTLS.skipVerify,
                                            alpn: [])
                self.wrapTransport(base: base, tls: transportTLS,
                                   handshake: built.handshake, queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        base.cancel()
                        completion(.failure(e))
                    case .success(let (inner, remainingHandshake)):
                        self.sendHandshake(inner: inner,
                                           remaining: remainingHandshake) { error in
                            if let error {
                                inner.cancel()
                                completion(.failure(error))
                                return
                            }
                            completion(.success(self.makeTunnel(stream: inner,
                                                                built: built)))
                        }
                    }
                }
            }
        }
    }

    /// Restls：与伪装目标做真 TLS 1.3 握手（服务端把握手记录转发给它），
    /// 认证成功后这条流上是 Restls 记录层；之后按 `network` 套传输层再发
    /// VMess 头。ALPN 与正常 TLS 路径一致：h2/grpc 说 h2，
    /// ws/httpupgrade/http 说 http/1.1，其余用节点 `alpn`。mihomo 的 vmess
    /// 在 ws 分支里也用 ws 的 Host 头决定 Restls 的 SNI，这里保持一致。
    private func openRestlsTunnel(
        built: BuiltHandshake,
        options: RestlsClientOptions, queue: DispatchQueue,
        completion: @escaping @Sendable (Result<Tunnel, Error>) -> Void
    ) {
        let tls = ProxyTLS.from(config: config, server: server, maps: maps)
        var sni = tls.serverName
        if network == "ws",
           let hostHeader = WebSocketOptions.hostHeader(config: config, maps: maps) {
            sni = hostHeader
        }
        var alpn = tls.alpn
        switch network {
        case "h2", "grpc": alpn = ["h2"]
        case "ws", "httpupgrade", "http": alpn = ["http/1.1"]
        default: break
        }
        let restlsTLS = ProxyTLS(serverName: sni, skipVerify: tls.skipVerify,
                                 alpn: alpn)
        RestlsStream(host: server, port: port, sni: sni, options: options,
                     alpn: alpn, skipVerify: tls.skipVerify, queue: queue) {
            [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                self.wrapTransport(base: base, tls: restlsTLS,
                                   handshake: built.handshake, queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        base.cancel()
                        completion(.failure(e))
                    case .success(let (inner, remainingHandshake)):
                        self.sendHandshake(inner: inner,
                                           remaining: remainingHandshake) { error in
                            if let error {
                                inner.cancel()
                                completion(.failure(error))
                                return
                            }
                            completion(.success(self.makeTunnel(stream: inner,
                                                                built: built)))
                        }
                    }
                }
            }
        }
    }

    /// ShadowTLS v3：外层握手到掩蔽站点，之后按 `network` 套传输层再发 VMess 头。
    private func openShadowTunnel(
        built: BuiltHandshake,
        config: ShadowTLSClientOptions, queue: DispatchQueue,
        completion: @escaping @Sendable (Result<Tunnel, Error>) -> Void
    ) {
        ShadowTLSStream.connect(host: server, port: port, sni: config.host,
                                password: config.password, version: config.version,
                                skipVerify: config.skipVerify, queue: queue) {
            [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                // 内层 ws/grpc/h2/http/httpupgrade 与普通 TLS 路径共用同一套
                // 封装；传一份只带 SNI/skip 的 ProxyTLS 让 Host 与 :scheme
                // 保持 TLS 语义（没有修饰器，不会触发 BoringTLS）。
                let shadowTLSValue = ProxyTLS(serverName: config.host,
                                              skipVerify: config.skipVerify,
                                              alpn: [])
                self.wrapTransport(base: base, tls: shadowTLSValue,
                                   handshake: built.handshake, queue: queue) { wrapped in
                    switch wrapped {
                    case .failure(let e):
                        completion(.failure(e))
                    case .success(let (inner, remainingHandshake)):
                        self.sendHandshake(inner: inner, remaining: remainingHandshake) { error in
                            if let error { completion(.failure(error)); return }
                            completion(.success(self.makeTunnel(stream: inner, built: built)))
                        }
                    }
                }
            }
        }
    }

    /// REALITY：自写 TLS 1.3 握手完成后直接发 VMess 请求头（裸 tcp）。
    private func openRealityTunnel(
        built: BuiltHandshake,
        reality: RealityConfig, queue: DispatchQueue,
        completion: @escaping @Sendable (Result<Tunnel, Error>) -> Void
    ) {
        let sni = reality.serverName.isEmpty ? server : reality.serverName
        let once = OnceFlag()
        ProxyTransport.connectRealityStream(host: server, port: port, sni: sni,
                                            publicKey: reality.publicKey,
                                            shortId: reality.shortId.isEmpty ? nil : reality.shortId,
                                            alpn: realityALPN,
                                            queue: queue) { [weak self] tls, error in
            guard let self, once.fire() else { return }
            if let error {
                queue.async { completion(.failure(error)) }
                return
            }
            let adapter = RealityTLSProxyStream(stream: tls, queue: queue)
            tls.sendBytes(built.handshake) { error in
                if let error {
                    tls.cancel()
                    queue.async { completion(.failure(error)) }
                    return
                }
                queue.async {
                    completion(.success(self.makeTunnel(stream: adapter, built: built)))
                }
            }
        }
    }

    /// mKCP：建 UDP/KCP 流（可选叠系统 TLS），然后发 VMess 请求头。
    ///
    /// mKCP 没有自己的连接握手：`MKCP.open` 在 UDP socket ready 后即返回，
    /// 首包/错误 seed 的失败由 MKCP 的 8 秒首包超时给出明确错误。
    private func openMKCPTunnel(
        built: BuiltHandshake,
        options: MKCPOptions, queue: DispatchQueue,
        completion: @escaping @Sendable (Result<Tunnel, Error>) -> Void
    ) {
        MKCP.open(server: server, port: port, options: options, queue: queue) {
            [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                let finish: @Sendable (ProxyStream) -> Void = { inner in
                    self.sendHandshake(inner: inner, remaining: built.handshake) { error in
                        if let error {
                            inner.cancel()
                            completion(.failure(error))
                            return
                        }
                        completion(.success(Tunnel(
                            stream: inner, requestKey: built.requestKey,
                            requestNonce: built.requestNonce,
                            responseHeader: built.responseHeader,
                            security: self.security,
                            legacyHeader: self.alterId > 0,
                            option: built.option, legacyCFB: self.legacyCFB)))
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

    /// Mekya：建 HTTPS 会话（传输层自带 TLS），然后发 VMess 请求头。
    ///
    /// `Mekya.open` 在第一个 HTTP 200（传输层就绪）后才回调成功，所以
    /// TLS/URL/HTTP 层的问题在 `connect` 阶段就明确失败；seed/header 与服务端
    /// 不一致由 mKCP 的 10 秒首包超时给出明确错误，不会让上层一直等。
    private func openMekyaTunnel(
        built: BuiltHandshake,
        options: MekyaOptions, queue: DispatchQueue,
        completion: @escaping @Sendable (Result<Tunnel, Error>) -> Void
    ) {
        var tls = ProxyTLS.from(config: config, server: server, maps: maps)
        if tls.alpn.isEmpty { tls.alpn = ["h2", "http/1.1"] }
        Mekya.open(server: server, port: port, options: options,
                   tls: tls, queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let inner):
                self.sendHandshake(inner: inner, remaining: built.handshake) { error in
                    if let error {
                        inner.cancel()
                        completion(.failure(error))
                        return
                    }
                    completion(.success(Tunnel(
                        stream: inner, requestKey: built.requestKey,
                        requestNonce: built.requestNonce,
                        responseHeader: built.responseHeader,
                        security: self.security,
                        legacyHeader: self.alterId > 0,
                            option: built.option, legacyCFB: self.legacyCFB)))
                }
            }
        }
    }

    /// 发送还没进 HTTP 请求的 VMess 握手字节。
    private func sendHandshake(inner: ProxyStream, remaining: Data,
                               completion: @escaping @Sendable (Error?) -> Void) {
        // early data / http 伪装已经把整个握手放进 HTTP 请求，这里可能为空；
        // 不能再发一次，否则服务端会把重复的 VMess 头当数据。
        guard !remaining.isEmpty else { completion(nil); return }
        inner.send(remaining) { error in
            if let error {
                completion(DialerError.transport("vmess 请求头发送失败：\(error)"))
            } else {
                completion(nil)
            }
        }
    }

    // MARK: - UDP

    /// UDP 出口：一个 flow（固定目标）一条 VMess 连接。
    ///
    /// mihomo 的 vmess outbound 默认（没开 `xudp` / `packet-addr`）用 sing-vmess
    /// 的 `DialPacketConn`，也就是 CommandUDP；只有 `xudp: true` 才走 CommandMux
    /// 上的 XUDP 关联。这里按同样语义选择，不因为节点的 xudp 字段被忽略而一律
    /// 拿 TCP 兜底（VMess 的 UDP 和 TCP 命令是两条不同的握手路径）。
    ///
    /// `udp` 开关本身不在这里判断：仓库其他原生实现（trojan/vless）同样不看
    /// 这个字段，是否给节点下发 UDP 流量由引擎/规则决定。
    func udpTransport(host: String, port targetPort: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil, !server.isEmpty, port > 0 else { return nil }
        guard VLESSUUID.bytes(uuid) != nil else { return nil }

        let semaphore = DispatchSemaphore(value: 0)
        let box = VMessUDPTransportBox()
        let udpQueue = DispatchQueue(label: "vmess.udp")
        if xudp {
            if muxEnabled, let pool = vmessMuxPool {
                // VM-1 + XUDP：关联挂在 mux 池的物理连接上（与 VLESS 一致）。
                pool.openXUDP(host: host, port: targetPort, queue: udpQueue) { result in
                    if case .success(let transport) = result {
                        box.transport = transport
                    }
                    semaphore.signal()
                }
            } else {
                openTunnel(command: Self.commandMux, address: nil, queue: udpQueue) { [self] result in
                    if case .success(let tunnel) = result {
                        box.transport = openMuxXUDPVia(
                            tunnel: tunnel, host: host, port: targetPort, queue: udpQueue)
                    }
                    semaphore.signal()
                }
            }
        } else if Self.packetAddrEnabled(config: config) {
            // VM-2 packet-addr：物理目标固定 sp.packet-addr.v2fly.arpa:443，
            // 每包在负载前加 sing packetaddr 地址前缀（见 VMessPacketAddrTransport）。
            openTunnel(command: Self.commandUDP,
                       address: V2RayAddress.encode(
                           host: Self.packetAddrMagicHost, port: 443),
                       queue: udpQueue) { [self] result in
                if case .success(let tunnel) = result {
                    let inner: UDPFlowTransport = needsFramedUDPTransport
                        ? VMessFramedUDPTransport(
                            tunnel: tunnel,
                            targetHost: Self.packetAddrMagicHost,
                            targetPort: 443)
                        : VMessCommandUDPTransport(
                            tunnel: tunnel,
                            targetHost: Self.packetAddrMagicHost,
                            targetPort: 443)
                    box.transport = VMessPacketAddrTransport(inner: inner)
                }
                semaphore.signal()
            }
        } else {
            guard let address = V2RayAddress.encode(host: host, port: targetPort) else {
                return nil
            }
            openTunnel(command: Self.commandUDP, address: address, queue: udpQueue) { [self] result in
                if case .success(let tunnel) = result {
                    box.transport = needsFramedUDPTransport
                        ? VMessFramedUDPTransport(
                            tunnel: tunnel, targetHost: host, targetPort: targetPort)
                        : VMessCommandUDPTransport(
                            tunnel: tunnel, targetHost: host, targetPort: targetPort)
                }
                semaphore.signal()
            }
        }
        guard semaphore.wait(timeout: .now() + 8) == .success else { return nil }
        return box.transport
    }

    /// sing-vmess packetaddr 的 magic 目标（packetaddr.SeqPacketMagicAddress）。
    static let packetAddrMagicHost = "sp.packet-addr.v2fly.arpa"

    /// 链式 UDP：base 到达 VMess 服务器后发 CommandUDP / mux 握手，再在
    /// tunnel 上建 CommandUDP 或 XUDP transport。暂支持 tcp（含普通 TLS），
    /// REALITY/ws/grpc/h2/httpupgrade/mKCP/Mekya 明确拒绝。
    func udpTransportOver(base: ProxyStream, host: String, port targetPort: UInt16,
                          queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil, !server.isEmpty, port > 0,
              VLESSUUID.bytes(uuid) != nil,
              reality == nil,
              network == "tcp" || network.isEmpty
        else { base.cancel(); return nil }

        let packetAddr = Self.packetAddrEnabled(config: config)
        let command = xudp ? Self.commandMux : Self.commandUDP
        let address: [UInt8]?
        if xudp {
            address = nil
        } else if packetAddr {
            address = V2RayAddress.encode(host: Self.packetAddrMagicHost, port: 443)
        } else {
            address = V2RayAddress.encode(host: host, port: targetPort)
        }
        if !xudp, address == nil { base.cancel(); return nil }
        let built: BuiltHandshake
        switch buildHandshake(command: command, address: address) {
        case .failure:
            base.cancel(); return nil
        case .success(let value):
            built = value
        }

        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var transport: UDPFlowTransport? }
        let box = Box()
        let finish: @Sendable (ProxyStream) -> Void = { [self] stream in
            stream.send(built.handshake) { error in
                if error != nil {
                    stream.cancel()
                    sem.signal()
                    return
                }
                let tunnel = self.makeTunnel(stream: stream, built: built)
                if self.xudp {
                    box.transport = self.openMuxXUDPVia(
                        tunnel: tunnel, host: host, port: targetPort, queue: queue)
                } else if packetAddr {
                    let inner: UDPFlowTransport = self.needsFramedUDPTransport
                        ? VMessFramedUDPTransport(
                            tunnel: tunnel,
                            targetHost: Self.packetAddrMagicHost,
                            targetPort: 443)
                        : VMessCommandUDPTransport(
                            tunnel: tunnel,
                            targetHost: Self.packetAddrMagicHost,
                            targetPort: 443)
                    box.transport = VMessPacketAddrTransport(inner: inner)
                } else if self.needsFramedUDPTransport {
                    box.transport = VMessFramedUDPTransport(
                        tunnel: tunnel, targetHost: host, targetPort: targetPort)
                } else {
                    box.transport = VMessCommandUDPTransport(
                        tunnel: tunnel, targetHost: host, targetPort: targetPort)
                }
                sem.signal()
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
                    finish(stream)
                }
            }
        } else {
            finish(base)
        }
        _ = sem.wait(timeout: .now() + 10)
        return box.transport
    }

    private final class VMessUDPTransportBox: @unchecked Sendable {
        var transport: UDPFlowTransport?
    }

    /// 把底层字节流包装成当前 `network` 需要的传输。
    /// 返回「包装后的流」和「还没发送的 VMess 握手字节」：
    /// - 普通 ws/grpc/tcp/h2：握手完全留给 VMessStream 发；
    /// - ws early data / httpupgrade：前 N 字节已进 HTTP 请求，只返回剩余；
    /// - http（HTTP/2 PUT）：握手作为流的 DATA，返回完整握手。
    private func wrapTransport(base: ProxyStream, tls: ProxyTLS?, handshake: Data,
                               queue: DispatchQueue,
                               completion: @escaping @Sendable
                               (Result<(ProxyStream, Data), Error>) -> Void) {
        let sni = tls?.serverName ?? ""
        let scheme = tls == nil ? "http" : "https"
        let ws = WebSocketOptions.make(config: config, maps: maps,
                                       server: server, sni: sni)
        let early = earlyData

        // ws 的 early data 由 TransportLayer → WebSocket 的懒握手流统一处理，
        // 三种协议共用一份实现（见 WebSocketEarlyDataStream）。
        if network == "httpupgrade" || (network == "ws" && isHTTPUpgrade) {
            VMessHTTPUpgrade.open(conn: base, path: ws.path, host: ws.host,
                                  headers: ws.headers,
                                  handshake: handshake,
                                  maxEarlyData: early.max,
                                  headerName: early.headerName,
                                  queue: queue, completion: completion)
            return
        }
        if network == "http" {
            // mihomo/sing-box 的 HTTP/1.1 obfs：首包是 HTTP 请求 body，
            // 响应头之后直接是 VMess 字节流；不是 h2 PUT。
            let opts = httpObfsOptions
            VMessHTTP11.open(conn: base, method: opts.method, path: opts.path,
                             host: opts.host, headers: opts.headers,
                             handshake: handshake, queue: queue,
                             completion: completion)
            return
        }

        TransportLayer.wrap(conn: base, config: config, maps: maps,
                            server: server, sni: sni, scheme: scheme,
                            queue: queue) { wrapped in
            switch wrapped {
            case .success(let stream): completion(.success((stream, handshake)))
            case .failure(let error): completion(.failure(error))
            }
        }
    }
}

/// VMess 响应头。AEAD 是两段 AEAD 记录（长度 + 头），alterId>0 的旧认证是
/// 4 字节 AES-128-CFB 明文头（第 1 字节必须回显请求头里的 responseHeader，
/// 第 4 字节是可选地址长度，目前服务端总是 0）。TCP 与 UDP 命令的响应头
/// 格式相同，所以两种读法共用这一份实现。
enum VMessResponseHeader {
    enum Outcome {
        /// 响应头读完，后面是数据记录。
        case ok
        /// 对端在响应头之前就干净关闭了。
        case eof
    }

    static func read(stream: ProxyStream, requestKey: Data, requestNonce: Data,
                     legacyHeader: Bool, responseHeader: UInt8,
                     completion: @escaping @Sendable (Result<Outcome, Error>) -> Void) {
        if legacyHeader {
            readLegacy(stream: stream, requestKey: requestKey,
                       requestNonce: requestNonce, responseHeader: responseHeader,
                       completion: completion)
        } else {
            readAEAD(stream: stream, requestKey: requestKey,
                     requestNonce: requestNonce, completion: completion)
        }
    }

    private static func readAEAD(
        stream: ProxyStream, requestKey: Data, requestNonce: Data,
        completion: @escaping @Sendable (Result<Outcome, Error>) -> Void
    ) {
        // 响应方向密钥：AEAD 版是 SHA256 前 16 字节。
        let responseKey = Data(SHA256.hash(data: requestKey)).prefix(16)
        let responseNonce = Data(SHA256.hash(data: requestNonce)).prefix(16)
        StreamRead.exactly(stream: stream, 2 + 16) { first in
            switch first {
            case .failure(let error):
                completion(.failure(error))
            case .success(.none):
                completion(.success(.eof))
            case .success(.some(let lengthRecord)):
                do {
                    let lengthKey = Data(VMessCrypto.kdf(
                        key: responseKey,
                        salt: VMessCrypto.responseLengthKeySalt).prefix(16))
                    let lengthNonce = Data(VMessCrypto.kdf(
                        key: responseNonce,
                        salt: VMessCrypto.responseLengthNonceSalt).prefix(12))
                    let plain = try VMessCrypto.openHeader(
                        key: lengthKey, nonce: lengthNonce,
                        sealed: lengthRecord, aad: Data())
                    guard plain.count == 2 else {
                        throw DialerError.transport("vmess 响应头长度字段错误")
                    }
                    let headerLength = Int(plain[plain.startIndex]) << 8
                        | Int(plain[plain.startIndex + 1])
                    guard headerLength > 0, headerLength <= 4096 else {
                        throw DialerError.transport(
                            "vmess 响应头长度非法：\(headerLength)")
                    }
                    StreamRead.exactly(stream: stream, headerLength + 16) { second in
                        switch second {
                        case .failure(let error):
                            completion(.failure(error))
                        case .success(.none):
                            completion(.failure(
                                DialerError.transport("vmess 响应头不完整")))
                        case .success(.some(let headerRecord)):
                            do {
                                let headerKey = Data(VMessCrypto.kdf(
                                    key: responseKey,
                                    salt: VMessCrypto.responseKeySalt).prefix(16))
                                let headerNonce = Data(VMessCrypto.kdf(
                                    key: responseNonce,
                                    salt: VMessCrypto.responseNonceSalt).prefix(12))
                                _ = try VMessCrypto.openHeader(
                                    key: headerKey, nonce: headerNonce,
                                    sealed: headerRecord, aad: Data())
                                // 响应头内容（option/cmd/错误信息）目前不需要，
                                // 解密成功即可；后续数据用响应密钥解。
                                completion(.success(.ok))
                            } catch {
                                completion(.failure(error))
                            }
                        }
                    }
                } catch {
                    completion(.failure(error))
                }
            }
        }
    }

    private static func readLegacy(
        stream: ProxyStream, requestKey: Data, requestNonce: Data,
        responseHeader: UInt8,
        completion: @escaping @Sendable (Result<Outcome, Error>) -> Void
    ) {
        // 旧认证的响应密钥是 MD5（AEAD 版是 SHA256 前 16 字节）。
        let responseKey = Data(Insecure.MD5.hash(data: requestKey))
        let responseNonce = Data(Insecure.MD5.hash(data: requestNonce))
        guard let cfb = SSRCFB(key: responseKey, iv: responseNonce, encrypt: false) else {
            completion(.failure(DialerError.transport("vmess 旧响应头初始化失败")))
            return
        }
        StreamRead.exactly(stream: stream, 4) { first in
            switch first {
            case .failure(let error):
                completion(.failure(error))
            case .success(.none):
                completion(.success(.eof))
            case .success(.some(let header)):
                let plain = cfb.process(header)
                guard plain.count == 4,
                      plain[plain.startIndex] == responseHeader else {
                    completion(.failure(
                        DialerError.transport("vmess 旧响应头校验失败")))
                    return
                }
                let extra = Int(plain[plain.startIndex + 3])
                guard extra > 0 else {
                    completion(.success(.ok))
                    return
                }
                // 旧协议里可能跟一段地址；它和响应头共用同一条 CFB 流。
                StreamRead.exactly(stream: stream, extra) { more in
                    switch more {
                    case .failure(let error):
                        completion(.failure(error))
                    case .success(.none):
                        completion(.failure(
                            DialerError.transport("vmess 旧响应头地址不完整")))
                    case .success(.some(let bytes)):
                        _ = cfb.process(bytes)
                        completion(.success(.ok))
                    }
                }
            }
        }
    }
}

/// SHAKE128（Xray/sing-vmess chunk masking 与 global padding 的长度掩码
/// 与填充长度来源）：以方向 nonce 为种子 absorb，逐 chunk 顺序取 u16。
/// CryptoKit 无 SHAKE 接口，这里按 Keccak-f1600 海绵（rate 168、后缀
/// 0x1F）实现并对 python hashlib.shake_128 向量验证。
private struct VMessShake128 {
    private static let rate = 168
    private var state = [UInt64](repeating: 0, count: 25)
    private var absorbPos = 0
    private var squeezePos = 0
    private var squeezing = false

    init(seed: Data) {
        absorb(seed)
        // pad10*1 with SHAKE suffix 1111: 在 absorbPos 处放 0x1F，
        // rate 最后一个字节最高位放 1。
        state[absorbPos / 8] ^= UInt64(0x1F) << UInt64((absorbPos % 8) * 8)
        let last = Self.rate - 1
        state[last / 8] ^= UInt64(0x80) << UInt64((last % 8) * 8)
        permute()
        squeezing = true
        squeezePos = 0
    }

    private mutating func absorb(_ data: Data) {
        for byte in data {
            state[absorbPos / 8] ^= UInt64(byte) << UInt64((absorbPos % 8) * 8)
            absorbPos += 1
            if absorbPos == Self.rate {
                permute()
                absorbPos = 0
            }
        }
    }

    mutating func nextBytes(_ count: Int) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(count)
        while out.count < count {
            if squeezePos == Self.rate {
                permute()
                squeezePos = 0
            }
            let lane = state[squeezePos / 8]
            let shift = UInt64((squeezePos % 8) * 8)
            out.append(UInt8(truncatingIfNeeded: lane >> shift))
            squeezePos += 1
        }
        return out
    }

    mutating func nextU16() -> UInt16 {
        let b = nextBytes(2)
        return UInt16(b[0]) << 8 | UInt16(b[1])
    }

    private static let roundConstants: [UInt64] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
        0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
        0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
        0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
        0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
        0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
        0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]

    /// rho 偏移，lane 索引 x + 5*y。
    private static let rhoOffsets: [UInt64] = [
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14,
    ]

    private static func rotl(_ x: UInt64, _ n: UInt64) -> UInt64 {
        n == 0 ? x : (x << n) | (x >> (64 - n))
    }

    private mutating func permute() {
        for round in 0..<24 {
            // θ
            var c = [UInt64](repeating: 0, count: 5)
            for x in 0..<5 {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            }
            var d = [UInt64](repeating: 0, count: 5)
            for x in 0..<5 {
                d[x] = c[(x + 4) % 5] ^ Self.rotl(c[(x + 1) % 5], 1)
            }
            for y in 0..<5 {
                for x in 0..<5 {
                    state[x + 5 * y] ^= d[x]
                }
            }
            // ρ 与 π
            var b = [UInt64](repeating: 0, count: 25)
            for y in 0..<5 {
                for x in 0..<5 {
                    let src = x + 5 * y
                    let dst = y + 5 * ((2 * x + 3 * y) % 5)
                    b[dst] = Self.rotl(state[src], Self.rhoOffsets[src])
                }
            }
            // χ
            for y in 0..<5 {
                for x in 0..<5 {
                    state[x + 5 * y] = b[x + 5 * y]
                        ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y])
                }
            }
            // ι
            state[0] ^= Self.roundConstants[round]
        }
    }
}

// VMess 旧数据层（aes-128-cfb）的 CFB 流直接复用 SSRCFB：Go 的
// `cipher.NewCFBEncrypter` 是 CFB128（整块反馈），与 CommonCrypto
// kCCModeCFB / OpenSSL aes-128-cfb 逐字节一致（已用 Go 标准库向量
// 对拍）；注意不是 kCCModeCFB8（每字节反馈，与 Go 不一致）。

/// VMess 的字节流：请求头一次写出，响应头延迟到第一次 receive 再读。
///
/// inner 是下层传输：非 ws 时是系统 TLS / BoringTLS 字节流，ws 时是 WebSocketStream。
final class VMessStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let work = DispatchQueue(label: "vmess.stream.work")
    private let requestKey: Data
    private let requestNonce: Data
    private let security: VMessSecurity
    private let legacyHeader: Bool
    private let responseHeader: UInt8

    private let sendSymmetricKey: SymmetricKey?
    private let recvSymmetricKey: SymmetricKey?
    private var sendNonce: VMessNonce
    private var recvNonce: VMessNonce

    // VM-2 数据层选项（由请求头 option 位驱动，见 declaredOption）。
    private let option: UInt8
    private let legacyCFB: Bool
    private var chunkMasking: Bool { option & 0x04 != 0 }
    private var globalPadding: Bool { option & 0x08 != 0 }
    private var authenticatedLength: Bool { option & 0x10 != 0 }
    private var sendShake: VMessShake128?
    private var recvShake: VMessShake128?
    // authenticated-length 的长度 AEAD：key = KDF16(requestKey, "auth_len")，
    // nonce 种子两方向都用 requestNonce（Xray client.go/server.go 一致），
    // 每方向独立计数器。ChaCha 时密钥再经 GenerateChacha20Poly1305Key 展开。
    private let sendAuthLenKey: SymmetricKey?
    private let recvAuthLenKey: SymmetricKey?
    private var sendAuthLenNonce: VMessNonce
    private var recvAuthLenNonce: VMessNonce
    // aes-128-cfb 旧数据层 CFB 流（SSRCFB = Go CFB128，见文件内说明）。
    private let sendCFB: SSRCFB?
    private let recvCFB: SSRCFB?
    private var pendingPaddingLength = 0

    private var inbound = Data()
    private var inboundOffset = 0
    private var rawRx = Data()
    private var rawRxOffset = 0
    private var rawRxEOF = false
    private var pendingChunkLength: Int? = nil
    private var eof = false
    private var closed = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0

    private var reading = false
    private var responseHeaderRead = false
    private var started = false

    private static let highWatermark = 1024 * 1024
    private static let readChunkSize = 256 * 1024

    private var inboundAvailable: Int { inbound.count - inboundOffset }
    private var rawRxAvailable: Int { rawRx.count - rawRxOffset }
    private static let maxChunk = 15000

    var onFailure: ((Error) -> Void)? {
        get { inner.onFailure }
        set { inner.onFailure = newValue }
    }

    init(inner: ProxyStream, requestKey: Data, requestNonce: Data,
         security: VMessSecurity, legacyHeader: Bool, responseHeader: UInt8,
         option: UInt8 = 0x01, legacyCFB: Bool = false) {
        self.inner = inner
        self.requestKey = requestKey
        self.requestNonce = requestNonce
        self.security = security
        self.legacyHeader = legacyHeader
        self.responseHeader = responseHeader
        self.option = option
        self.legacyCFB = legacyCFB
        let respKey: Data
        let respNonce: Data
        if legacyHeader {
            // 旧认证的响应密钥是 MD5（AEAD 版是 SHA256 前 16 字节）。
            respKey = Data(Insecure.MD5.hash(data: requestKey))
            respNonce = Data(Insecure.MD5.hash(data: requestNonce))
        } else {
            respKey = Data(SHA256.hash(data: requestKey)).prefix(16)
            respNonce = Data(SHA256.hash(data: requestNonce)).prefix(16)
        }
        if let cipher = security.dataCipher, !legacyCFB {
            self.sendSymmetricKey = VMessCrypto.dataSymmetricKey(cipher, key: requestKey)
            self.recvSymmetricKey = VMessCrypto.dataSymmetricKey(cipher, key: respKey)
        } else {
            self.sendSymmetricKey = nil
            self.recvSymmetricKey = nil
        }
        self.sendNonce = VMessNonce(requestNonce)
        self.recvNonce = VMessNonce(respNonce)
        // VM-2：masking/padding/authenticated-length 只对 AEAD 数据层生效；
        // shake 种子是方向 nonce（上行 requestNonce、下行 respNonce），
        // masking 与 padding 共用同一条 shake 序列（每 chunk 先抽 padding
        // 再抽 mask，与 Xray AuthenticationWriter/Reader 一致）。
        let masking = option & 0x04 != 0
        let padding = option & 0x08 != 0
        let authLen = option & 0x10 != 0
        if !legacyCFB, masking || padding {
            self.sendShake = VMessShake128(seed: requestNonce)
            self.recvShake = VMessShake128(seed: respNonce)
        } else {
            self.sendShake = nil
            self.recvShake = nil
        }
        if !legacyCFB, authLen, let cipher = security.dataCipher {
            let authLenKey = Data(VMessCrypto.kdf(key: requestKey,
                                                  salt: "auth_len").prefix(16))
            let key = VMessCrypto.dataSymmetricKey(cipher, key: authLenKey)
            self.sendAuthLenKey = key
            self.recvAuthLenKey = key
        } else {
            self.sendAuthLenKey = nil
            self.recvAuthLenKey = nil
        }
        self.sendAuthLenNonce = VMessNonce(requestNonce)
        self.recvAuthLenNonce = VMessNonce(requestNonce)
        if legacyCFB {
            self.sendCFB = SSRCFB(key: requestKey, iv: requestNonce, encrypt: true)
            self.recvCFB = SSRCFB(key: respKey, iv: respNonce, encrypt: false)
        } else {
            self.sendCFB = nil
            self.recvCFB = nil
        }
    }

    // MARK: - 建链

    /// 请求头已经由拨号器写完；这里只启动读循环，响应头在第一次 receive 时读。
    func start() {
        work.async {
            guard !self.started else { return }
            self.started = true
            self.pump()
        }
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(failure); return }
            if self.closed { completion(DialerError.transport("流已关闭")); return }
            guard !data.isEmpty else { completion(nil); return }

            // aes-128-cfb 旧数据层：每 chunk 是 len(2) || fnv1a(4) || 明文，
            // 整段走一条 CFB 流（长度字段在加密流内，不 masking——sing-vmess
            // 对 legacy 只声明 ChunkStream）。分块上限 15000 与 AEAD 路径一致。
            if self.legacyCFB {
                guard let sendCFB = self.sendCFB else {
                    completion(DialerError.transport("vmess aes-128-cfb 初始化失败"))
                    return
                }
                var plain = Data()
                var offset = 0
                while offset < data.count {
                    let n = min(data.count - offset, Self.maxChunk)
                    let start = data.startIndex + offset
                    offset += n
                    let chunk = data[start..<(start + n)]
                    var head = Data()
                    appendUInt16BE(&head, UInt16(4 + n))
                    appendUInt32BE(&head, VMessCrypto.fnv1a32(Data(chunk)))
                    plain.append(head)
                    plain.append(chunk)
                }
                self.inner.send(sendCFB.process(plain)) { err in
                    completion(err.map { DialerError.transport("vmess 发送失败：\($0)") })
                }
                return
            }

            guard let cipher = self.security.dataCipher,
                  let sendKey = self.sendSymmetricKey else {
                self.inner.send(data, completion: completion)
                return
            }
            let chunks = (data.count + Self.maxChunk - 1) / Self.maxChunk
            var out = Data()
            out.reserveCapacity(data.count + chunks * 18)
            var offset = 0
            do {
                while offset < data.count {
                    let n = min(data.count - offset, Self.maxChunk)
                    let start = data.startIndex + offset
                    offset += n
                    // global padding 先抽（与 masking 共用同一 shake 时
                    // 顺序是 padding 在前、mask 在后；authlen 时只抽 padding）。
                    var paddingLen = 0
                    if self.globalPadding {
                        paddingLen = Int(self.sendShake?.nextU16() ?? 0) % 64
                    }
                    // AES-128-GCM / ChaCha20-Poly1305 密文+tag 长度恒等于 n + 16
                    var sealed = Data()
                    try VMessCrypto.seal(cipher, key: sendKey, nonce: &self.sendNonce,
                                         plaintext: data[start..<(start + n)], into: &sealed)
                    let total = sealed.count + paddingLen
                    if self.authenticatedLength, let authKey = self.sendAuthLenKey {
                        // 长度字段是 AEAD 密封的 18B：明文 = total - 16。
                        var lenPlain = Data()
                        appendUInt16BE(&lenPlain, UInt16(total - 16))
                        var lenSealed = Data()
                        try VMessCrypto.seal(cipher, key: authKey,
                                             nonce: &self.sendAuthLenNonce,
                                             plaintext: lenPlain, into: &lenSealed)
                        out.append(lenSealed)
                    } else if self.chunkMasking {
                        let mask = self.sendShake?.nextU16() ?? 0
                        appendUInt16BE(&out, UInt16(total) ^ mask)
                    } else {
                        appendUInt16BE(&out, UInt16(total))
                    }
                    out.append(sealed)
                    if paddingLen > 0 {
                        out.append(SSRandom.bytes(paddingLen))
                    }
                }
            } catch {
                completion(DialerError.transport("vmess 加密失败：\(error)"))
                return
            }
            self.inner.send(out) { err in
                completion(err.map { DialerError.transport("vmess 发送失败：\($0)") })
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            if self.inboundAvailable > 0 {
                let chunk = self.consumeInbound(maximumLength: max(1, maximumLength))
                completion(chunk, false, nil)
                self.pump()
                return
            }
            if let failure = self.failure { completion(nil, false, failure); return }
            if self.eof {
                completion(nil, true, nil)
                return
            }
            if self.closed {
                completion(nil, false, DialerError.transport("流已关闭"))
                return
            }
            self.pendingReceive = completion
            self.pendingMaximum = max(1, maximumLength)
            self.pump()
        }
    }

    func finishSend() {
        inner.finishSend()
    }

    func cancel() {
        work.async {
            self.closed = true
            let pending = self.pendingReceive
            self.pendingReceive = nil
            self.pendingMaximum = 0
            self.inner.cancel()
            pending?(nil, false, DialerError.transport("流已关闭"))
        }
    }

    // MARK: - 收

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
        if responseHeaderRead && security != .none {
            drainRaw()
        }
        guard !closed, failure == nil, !eof, !reading else { return }
        if pendingReceive == nil && inboundAvailable >= Self.highWatermark { return }
        if responseHeaderRead && security == .none && pendingMaximum <= 0 { return }
        reading = true
        if !responseHeaderRead {
            readResponseHeader()
        } else {
            readData()
        }
    }

    /// 响应头由共用的 `VMessResponseHeader` 读，TCP/UDP 两种命令的格式相同。
    private func readResponseHeader() {
        VMessResponseHeader.read(stream: inner, requestKey: requestKey,
                                 requestNonce: requestNonce,
                                 legacyHeader: legacyHeader,
                                 responseHeader: responseHeader) { [weak self] result in
            guard let self else { return }
            self.work.async {
                self.reading = false
                switch result {
                case .failure(let error):
                    self.fail(error)
                case .success(.eof):
                    self.eof = true
                    self.deliver()
                case .success(.ok):
                    self.responseHeaderRead = true
                    self.pump()
                }
            }
        }
    }

    private func drainRaw() {
        if legacyCFB {
            drainLegacyRaw()
            return
        }
        guard let cipher = security.dataCipher, let recvKey = recvSymmetricKey else { return }
        var produced = false
        let sizeBytes = authenticatedLength ? 18 : 2
        loop: while !closed && failure == nil && !eof {
            if let length = pendingChunkLength {
                guard let record = takeRawSlice(length) else {
                    if rawRxEOF {
                        fail(DialerError.transport("vmess 数据块被截断"))
                    }
                    break loop
                }
                pendingChunkLength = nil
                let paddingLen = pendingPaddingLength
                pendingPaddingLength = 0
                do {
                    let sealed = record.prefix(record.count - paddingLen)
                    let plain = try VMessCrypto.open(cipher, key: recvKey,
                                                     nonce: &recvNonce, sealed: sealed)
                    if !plain.isEmpty {
                        if inboundOffset == inbound.count {
                            inbound = plain
                            inboundOffset = 0
                        } else {
                            inbound.append(plain)
                        }
                        produced = true
                    }
                } catch {
                    fail(error)
                    break loop
                }
            } else {
                guard let lengthBytes = takeRawSlice(sizeBytes) else {
                    if rawRxEOF {
                        if rawRxAvailable > 0 {
                            fail(DialerError.transport("vmess 长度头被截断"))
                        } else {
                            eof = true
                        }
                    }
                    break loop
                }
                // 每 chunk 先抽 padding（与 masking 共用 shake 时在 mask 前），
                // 再解长度（masking 抽 mask / authenticated-length 开长度 AEAD）。
                let paddingLen = globalPadding
                    ? Int(recvShake?.nextU16() ?? 0) % 64 : 0
                let total: Int
                if authenticatedLength {
                    guard let authKey = recvAuthLenKey else {
                        fail(DialerError.transport("vmess authenticated-length 未初始化"))
                        break loop
                    }
                    do {
                        let plain = try VMessCrypto.open(
                            cipher, key: authKey, nonce: &recvAuthLenNonce,
                            sealed: Data(lengthBytes))
                        guard plain.count == 2 else {
                            fail(DialerError.transport("vmess authenticated-length 长度字段错误"))
                            break loop
                        }
                        total = (Int(plain[plain.startIndex]) << 8
                            | Int(plain[plain.startIndex + 1])) + 16
                    } catch {
                        fail(DialerError.transport("vmess authenticated-length 长度解密失败：\(error)"))
                        break loop
                    }
                } else {
                    var value = Int(lengthBytes[lengthBytes.startIndex]) << 8
                        | Int(lengthBytes[lengthBytes.startIndex + 1])
                    if chunkMasking {
                        value ^= Int(recvShake?.nextU16() ?? 0)
                    }
                    total = value
                }
                let plainLength = total - paddingLen - 16
                if plainLength == 0 {
                    // 终止 chunk（明文为空）：与上游 AuthenticationReader 一致。
                    eof = true
                    break loop
                }
                guard plainLength > 0, total <= 65535 else {
                    fail(DialerError.transport("vmess 数据块长度非法：\(total)"))
                    break loop
                }
                pendingChunkLength = total
                pendingPaddingLength = paddingLen
            }
        }
        compactRawIfNeeded()
        if produced || eof {
            deliver()
        }
    }

    /// aes-128-cfb 旧数据层接收：rawRx 已在 readData 里经 CFB 流解密，
    /// 这里按 len(2) || fnv1a(4) || 明文 切 chunk 并校验 FNV。
    /// length==0 是 EOF（明文长度含 4B 校验和，故最小合法 chunk 是 4）。
    private func drainLegacyRaw() {
        var produced = false
        loop: while !closed && failure == nil && !eof {
            if let length = pendingChunkLength {
                guard let record = takeRawSlice(length) else {
                    if rawRxEOF {
                        fail(DialerError.transport("vmess 旧数据块被截断"))
                    }
                    break loop
                }
                pendingChunkLength = nil
                guard record.count >= 4 else {
                    fail(DialerError.transport("vmess 旧数据块过短（\(record.count)B）"))
                    break loop
                }
                let s = record.startIndex
                let expected = UInt32(record[s]) << 24 | UInt32(record[s + 1]) << 16
                    | UInt32(record[s + 2]) << 8 | UInt32(record[s + 3])
                let payload = Data(record[(s + 4)..<record.endIndex])
                guard VMessCrypto.fnv1a32(payload) == expected else {
                    fail(DialerError.transport("vmess 旧数据块 FNV 校验失败"))
                    break loop
                }
                if !payload.isEmpty {
                    if inboundOffset == inbound.count {
                        inbound = payload
                        inboundOffset = 0
                    } else {
                        inbound.append(payload)
                    }
                    produced = true
                }
            } else {
                guard let lengthBytes = takeRawSlice(2) else {
                    if rawRxEOF {
                        if rawRxAvailable > 0 {
                            fail(DialerError.transport("vmess 长度头被截断"))
                        } else {
                            eof = true
                        }
                    }
                    break loop
                }
                let length = Int(lengthBytes[lengthBytes.startIndex]) << 8
                    | Int(lengthBytes[lengthBytes.startIndex + 1])
                if length == 0 {
                    eof = true
                    break loop
                }
                guard length >= 4, length <= 65535 else {
                    fail(DialerError.transport("vmess 旧数据块长度非法：\(length)"))
                    break loop
                }
                pendingChunkLength = length
            }
        }
        compactRawIfNeeded()
        if produced || eof {
            deliver()
        }
    }

    private func readData() {
        if security == .none {
            let maxLen = pendingMaximum
            inner.receive(maximumLength: maxLen) { [weak self] data, isDone, err in
                guard let self else { return }
                self.work.async {
                    self.reading = false
                    if let err {
                        self.fail(err)
                        return
                    }
                    if let data, !data.isEmpty {
                        if self.inboundOffset == self.inbound.count {
                            self.inbound = data
                            self.inboundOffset = 0
                        } else {
                            self.inbound.append(data)
                        }
                    }
                    if isDone { self.eof = true }
                    self.deliver()
                    if !self.eof { self.pump() }
                }
            }
            return
        }
        inner.receive(maximumLength: Self.readChunkSize) { [weak self] data, isDone, err in
            guard let self else { return }
            self.work.async {
                self.reading = false
                guard !self.closed, self.failure == nil else { return }
                if let err {
                    self.fail(err)
                    return
                }
                if let data, !data.isEmpty {
                    // aes-128-cfb：长度字段也在 CFB 流内，读入时先解密整段。
                    let arrived = self.legacyCFB
                        ? (self.recvCFB?.process(data) ?? Data())
                        : data
                    if !arrived.isEmpty {
                        if self.rawRxOffset == self.rawRx.count {
                            self.rawRx = arrived
                            self.rawRxOffset = 0
                        } else {
                            self.rawRx.append(arrived)
                        }
                    }
                }
                if isDone { self.rawRxEOF = true }
                self.pump()
            }
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if inboundAvailable > 0 {
            let chunk = consumeInbound(maximumLength: max(1, pendingMaximum))
            pendingReceive = nil
            pendingMaximum = 0
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            pendingMaximum = 0
            completion(nil, true, nil)
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pendingMaximum = 0
        pending?(nil, false, error)
        onFailure?(error)
    }
}

// MARK: - ws early data / httpupgrade / http 伪装传输

/// mihomo / sing-box 的 VMess HTTP/1.1 obfs。
///
/// 首包不是 HTTP/2 DATA，而是完整 HTTP/1.1 请求：请求行 + Host +
/// 自定义头 + Content-Length + VMess 握手；服务端回 200 响应头后，
/// 双向都直接搬 VMess 字节流。
enum VMessHTTP11 {
    static func open(conn: ProxyStream, method: String, path: String,
                     host: String, headers: [(String, String)],
                     handshake: Data, queue: DispatchQueue,
                     completion: @escaping @Sendable
                     (Result<(ProxyStream, Data), Error>) -> Void) {
        let stream = VMessHTTP11Stream(inner: conn, method: method, path: path,
                                       host: host, headers: headers, queue: queue)
        completion(.success((stream, handshake)))
    }
}

private final class VMessHTTP11Stream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private let method: String
    private let path: String
    private let host: String
    private let headers: [(String, String)]
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var sentHead = false
    private var receivedHead = false
    private var inbound = Data()
    private var inboundOffset = 0
    private var headerBuffer = Data()
    private var waiting: ((Data?, Bool, Error?) -> Void)?
    private var failure: Error?
    private var finished = false
    private var readingHead = false
    private var _onFailure: ((Error) -> Void)?

    var onFailure: ((Error) -> Void)? {
        get { lock.lock(); defer { lock.unlock() }; return _onFailure }
        set { lock.lock(); _onFailure = newValue; lock.unlock() }
    }

    init(inner: ProxyStream, method: String, path: String, host: String,
         headers: [(String, String)], queue: DispatchQueue) {
        self.inner = inner
        self.method = method
        self.path = path
        self.host = host
        self.headers = headers
        self.queue = queue
        inner.onFailure = { [weak self] error in self?.fail(error) }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        lock.lock()
        let first = !sentHead
        if first { sentHead = true }
        let closed = finished || failure != nil
        lock.unlock()
        guard !closed else {
            completion(DialerError.transport("vmess http 连接已关闭"))
            return
        }
        if !first {
            inner.send(data, completion: completion)
            return
        }
        var head = "\(method) \(path) HTTP/1.1\r\nHost: \(host)\r\n"
        for (key, value) in headers {
            head += "\(key): \(value)\r\n"
        }
        head += "Content-Length: \(data.count)\r\n\r\n"
        var frame = Data(capacity: head.utf8.count + data.count)
        frame.append(contentsOf: head.utf8)
        frame.append(data)
        inner.send(frame, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        let avail = inbound.count - inboundOffset
        if avail > 0 {
            let maxLen = max(1, maximumLength)
            let chunk: Data
            if inboundOffset == 0 && avail <= maxLen {
                chunk = inbound
                inbound = Data()
            } else {
                let n = min(maxLen, avail)
                let s = inbound.startIndex + inboundOffset
                chunk = Data(inbound[s..<(s + n)])
                inboundOffset += n
                if inboundOffset == inbound.count {
                    inbound = Data()
                    inboundOffset = 0
                }
            }
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        if let failure { lock.unlock(); completion(nil, false, failure); return }
        if finished { lock.unlock(); completion(nil, true, nil); return }
        guard waiting == nil else {
            lock.unlock()
            completion(nil, false, DialerError.transport("vmess http 同时只允许一个 receive"))
            return
        }
        waiting = completion
        let needHead = !receivedHead
        lock.unlock()
        if needHead {
            readHead(maximumLength: maximumLength)
        } else {
            // 响应头已经消费完，后续就是裸 VMess 字节流；直接读底层。
            readRaw(maximumLength: maximumLength)
        }
    }

    /// 读响应头之后的裸 VMess 字节流。
    private func readRaw(maximumLength: Int) {
        lock.lock()
        guard let completion = waiting else { lock.unlock(); return }
        lock.unlock()
        inner.receive(maximumLength: maximumLength) { [weak self] data, done, error in
            guard let self else { return }
            self.lock.lock()
            // fail() 可能已经清掉等待并回调过，避免二次回调。
            let stillPending = self.waiting != nil
            self.waiting = nil
            self.lock.unlock()
            if stillPending { completion(data, done, error) }
        }
    }

    private func readHead(maximumLength: Int) {
        lock.lock()
        if receivedHead || readingHead { lock.unlock(); return }
        readingHead = true
        lock.unlock()
        inner.receive(maximumLength: 65_536) { [weak self] data, done, error in
            guard let self else { return }
            self.lock.lock()
            if let error {
                self.readingHead = false
                self.lock.unlock()
                self.fail(error)
                return
            }
            if let data, !data.isEmpty {
                self.headerBuffer.append(data)
                if let range = self.headerBuffer.range(of: Data("\r\n\r\n".utf8)) {
                    let head = Data(self.headerBuffer[..<range.lowerBound])
                    let rest = Data(self.headerBuffer[range.upperBound...])
                    self.headerBuffer.removeAll()
                    self.receivedHead = true
                    self.readingHead = false
                    let completion = self.waiting
                    self.waiting = nil
                    guard let code = Self.statusCode(head), (200..<300).contains(code) else {
                        // 非 2xx：必须把错误交给等待中的 receive。修复前这里
                        // 先把 waiting 取走又走 fail()（此时 waiting 已是 nil），
                        // 调用方的回调被丢掉，表现为连接挂死而不是明确失败。
                        let error = DialerError.rejected(
                            "vmess http 响应不是 2xx（"
                            + "\(Self.statusCode(head).map(String.init) ?? "无法解析")）")
                        self.failure = error
                        self.finished = true
                        let handler = self._onFailure
                        self.lock.unlock()
                        completion?(nil, false, error)
                        handler?(error)
                        return
                    }
                    if let completion {
                        if !rest.isEmpty {
                            // 关键：按本次 receive 请求的长度精确交付。响应头
                            // 之后紧跟的就是 VMess 响应头（AEAD 记录），多给
                            // 一个字节都会让 AEAD 校验失败；多读的留在 inbound。
                            let n = min(rest.count, max(1, maximumLength))
                            let chunk = Data(rest.prefix(n))
                            self.inbound = Data(rest.dropFirst(n))
                            self.lock.unlock()
                            completion(chunk, false, nil)
                        } else {
                            // 头之后还没有数据：把等待挂回去，继续读裸流。
                            self.waiting = completion
                            self.lock.unlock()
                            self.readRaw(maximumLength: maximumLength)
                        }
                    } else {
                        self.inbound = rest
                        self.lock.unlock()
                    }
                    return
                }
                self.readingHead = false
                self.lock.unlock()
                self.readHead(maximumLength: maximumLength)
                return
            }
            if done {
                self.readingHead = false
                self.lock.unlock()
                self.fail(DialerError.transport("vmess http 响应头不完整"))
            } else {
                self.readingHead = false
                self.lock.unlock()
                self.readHead(maximumLength: maximumLength)
            }
        }
    }

    private static func statusCode(_ head: Data) -> Int? {
        guard let text = String(data: head.prefix(128), encoding: .isoLatin1) else {
            return nil
        }
        return text.split(separator: " ", maxSplits: 2).dropFirst().first.flatMap { Int($0) }
    }

    private func fail(_ error: Error) {
        lock.lock()
        if failure != nil { lock.unlock(); return }
        failure = error
        finished = true
        let waiting = self.waiting
        self.waiting = nil
        let handler = _onFailure
        lock.unlock()
        waiting?(nil, false, error)
        handler?(error)
    }

    func finishSend() { inner.finishSend() }
    func cancel() {
        lock.lock(); finished = true; lock.unlock()
        inner.cancel()
    }
}

/// V2Ray HTTPUpgrade：HTTP/1.1 Upgrade 后直接搬原始字节，没有 WebSocket 帧。
enum VMessHTTPUpgrade {
    static func open(conn: ProxyStream, path: String, host: String,
                     headers: [(String, String)],
                     handshake: Data, maxEarlyData: Int, headerName: String,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable
                     (Result<(ProxyStream, Data), Error>) -> Void) {
        let keep = max(0, min(maxEarlyData, handshake.count))
        let early = Data(handshake.prefix(keep))
        let rest = Data(handshake.dropFirst(keep))
        var requestPath = path.isEmpty ? "/" : path
        var extraHeader = ""
        if keep > 0 {
            let encoded = vmessBase64URL(early)
            if headerName.isEmpty {
                requestPath += encoded
            } else {
                extraHeader = "\(headerName): \(encoded)\r\n"
            }
        }
        var extraHeaders = ""
        var hasUserAgent = false
        for (name, value) in headers {
            if name.lowercased() == "user-agent" { hasUserAgent = true }
            extraHeaders += "\(name): \(value)\r\n"
        }
        let userAgent = hasUserAgent ? "" : "User-Agent: SDP\r\n"
        let request = "GET \(requestPath) HTTP/1.1\r\n"
            + "Host: \(host)\r\n"
            + "Upgrade: websocket\r\n"
            + "Connection: Upgrade\r\n"
            + userAgent
            + extraHeaders
            + extraHeader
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
                        try validateUpgrade(head: head)
                        let stream = VMessBufferedStream(inner: conn, prefix: leftover)
                        completion(.success((stream, rest)))
                    } catch {
                        completion(.failure(error))
                    }
                }
            }
        }
    }

    private static func validateUpgrade(head: Data) throws {
        guard let text = String(data: head, encoding: .isoLatin1) else {
            throw DialerError.transport("vmess httpupgrade 响应不是文本")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let status = lines.first else {
            throw DialerError.transport("vmess httpupgrade 响应为空")
        }
        let parts = status.split(separator: " ")
        guard parts.count >= 2, Int(parts[1]) == 101 else {
            throw DialerError.rejected("vmess httpupgrade 握手失败：\(status)")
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
        guard connection.split(separator: ",").map({ $0.trimmingCharacters(in: .whitespaces) })
            .contains("upgrade"), upgrade == "websocket" else {
            throw DialerError.rejected(
                "vmess httpupgrade 响应缺少 Upgrade/Connection")
        }
    }
}

/// 已经消费过一段前缀字节的流；后续读写全部转发到 inner。
final class VMessBufferedStream: ProxyStream, @unchecked Sendable {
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

/// VM-2 的 CommandUDP transport：与 VMessCommandUDPTransport（既有文件、
/// 不支持 masking/authlen/legacyCFB）同构，但数据报 framing 按请求头
/// option 位执行（packet 语义：每条 send 一个 chunk、空包不发）。
/// 只在 needsFramedUDPTransport（legacyCFB / authenticated-length /
/// global-padding）时使用；其余路径保持既有 transport 不变。
final class VMessFramedUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private static let maxQueuedReplies = 1024

    private let stream: ProxyStream
    private let requestKey: Data
    private let requestNonce: Data
    private let responseHeader: UInt8
    private let security: VMessSecurity
    private let legacyHeader: Bool
    private let legacyCFB: Bool
    private let option: UInt8
    private let targetHost: String
    private let targetPort: UInt16
    private let targetAddress: String
    private let requestSymKey: SymmetricKey?
    private let responseSymKey: SymmetricKey?
    private let readQueue: DispatchQueue

    private let sendLock = NSLock()
    private var writeNonce: VMessNonce
    private var sendShake: VMessShake128?
    private var sendAuthLenKey: SymmetricKey?
    private var sendAuthLenNonce: VMessNonce
    private let sendCFB: SSRCFB?

    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [Data] = []
    private var repliesHead = 0
    private var closed = false
    private var readNonce: VMessNonce
    private var recvShake: VMessShake128?
    private var recvAuthLenKey: SymmetricKey?
    private var recvAuthLenNonce: VMessNonce
    private let recvCFB: SSRCFB?
    private var rxBuffer = Data()
    private var rxOffset = 0
    private var pendingTotal: Int?
    private var pendingPadding = 0
    private var responseHeaderRead = false

    private var masking: Bool { option & 0x04 != 0 }
    private var globalPadding: Bool { option & 0x08 != 0 }
    private var authenticatedLength: Bool { option & 0x10 != 0 }

    init(tunnel: VMessDialer.Tunnel, targetHost: String, targetPort: UInt16) {
        self.stream = tunnel.stream
        self.requestKey = tunnel.requestKey
        self.requestNonce = tunnel.requestNonce
        self.responseHeader = tunnel.responseHeader
        self.security = tunnel.security
        self.legacyHeader = tunnel.legacyHeader
        self.legacyCFB = tunnel.legacyCFB
        self.option = tunnel.option
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.targetAddress = targetHost.contains(":")
            ? "[\(targetHost)]:\(targetPort)" : "\(targetHost):\(targetPort)"
        let respKey: Data
        let respNonce: Data
        if tunnel.legacyHeader {
            respKey = Data(Insecure.MD5.hash(data: tunnel.requestKey))
            respNonce = Data(Insecure.MD5.hash(data: tunnel.requestNonce))
        } else {
            respKey = Data(SHA256.hash(data: tunnel.requestKey)).prefix(16)
            respNonce = Data(SHA256.hash(data: tunnel.requestNonce)).prefix(16)
        }
        if let cipher = tunnel.security.dataCipher, !tunnel.legacyCFB {
            self.requestSymKey = VMessCrypto.dataSymmetricKey(cipher, key: tunnel.requestKey)
            self.responseSymKey = VMessCrypto.dataSymmetricKey(cipher, key: respKey)
            let authLenKey = Data(VMessCrypto.kdf(key: tunnel.requestKey,
                                                  salt: "auth_len").prefix(16))
            let derived = VMessCrypto.dataSymmetricKey(cipher, key: authLenKey)
            self.sendAuthLenKey = derived
            self.recvAuthLenKey = derived
        } else {
            self.requestSymKey = nil
            self.responseSymKey = nil
            self.sendAuthLenKey = nil
            self.recvAuthLenKey = nil
        }
        self.writeNonce = VMessNonce(tunnel.requestNonce)
        self.readNonce = VMessNonce(respNonce)
        self.sendAuthLenNonce = VMessNonce(tunnel.requestNonce)
        self.recvAuthLenNonce = VMessNonce(tunnel.requestNonce)
        if tunnel.legacyCFB {
            self.sendCFB = SSRCFB(key: tunnel.requestKey,
                                  iv: tunnel.requestNonce, encrypt: true)
            self.recvCFB = SSRCFB(key: respKey, iv: respNonce, encrypt: false)
        } else {
            self.sendCFB = nil
            self.recvCFB = nil
            if tunnel.option & 0x04 != 0 || tunnel.option & 0x08 != 0 {
                self.sendShake = VMessShake128(seed: tunnel.requestNonce)
                self.recvShake = VMessShake128(seed: respNonce)
            }
        }
        self.readQueue = DispatchQueue(label: "vmess.udp.framed.read")
        stream.onFailure = { [weak self] _ in self?.close() }
        readNextRecord()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if isClosed { return nil }
        guard host == targetHost, port == targetPort else {
            return DialerError.badConfig(
                "vmess CommandUDP 的目标固定为 \(targetAddress)，不接受 \(host):\(port)")
        }
        // packet 语义：空包不发（上游 AuthenticationWriter.writePacket 跳过空 buffer）。
        guard !payload.isEmpty else { return nil }
        let wire: Data
        if legacyCFB {
            guard let sendCFB, payload.count + 4 <= 65535 else {
                return DialerError.badConfig(
                    "vmess UDP(legacy) 单包 \(payload.count)B 超过记录长度上限 65531B")
            }
            var plain = Data()
            appendUInt16BE(&plain, UInt16(payload.count + 4))
            appendUInt32BE(&plain, VMessCrypto.fnv1a32(payload))
            plain.append(payload)
            wire = sendCFB.process(plain)
        } else if let cipher = security.dataCipher, let symKey = requestSymKey {
            sendLock.lock()
            defer { sendLock.unlock() }
            do {
                let paddingLen = globalPadding
                    ? Int(sendShake?.nextU16() ?? 0) % 64 : 0
                var sealed = Data()
                try VMessCrypto.seal(cipher, key: symKey, nonce: &writeNonce,
                                     plaintext: payload, into: &sealed)
                let total = sealed.count + paddingLen
                guard total <= 65535 else {
                    return DialerError.badConfig(
                        "vmess UDP 单包 \(payload.count)B 超过记录长度上限")
                }
                var buf = Data()
                if authenticatedLength, let authKey = sendAuthLenKey {
                    var lenPlain = Data()
                    appendUInt16BE(&lenPlain, UInt16(total - 16))
                    var lenSealed = Data()
                    try VMessCrypto.seal(cipher, key: authKey,
                                         nonce: &sendAuthLenNonce,
                                         plaintext: lenPlain, into: &lenSealed)
                    buf.append(lenSealed)
                } else if masking {
                    appendUInt16BE(&buf, UInt16(total) ^ (sendShake?.nextU16() ?? 0))
                } else {
                    appendUInt16BE(&buf, UInt16(total))
                }
                buf.append(sealed)
                if paddingLen > 0 { buf.append(SSRandom.bytes(paddingLen)) }
                wire = buf
            } catch {
                return DialerError.transport("vmess UDP 加密失败：\(error)")
            }
        } else {
            return DialerError.badConfig("vmess framed UDP 需要 AEAD cipher 或 aes-128-cfb")
        }
        stream.send(wire) { [weak self] error in
            if error != nil { self?.close() }
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock()
        defer { lock.unlock() }
        guard repliesHead < replies.count else { return nil }
        let payload = replies[repliesHead]
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return (payload, targetAddress)
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        stream.cancel()
        semaphore.signal()
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func readNextRecord() {
        if isClosed { return }
        if responseHeaderRead {
            readChunk()
            return
        }
        VMessResponseHeader.read(stream: stream, requestKey: requestKey,
                                 requestNonce: requestNonce,
                                 legacyHeader: legacyHeader,
                                 responseHeader: responseHeader) { [weak self] result in
            guard let self else { return }
            self.readQueue.async {
                guard !self.isClosed else { return }
                switch result {
                case .failure, .success(.eof):
                    self.close()
                case .success(.ok):
                    self.responseHeaderRead = true
                    self.readChunk()
                }
            }
        }
    }

    private func readChunk() {
        if isClosed { return }
        stream.receive(maximumLength: 262_144) { [weak self] data, eof, error in
            guard let self else { return }
            self.readQueue.async {
                guard !self.isClosed else { return }
                if let data, !data.isEmpty {
                    let arrived = self.legacyCFB
                        ? (self.recvCFB?.process(data) ?? Data())
                        : data
                    if !arrived.isEmpty {
                        if self.rxOffset == self.rxBuffer.count {
                            self.rxBuffer = arrived
                            self.rxOffset = 0
                        } else {
                            self.rxBuffer.append(arrived)
                        }
                    }
                }

                var batch: [Data] = []
                var shouldClose = false
                let sizeBytes = self.authenticatedLength && !self.legacyCFB ? 18 : 2

                // 长度字段解析后把 total 存进 pendingTotal（shake 抽取与
                // authlen nonce 只消耗一次），数据不足整包时下次续读，
                // 不能重抽。
                while !shouldClose {
                    if self.pendingTotal == nil {
                        guard self.rxBuffer.count - self.rxOffset >= sizeBytes else { break }
                        let b = self.rxBuffer.startIndex + self.rxOffset
                        let paddingLen = self.globalPadding && !self.legacyCFB
                            ? Int(self.recvShake?.nextU16() ?? 0) % 64 : 0
                        let total: Int
                        if self.legacyCFB {
                            total = Int(self.rxBuffer[b]) << 8 | Int(self.rxBuffer[b + 1])
                            if total == 0 {
                                shouldClose = true
                                break
                            }
                            guard total >= 4 else {
                                shouldClose = true
                                break
                            }
                        } else if self.authenticatedLength {
                            guard let cipher = self.security.dataCipher,
                                  let authKey = self.recvAuthLenKey else {
                                shouldClose = true
                                break
                            }
                            let lenBytes = Data(self.rxBuffer[b..<(b + 18)])
                            do {
                                let plain = try VMessCrypto.open(
                                    cipher, key: authKey, nonce: &self.recvAuthLenNonce,
                                    sealed: lenBytes)
                                guard plain.count == 2 else {
                                    shouldClose = true
                                    break
                                }
                                total = (Int(plain[plain.startIndex]) << 8
                                    | Int(plain[plain.startIndex + 1])) + 16
                            } catch {
                                shouldClose = true
                                break
                            }
                            if total - paddingLen - 16 <= 0 {
                                shouldClose = true
                                break
                            }
                        } else {
                            var value = Int(self.rxBuffer[b]) << 8 | Int(self.rxBuffer[b + 1])
                            if self.masking {
                                value ^= Int(self.recvShake?.nextU16() ?? 0)
                            }
                            total = value
                            if total - paddingLen - 16 <= 0 {
                                shouldClose = true
                                break
                            }
                        }
                        self.pendingTotal = total
                        self.pendingPadding = paddingLen
                        self.rxOffset += sizeBytes
                    }
                    let total = self.pendingTotal!
                    let paddingLen = self.pendingPadding
                    guard self.rxBuffer.count - self.rxOffset >= total else { break }
                    let b = self.rxBuffer.startIndex + self.rxOffset
                    self.pendingTotal = nil
                    self.pendingPadding = 0
                    self.rxOffset += total
                    if self.legacyCFB {
                        let expected = UInt32(self.rxBuffer[b]) << 24
                            | UInt32(self.rxBuffer[b + 1]) << 16
                            | UInt32(self.rxBuffer[b + 2]) << 8
                            | UInt32(self.rxBuffer[b + 3])
                        let payload = Data(self.rxBuffer[(b + 4)..<(b + total)])
                        guard VMessCrypto.fnv1a32(payload) == expected else {
                            shouldClose = true
                            break
                        }
                        batch.append(payload)
                    } else {
                        let sealed = self.rxBuffer[b..<(b + total - paddingLen)]
                        guard let cipher = self.security.dataCipher,
                              let symKey = self.responseSymKey else {
                            shouldClose = true
                            break
                        }
                        do {
                            let plain = try VMessCrypto.open(
                                cipher, key: symKey, nonce: &self.readNonce,
                                sealed: sealed)
                            batch.append(plain)
                        } catch {
                            shouldClose = true
                            break
                        }
                    }
                }

                if self.rxOffset == self.rxBuffer.count {
                    self.rxBuffer.removeAll(keepingCapacity: true)
                    self.rxOffset = 0
                } else if self.rxOffset >= 65536 && self.rxOffset * 2 >= self.rxBuffer.count {
                    self.rxBuffer.removeFirst(self.rxOffset)
                    self.rxOffset = 0
                }

                if !batch.isEmpty {
                    var signals = 0
                    self.lock.lock()
                    if !self.closed {
                        for payload in batch {
                            if self.replies.count - self.repliesHead >= Self.maxQueuedReplies {
                                self.repliesHead += 1
                            } else {
                                signals += 1
                            }
                            self.replies.append(payload)
                        }
                        if self.repliesHead >= 64 && self.repliesHead * 2 >= self.replies.count {
                            self.replies.removeFirst(self.repliesHead)
                            self.repliesHead = 0
                        }
                    }
                    self.lock.unlock()
                    for _ in 0..<signals { self.semaphore.signal() }
                }

                if shouldClose || error != nil || eof {
                    self.close()
                    return
                }
                self.readChunk()
            }
        }
    }
}

/// packet-addr（VM-2）：物理目标是 sing-vmess 的 magic 地址
/// `sp.packet-addr.v2fly.arpa:443`，每包负载前加地址前缀
/// （port BE || atyp || addr；atyp 1=IPv4、2=IPv6——sing packetaddr
/// serializer 的编号，IPv6 是 0x02 不是 Xray 的 0x03），回包同理剥前缀
/// 还原真实源地址。域名目标按 sing-box 语义明确拒绝。
private final class VMessPacketAddrTransport: UDPFlowTransport, @unchecked Sendable {
    private let inner: UDPFlowTransport

    var isEndpointIndependent: Bool { true }

    init(inner: UDPFlowTransport) {
        self.inner = inner
    }

    private static func encodePrefix(host: String, port: UInt16) -> Data? {
        var out = Data()
        appendUInt16BE(&out, port)
        if let v4 = IPv4Address(host) {
            out.append(0x01)
            out.append(contentsOf: v4.rawValue)
            return out
        }
        if let v6 = IPv6Address(host) {
            out.append(0x02)
            out.append(contentsOf: v6.rawValue)
            return out
        }
        return nil
    }

    private static func decodePrefix(_ data: Data)
        -> (host: String, port: UInt16, consumed: Int)? {
        guard data.count >= 3 else { return nil }
        let s = data.startIndex
        let port = UInt16(data[s]) << 8 | UInt16(data[s + 1])
        switch data[s + 2] {
        case 0x01:
            guard data.count >= 7 else { return nil }
            let host = (0..<4).map { String(data[s + 3 + $0]) }.joined(separator: ".")
            return (host, port, 7)
        case 0x02:
            guard data.count >= 19 else { return nil }
            var address = in6_addr()
            withUnsafeMutableBytes(of: &address) { out in
                out.copyBytes(from: data[(s + 3)..<(s + 19)])
            }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &address, &buffer, socklen_t(INET6_ADDRSTRLEN))
            return (String(cString: buffer), port, 19)
        default:
            return nil
        }
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard let prefix = Self.encodePrefix(host: host, port: port) else {
            return DialerError.badConfig(
                "packetaddr: domain destination is not supported（\(host)）")
        }
        var wire = prefix
        wire.append(payload)
        return inner.send(wire, host: VMessDialer.packetAddrMagicHost, port: 443)
    }

    func receive() -> (payload: Data, address: String)? {
        while let (payload, _) = inner.receive() {
            guard let decoded = Self.decodePrefix(payload) else { continue }
            let body = Data(payload.dropFirst(decoded.consumed))
            let address = decoded.host.contains(":")
                ? "[\(decoded.host)]:\(decoded.port)"
                : "\(decoded.host):\(decoded.port)"
            return (body, address)
        }
        return nil
    }

    func close() { inner.close() }
}

private func vmessBase64URL(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}
