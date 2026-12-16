import Foundation
import Network
import NetworkExtension
import CommonCrypto

// MARK: - 配置

/// openvpn 节点的规范化配置。字段名与 mihomo 的 OpenVPNOption 对齐。
struct OVPNClientConfiguration {
    var host: String
    var port: UInt16
    /// "udp" 或 "tcp"
    var proto: String
    var cipher: OVPNCipher
    var dataCiphers: [OVPNCipher]
    var fallbackCipher: OVPNCipher?
    var auth: OVPNAuth
    var caPEM: String
    var certPEM: String
    var keyPEM: String
    var tlsAuthKey: [UInt8]?
    var tlsCryptKey: [UInt8]?
    var tlsCryptV2: (material: [UInt8], wrapped: [UInt8])?
    var keyDirection: String
    var username: String
    var password: String
    var routes: [String]
    var addresses: [String]
    var dns: [String]
    /// `allow-inbound`：对端入站转本机服务（默认关闭）。
    var allowInbound: Bool = false
    var mtu: Int?
    var ping: Int?
    var pingRestart: Int?
    /// `reneg-sec`（秒）：数据密钥年龄上限，超过后由客户端主动发起重协商。
    /// nil = 未配置（用 PUSH_REPLY 的值，再缺省按上游默认 3600）；
    /// 0 = never，永不主动重协商（上游语义：renegotiate_seconds 为 0 时
    /// `should_trigger_renegotiation` 的时间条件恒假）。
    var renegSec: Int?
    /// `comp-lzo` / `compress` 配置（数据面压缩帧）。配置出 `.lzo` 同时是
    /// 「显式允许服务端推送 LZO 压缩」的开关：没配过时推送的实际压缩默认拒绝。
    var compression: OVPNCompression = .none
    /// 控制通道 TLS 的最低版本（OpenVPN 的 `tls-version-min`，默认 1.2）。
    var tlsVersionMin: String = "1.2"
    /// OpenVPN 的 `remote-cert-tls server|client`；nil 表示不检查对端证书用途。
    var remoteCertTLS: String?
    /// OpenVPN 的 `verify-x509-name`；类型默认 subject。
    var verifyX509Name: String?
    var verifyX509NameType: String?
    /// mihomo `peer-info`：客户端在 key-method-2 里上报给服务端的 IV_/UV_ 变量。
    var peerInfo: [String: String] = [:]
    /// mihomo `handshake-timeout`（秒）：整个握手（连接 + TLS + key exchange +
    /// PUSH）的硬上限；nil 表示沿用各阶段的内建超时。
    var handshakeTimeout: TimeInterval?
    /// mihomo `tran-window`（秒）：重协商后旧数据密钥的过渡窗口；
    /// nil 表示用 OpenVPN 默认值（3600s）。
    var transitionWindow: TimeInterval?
    /// mihomo BasicOption 的网络子集：`interface-name` / `ip-version` 生效，
    /// `tfo` / `mptcp` / `routing-mark` 在解析时按平台结论明确拒绝。
    var netOptions: NetOptions = NetOptions()

    /// 控制通道连接用的 proto 名（OCC 里的 proto 字段）。
    var remoteAddress: String { "\(host):\(port)" }

    /// `OVPNClientConfiguration.parse` 认识的配置键。
    ///
    /// mihomo / client.ovpn 的选项要么在这里实现，要么在 parse 里明确拒绝；
    /// 不认识的键直接报错，不能静默忽略——否则用户以为选项生效了。
    static let supportedKeys: Set<String> = [
        "server", "port", "proto", "cipher",
        "data-ciphers", "dataCiphers", "data-ciphers-fallback", "fallbackCipher",
        "auth", "ca", "cert", "key",
        "tls-auth", "tlsAuth", "tls-crypt", "tlsCrypt", "tls-crypt-v2", "tlsCryptV2",
        "key-direction", "keyDirection", "username", "password",
        "routes", "addresses", "address", "dns",
        "allowInbound", "allow-inbound",
        // `tun-mtu` 是 client.ovpn 里的标准写法，语义与本引擎的 `mtu` 相同
        "mtu", "tun-mtu", "tunMTU", "ping", "ping-restart", "pingRestart",
        "reneg-sec", "renegSec",
        "comp-lzo", "compLZO", "compress",
        "tls-version-min", "tlsVersionMin",
        "remote-cert-tls", "remoteCertTLS",
        "verify-x509-name", "verifyX509Name",
        "verify-x509-name-type", "verifyX509NameType",
        // mihomo OpenVPNOption 里剩下的字段
        "peer-info", "peerInfo",
        "handshake-timeout", "handshakeTimeout",
        "tran-window", "tranWindow",
        "dev", "ip-stack", "ipStack",
        "remote-dns-resolve", "remoteDnsResolve",
        "udp",
        // mihomo BasicOption 的网络子集
        "interface-name", "interfaceName", "ip-version", "ipVersion",
        "tfo", "mptcp", "routing-mark", "routingMark",
    ]

    /// client.ovpn 常见指令里明确「认识但没实现」的那些。
    ///
    /// 这些键若走通用「不支持的 openvpn 选项」报错，用户看不出是平台限制、
    /// 语义冲突还是写错了字段；这里按指令给出原因和替代写法。未列出的键
    /// 仍然由通用分支明确拒绝（绝不静默忽略）。
    static let unsupportedDirectives: [String: String] = [
        "fragment": "数据通道分片（--fragment）会改变数据通道的帧格式；引擎让 IP 层"
            + "按 mtu/mssfix 自己分片，不实现 OpenVPN 的 fragment 子协议。"
            + "请去掉该指令或调小 mtu。",
        "route-nopull": "需要「忽略 PUSH_REPLY 路由」的语义，但引擎总是应用"
            + " PUSH_REPLY 里的路由（配置了 routes 时用配置路由替代 IPv4 pushed 路由）。"
            + "请用 routes 显式列出需要的网段。",
        "redirect-gateway": "引擎只认服务端 PUSH_REPLY 里的 redirect-gateway"
            + "（决定是否装 0.0.0.0/1 + 128.0.0.0/1）；客户端配置里写它不会生效。"
            + "需要全隧道请让服务端推送它。",
        "route": "请用 mihomo 的 routes 列表（CIDR 形式，引擎会下发并加入分类表）；"
            + "client.ovpn 的「route network netmask」参数格式没有映射。",
        "remote": "请用 mihomo 的 server / port 字段（只支持单一远端，没有 remote 轮询）。",
        "remote-random": "只支持单一远端，没有多 remote 随机选择。",
        "auth-user-pass": "请用 username / password 字段，引擎在 key-method-2 里发送它们。",
        "auth-nocache": "凭据由引擎在内存中持有用于重协商（auth-token 场景下用服务端"
            + "令牌替换密码），不会落盘，没有额外开关。",
        "client": "结构性指令：mihomo 的 openvpn 出站本身就是 client 模式，不需要该行。",
        "tls-client": "结构性指令：引擎固定以 TLS client 角色连接"
            + "（key-method 2 + PULL），不需要该行。",
        "pull": "结构性指令：引擎固定发送 PUSH_REQUEST 拉取 PUSH_REPLY，不需要该行。",
        "ping-exit": "只支持 ping / ping-restart（超时后按 ping-restart 重连）。",
        "inactive": "空闲断连阈值不参与隧道生命周期管理。",
        "bind-dev": "请用 mihomo 的 interface-name"
            + "（Network.framework 通过 requiredInterface 表达）。",
        "fast-io": "Network.framework 已经做了 UDP 收发批处理，没有对应的可调开关。",
        "mtu-disc": "不实现 PMTU 发现选项，MTU 由 mtu / PUSH_REPLY tun-mtu 决定。",
        "tun-mtu-extra": "链路开销由引擎按 cipher/auth/压缩自行计算（OCC link-mtu），"
            + "不开放额外调整。",
        "persist-key": "密钥常驻内存、重连复用，没有对应的可配置行为。",
        "persist-tun": "utun 由 NE 管理，重连时由系统保留设备。",
        "ncp-disable": "引擎始终宣告 IV_CIPHERS 参与 NCP，不支持关闭协商"
            + "（关闭后只能退回 pre-2.5 的 cipher 行为）。",
        "comp-noadapt": "压缩模式由 comp-lzo / compress 决定。",
        "explicit-exit-notify": "退出由 NE 关闭隧道完成，不发送 OpenVPN 的退出通知包。",
    ]

    /// 只接受 mihomo adapter 支持的那些 cipher/auth；其余明确报错而不是走到
    /// 握手最后一步才发现服务端不认。
    static func parse(_ config: [String: Any]) throws -> OVPNClientConfiguration {
        func str(_ key: String) -> String? {
            if let s = config[key] as? String, !s.isEmpty { return s }
            return nil
        }
        func int(_ key: String) -> Int? {
            if let i = config[key] as? Int { return i }
            if let s = config[key] as? String { return Int(s.trimmingCharacters(in: .whitespaces)) }
            return nil
        }
        func bool(_ key: String) -> Bool? {
            if let b = config[key] as? Bool { return b }
            if let i = config[key] as? Int { return i != 0 }
            if let s = config[key] as? String {
                switch s.trimmingCharacters(in: .whitespaces).lowercased() {
                case "true", "1", "yes", "on": return true
                case "false", "0", "no", "off": return false
                default: return nil
                }
            }
            return nil
        }
        func list(_ key: String) -> [String] {
            (config[key] as? [String])?.filter { !$0.isEmpty } ?? []
        }

        for key in config.keys where !supportedKeys.contains(key) {
            if let reason = unsupportedDirectives[key] {
                throw OVPNError.config("client.ovpn 指令「\(key)」不可用：\(reason)")
            }
            throw OVPNError.config("不支持的 openvpn 选项「\(key)」"
                                   + "（只接受 mihomo OpenVPNOption 字段与已实现的客户端选项）")
        }

        guard let host = str("server"), !host.isEmpty else {
            throw OVPNError.config("缺少 server")
        }
        guard let port = int("port"), (1...65535).contains(port) else {
            throw OVPNError.config("缺少合法的 port")
        }
        var proto = (str("proto") ?? "udp").lowercased()
        switch proto {
        case "udp", "udp4", "udp6": proto = "udp"
        case "tcp", "tcp-client", "tcp4", "tcp4-client", "tcp6": proto = "tcp"
        default: throw OVPNError.config("不支持的 proto「\(proto)」，只有 udp / tcp")
        }

        let cipherName = str("cipher") ?? "AES-128-GCM"
        guard let cipher = OVPNCipher.named(cipherName) else {
            throw OVPNError.config("不支持的 cipher「\(cipherName)」")
        }
        var dataCiphers: [OVPNCipher] = []
        let dataCipherText = str("data-ciphers") ?? str("dataCiphers") ?? ""
        for raw in list("data-ciphers") + list("dataCiphers") + (dataCipherText.isEmpty ? [] : [dataCipherText]) {
            for part in raw.split(separator: ":") {
                let name = part.trimmingCharacters(in: .whitespaces)
                guard let c = OVPNCipher.named(name) else {
                    throw OVPNError.config("不支持的 data-ciphers 项「\(name)」")
                }
                if !dataCiphers.contains(c) { dataCiphers.append(c) }
            }
        }
        var fallback: OVPNCipher?
        if let raw = str("data-ciphers-fallback") ?? str("fallbackCipher") {
            guard let c = OVPNCipher.named(raw) else {
                throw OVPNError.config("不支持的 data-ciphers-fallback「\(raw)」")
            }
            fallback = c
        }
        let authName = str("auth") ?? "SHA256"
        guard let auth = OVPNAuth.named(authName) else {
            throw OVPNError.config("不支持的 auth「\(authName)」")
        }
        var compression: OVPNCompression = .none
        if let comp = str("comp-lzo") ?? str("compLZO") {
            guard let parsed = OVPNCompression.named("comp-lzo \(comp)") else {
                throw OVPNError.config("不支持的 comp-lzo「\(comp)」（只支持 yes / no / adaptive）")
            }
            compression = parsed
        }
        if let comp = str("compress") {
            guard let parsed = OVPNCompression.named("compress \(comp)") else {
                throw OVPNError.config("不支持的 compress「\(comp)」（只支持 lzo / stub）")
            }
            if compression == .none { compression = parsed }
        }

        // tls-version-min 与 OpenVPN 的语法一致：1.0/1.1/1.2/1.3，可带 or-highest。
        // BoringSSL 支持到 1.3，所以 or-highest 直接落到 1.3。
        var tlsVersionMin = "1.2"
        if let raw = str("tls-version-min") ?? str("tlsVersionMin") {
            let parts = raw.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard (1...2).contains(parts.count) else {
                throw OVPNError.config("tls-version-min 语法应为 <1.0|1.1|1.2|1.3> [or-highest]")
            }
            if parts.count == 2, parts[1] != "or-highest" {
                throw OVPNError.config("tls-version-min 的第二段只能是 or-highest")
            }
            if ["1.0", "1.1", "1.2", "1.3"].contains(parts[0]) {
                tlsVersionMin = parts[0]
            } else if parts.count == 2 {
                tlsVersionMin = "1.3"
            } else {
                throw OVPNError.config("不支持的 tls-version-min「\(raw)」")
            }
        }

        var remoteCertTLS: String?
        if let raw = str("remote-cert-tls") ?? str("remoteCertTLS") {
            let value = raw.trimmingCharacters(in: .whitespaces).lowercased()
            guard value == "server" || value == "client" else {
                throw OVPNError.config("remote-cert-tls 只能是 server 或 client")
            }
            remoteCertTLS = value
        }

        var verifyX509Name: String?
        var verifyX509NameType: String?
        if let raw = str("verify-x509-name") ?? str("verifyX509Name") {
            let value = raw.trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty else {
                throw OVPNError.config("verify-x509-name 不能为空")
            }
            verifyX509Name = value
        }
        if let raw = str("verify-x509-name-type") ?? str("verifyX509NameType") {
            guard verifyX509Name != nil else {
                throw OVPNError.config("verify-x509-name-type 需要同时配置 verify-x509-name")
            }
            let value = raw.trimmingCharacters(in: .whitespaces).lowercased()
            guard ["subject", "name", "name-prefix"].contains(value) else {
                throw OVPNError.config("不支持的 verify-x509-name 类型「\(raw)」")
            }
            verifyX509NameType = value
        } else if verifyX509Name != nil {
            // OpenVPN 的默认类型是 subject（完整 DN）。
            verifyX509NameType = "subject"
        }

        let caText = try loadPEM(str("ca"), field: "ca")
        guard !caText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw OVPNError.config("缺少 ca 证书（内联 PEM 或文件路径）")
        }
        let certText = try loadPEM(str("cert"), field: "cert", required: false)
        let keyText = try loadPEM(str("key"), field: "key", required: false)
        if certText.isEmpty != keyText.isEmpty {
            throw OVPNError.config("cert 与 key 必须成对配置")
        }
        let username = str("username") ?? ""
        if certText.isEmpty && username.isEmpty {
            throw OVPNError.config("需要 cert+key（客户端证书）或 username（auth-user-pass）")
        }

        var tlsAuthKey: [UInt8]?
        var tlsCryptKey: [UInt8]?
        var tlsCryptV2: (material: [UInt8], wrapped: [UInt8])?
        let tlsAuthText = try loadPEM(str("tls-auth") ?? str("tlsAuth"), field: "tls-auth", required: false)
        let tlsCryptText = try loadPEM(str("tls-crypt") ?? str("tlsCrypt"), field: "tls-crypt", required: false)
        let tlsCryptV2Text = try loadPEM(str("tls-crypt-v2") ?? str("tlsCryptV2"), field: "tls-crypt-v2", required: false)
        if !tlsAuthText.isEmpty { tlsAuthKey = try ovpnDecodeStaticKey(tlsAuthText) }
        if !tlsCryptText.isEmpty { tlsCryptKey = try ovpnDecodeStaticKey(tlsCryptText) }
        if !tlsCryptV2Text.isEmpty {
            guard let decoded = ovpnDecodeTLSCryptV2ClientKey(tlsCryptV2Text) else {
                throw OVPNError.config("tls-crypt-v2 客户端 PEM 无法解析")
            }
            tlsCryptV2 = (material: decoded.keyMaterial, wrapped: decoded.wrappedKey)
        }
        let keyCount = [tlsAuthKey != nil, tlsCryptKey != nil, tlsCryptV2 != nil].filter { $0 }.count
        if keyCount > 1 {
            throw OVPNError.config("tls-auth / tls-crypt / tls-crypt-v2 只能三选一")
        }
        let keyDirection = str("key-direction") ?? str("keyDirection") ?? ""
        if !["", "0", "1"].contains(keyDirection) {
            throw OVPNError.config("key-direction 只能是 0 / 1 / 留空")
        }

        let routes = list("routes")
        let addresses = list("addresses") + list("address")
        let dns = list("dns")
        // `tun-mtu` 与 `mtu` 同义（client.ovpn 的标准写法是 tun-mtu）。
        let mtu = int("mtu") ?? int("tun-mtu") ?? int("tunMTU")
        if let mtu, mtu < 576 { throw OVPNError.config("mtu/tun-mtu 不能小于 576") }
        let ping = int("ping")
        let pingRestart = int("ping-restart") ?? int("pingRestart")
        // `reneg-sec`：整数秒，0 或字符串 "never" 表示永不主动重协商。
        // 上游 ovpn 语法还有第二段 min（客户端生效值恒等 max，见
        // doc/man-sections/renegotiation.rst），mihomo 字段只有一个整数，
        // 故只取第一段。
        var renegSec: Int?
        if let value = int("reneg-sec") ?? int("renegSec") {
            renegSec = value
        } else if let raw = str("reneg-sec") ?? str("renegSec") {
            if raw.lowercased() == "never" {
                renegSec = 0
            } else {
                throw OVPNError.config("reneg-sec 应为非负整数秒或 never（收到 \(raw)）")
            }
        }
        if let renegSec, renegSec < 0 {
            throw OVPNError.config("reneg-sec 不能为负（收到 \(renegSec)）")
        }

        // `dev`：本引擎永远按 L3 tun 工作；tap/pfn 等其它设备类型没有实现。
        if let raw = str("dev") {
            let value = raw.trimmingCharacters(in: .whitespaces).lowercased()
            guard value.hasPrefix("tun") else {
                throw OVPNError.config("不支持的 dev「\(raw)」（L3 引擎只实现 tun）")
            }
        }
        // `ip-stack`：mihomo 的 openvpn 出站会把 tun 包喂给 gvisor/mixed 用户态栈；
        // NE 的 utun 只有系统栈一条路。
        if let raw = str("ip-stack") ?? str("ipStack") {
            let value = raw.trimmingCharacters(in: .whitespaces).lowercased()
            guard value.isEmpty || value == "system" else {
                throw OVPNError.config("不支持的 ip-stack「\(raw)」（NE utun 只有 system 栈）")
            }
        }
        // mihomo 的 remote-dns-resolve 会为 L3 出站建一个隧道内 resolver；
        // 合并隧道里 DNS 由 PacketDispatcher 统一走 PUSH_REPLY/`dns` 上游。
        if bool("remote-dns-resolve") == true || bool("remoteDnsResolve") == true {
            throw OVPNError.config("不支持 remote-dns-resolve=true（DNS 由 PUSH_REPLY/`dns` 下发给系统栈）")
        }
        // mihomo 的 `udp` 字段自身也不参与建连（Base 固定按 UDP 能力注册），
        // 这里只校验取值，避免静默接受错类型。
        if config["udp"] != nil, bool("udp") == nil {
            throw OVPNError.config("udp 必须是布尔值")
        }

        var peerInfo: [String: String] = [:]
        if let raw = config["peer-info"] ?? config["peerInfo"] {
            guard let dict = raw as? [String: Any] else {
                throw OVPNError.config("peer-info 必须是「键: 值」映射")
            }
            for (key, value) in dict {
                guard !key.isEmpty,
                      key.range(of: "^[A-Za-z0-9_]+$", options: .regularExpression) != nil else {
                    throw OVPNError.config("peer-info 的键「\(key)」不合法（只允许字母/数字/下划线）")
                }
                guard let text = value as? String else {
                    throw OVPNError.config("peer-info 的「\(key)」值必须是字符串")
                }
                guard !text.contains("\n"), !text.contains("\r"), !text.contains("\0") else {
                    throw OVPNError.config("peer-info 的「\(key)」值不能包含换行或 NUL")
                }
                peerInfo[key] = text
            }
        }

        var handshakeTimeout: TimeInterval?
        if let raw = int("handshake-timeout") ?? int("handshakeTimeout") {
            guard raw >= 0 else { throw OVPNError.config("handshake-timeout 不能为负") }
            if raw > 0 { handshakeTimeout = TimeInterval(raw) }
        }
        var transitionWindow: TimeInterval?
        if let raw = int("tran-window") ?? int("tranWindow") {
            guard raw >= 0 else { throw OVPNError.config("tran-window 不能为负") }
            transitionWindow = TimeInterval(raw)
        }

        // mihomo BasicOption 网络子集：解析/拒绝语义复用共享的 NetOptions
        // （interface-name / ip-version 生效；tfo / mptcp / routing-mark 按
        // 平台实测结论明确拒绝，不静默忽略）。
        var netConfig: [String: String] = [:]
        for key in ["interface-name", "interfaceName"] {
            guard let raw = config[key] else { continue }
            guard let text = raw as? String else {
                throw OVPNError.config("\(key) 必须是字符串")
            }
            let value = text.trimmingCharacters(in: .whitespaces)
            if !value.isEmpty { netConfig["interface-name"] = value; break }
        }
        for key in ["ip-version", "ipVersion"] {
            guard let raw = config[key] else { continue }
            guard let text = raw as? String else {
                throw OVPNError.config("\(key) 必须是字符串")
            }
            let value = text.trimmingCharacters(in: .whitespaces)
            if !value.isEmpty { netConfig["ip-version"] = value; break }
        }
        for key in ["tfo", "mptcp"] {
            guard config[key] != nil else { continue }
            guard let value = bool(key) else {
                throw OVPNError.config("\(key) 必须是布尔值")
            }
            netConfig[key] = value ? "true" : "false"
        }
        for key in ["routing-mark", "routingMark"] {
            guard let raw = config[key] else { continue }
            if let value = raw as? String {
                netConfig["routing-mark"] = value
            } else if let value = raw as? Int {
                netConfig["routing-mark"] = String(value)
            } else {
                throw OVPNError.config("\(key) 必须是整数")
            }
            break
        }
        let netParsed = NetOptions.parse(config: netConfig)
        if let error = netParsed.error {
            throw OVPNError.config(error)
        }

        return OVPNClientConfiguration(host: host, port: UInt16(port), proto: proto,
                                       cipher: cipher, dataCiphers: dataCiphers,
                                       fallbackCipher: fallback, auth: auth,
                                       caPEM: caText, certPEM: certText, keyPEM: keyText,
                                       tlsAuthKey: tlsAuthKey, tlsCryptKey: tlsCryptKey,
                                       tlsCryptV2: tlsCryptV2, keyDirection: keyDirection,
                                       username: username, password: str("password") ?? "",
                                       routes: routes, addresses: addresses, dns: dns,
                                       allowInbound: bool("allowInbound") ?? bool("allow-inbound") ?? false,
                                       mtu: mtu, ping: ping, pingRestart: pingRestart,
                                       renegSec: renegSec,
                                       compression: compression,
                                       tlsVersionMin: tlsVersionMin,
                                       remoteCertTLS: remoteCertTLS,
                                       verifyX509Name: verifyX509Name,
                                       verifyX509NameType: verifyX509NameType,
                                       peerInfo: peerInfo,
                                       handshakeTimeout: handshakeTimeout,
                                       transitionWindow: transitionWindow,
                                       netOptions: netParsed.options)
    }

    /// 内联 PEM 优先；否则当成文件路径。NE 是沙箱进程，只能读到容器/用户授权路径，
    /// 读不到时明确报错（不能静默当成空值，否则会变成「证书解析失败」）。
    private static func loadPEM(_ value: String?, field: String, required: Bool = true) throws -> String {
        guard let value, !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            if required { throw OVPNError.config("缺少 \(field)") }
            return ""
        }
        if value.contains("-----BEGIN") { return value }
        let path = (value as NSString).expandingTildeInPath
        var candidates = [path]
        // 相对路径再试一次 App Group 容器：沙箱里的扩展读不到用户主目录，
        // 但 App 与扩展都能访问 Group Containers。
        if !path.hasPrefix("/"),
           let base = FileManager.default.containerURL(
               forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.flame") {
            candidates.append(base.appendingPathComponent(path).path)
        }
        for candidate in candidates {
            if let text = try? String(contentsOfFile: candidate, encoding: .utf8) { return text }
        }
        throw OVPNError.config("\(field) 既不是内联 PEM，也无法读取文件 \(path)")
    }

    /// 数据通道 cipher 协商。规则与 mihomo 的 NegotiateCipher 一致。
    func negotiateCipher(pushed: OVPNPushReply) throws -> OVPNCipher {
        func normalized(_ raw: String) -> OVPNCipher? { OVPNCipher.named(raw) }
        if pushed.dataCiphers.isEmpty && (pushed.cipher ?? "").isEmpty {
            return cipher
        }
        if !dataCiphers.isEmpty {
            let serverList = pushed.dataCiphers.isEmpty ? [pushed.cipher ?? ""] : pushed.dataCiphers
            for server in serverList {
                guard let serverCipher = normalized(server) else { continue }
                if dataCiphers.contains(serverCipher) { return serverCipher }
            }
            if let fallbackCipher { return fallbackCipher }
            throw OVPNError.config("客户端 data-ciphers \(dataCiphers.map(\.rawValue)) 与服务端 \(serverList) 没有交集")
        }
        if let raw = pushed.cipher, !raw.isEmpty {
            guard let serverCipher = normalized(raw) else {
                throw OVPNError.config("服务端推送的 cipher「\(raw)」不支持")
            }
            if serverCipher == cipher { return serverCipher }
            if let fallbackCipher { return fallbackCipher }
            return serverCipher
        }
        for raw in pushed.dataCiphers {
            if let serverCipher = normalized(raw) {
                if let fallbackCipher { return fallbackCipher }
                return serverCipher
            }
        }
        return cipher
    }

    func controlCryptor() throws -> OVPNControlCryptor? {
        if let tlsCryptV2 {
            return try OVPNTLSCryptV2(keyMaterial: tlsCryptV2.material,
                                      wrappedClientKey: tlsCryptV2.wrapped)
        }
        if let tlsCryptKey {
            return try OVPNTLSCrypt(staticKey: tlsCryptKey, client: true)
        }
        if let tlsAuthKey {
            return try OVPNTLSAuth(staticKey: tlsAuthKey, keyDirection: keyDirection, auth: auth)
        }
        return nil
    }
}

// MARK: - 传输（UDP / TCP）

/// 一条到 OpenVPN 服务端的物理连接。
///
/// 只负责「整包收发」：UDP 一个 datagram 就是一个 OpenVPN 包；TCP 按
/// OpenVPN 的 2 字节长度前缀分帧。
final class OVPNTransport: @unchecked Sendable {
    private let host: String
    private let port: UInt16
    private let proto: String
    /// mihomo BasicOption 网络子集：ip-version 决定连接目标族，interface-name
    /// 按共享 NetOptions 语义绑定到 NWParameters.requiredInterface
    ///（回环 / 未指定目的地跳过绑定，与其它协议一致）。
    private let net: NetOptions
    private let queue = DispatchQueue(label: "com.alick.flame.ovpn.transport")
    private let condition = NSCondition()

    private var conn: ManagedNWConnection?
    private var ready = false
    private var failure: Error?
    private var closed = false
    private var tcpBuffer = Data()
    private var tcpOffset = 0
    private var udpSendErrors = 0
    /// NWConnection 进入 waiting 时的原因。waitReady 超时后用它给出具体失败
    /// 原因（例如绑定网卡后目标不可达时是 "Network is down"），而不是只报
    /// 一句「超时」。
    private var lastWaitingReason: String?

    /// 在 transport queue 上调用。data 是完整的 OpenVPN 包。
    var onPacket: ((Data) -> Void)?
    var onFailure: ((Error) -> Void)?

    init(host: String, port: UInt16, proto: String, net: NetOptions = NetOptions()) {
        self.host = host
        self.port = port
        self.proto = proto
        self.net = net
    }

    var isTCP: Bool { proto == "tcp" }

    func start() {
        // ip-version：dual 保持原来的「主机名交给 Network.framework」行为；
        // 单一族 / prefer 先按族解析（字面量族冲突在这里明确失败）。
        let connectHost: String
        switch net.dialAddress(for: host) {
        case .success(let address):
            connectHost = address
        case .failure(let error):
            // DialerError.badConfig 的文案自带「配置无效：」前缀，这里取内层
            // 原因再拼 OVPNError，避免「配置无效：配置无效：…」。
            if case DialerError.badConfig(let message) = error {
                setFailure(OVPNError.config(message))
            } else {
                setFailure(OVPNError.config(error.localizedDescription))
            }
            return
        }

        let params: NWParameters
        if isTCP {
            let tcp = NWProtocolTCP.Options()
            tcp.noDelay = true
            params = NWParameters(tls: nil, tcp: tcp)
        } else {
            params = NWParameters(dtls: nil, udp: NWProtocolUDP.Options())
        }
        if net.ipVersion != .dual,
           let ip = params.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options {
            // 解析后的目标已经是字面量；这里再把 IP 协议版本显式压到该族，
            // 双栈主机上不会因系统偏好走到另一族。
            switch net.ipVersion {
            case .ipv4, .ipv4Prefer: ip.version = .v4
            case .ipv6, .ipv6Prefer: ip.version = .v6
            case .dual: break
            }
        }
        // interface-name 与其它协议共用 NetOptions 语义：回环 / 未指定目的地
        // 跳过绑定（mihomo component/dialer/bind_darwin.go 的行为），其余目标
        // 真的设置 requiredInterface；网卡不在当前 NWPath 上明确失败。
        if let error = net.applyInterface(to: params, destination: connectHost) {
            setFailure(OVPNError.config(error))
            return
        }
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            setFailure(OVPNError.config("端口无效 \(port)"))
            return
        }
        let conn = ManagedNWConnection(host: NWEndpoint.Host(connectHost), port: nwPort, using: params)
        condition.lock(); self.conn = conn; condition.unlock()
        conn.stateUpdateHandler = { [weak self, weak conn] state in
            guard let self, let conn else { return }
            switch state {
            case .ready:
                self.condition.lock()
                self.ready = true
                self.condition.broadcast()
                self.condition.unlock()
                self.receiveLoop()
            case .failed(let error):
                self.setFailure(OVPNError.tls("传输失败：\(error)"))
                conn.close()
            case .cancelled:
                self.setFailure(OVPNError.closed)
                conn.close()
            case .waiting(let error):
                let reason = "\(error)"
                self.condition.lock()
                self.lastWaitingReason = reason
                self.condition.unlock()
                Diag.log("openvpn", "\(self.host):\(self.port) 等待网络：\(reason)")
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    /// 阻塞等待 ready。返回 nil 表示已就绪。
    func waitReady(timeout: TimeInterval) -> Error? {
        let deadline = Date().addingTimeInterval(timeout)
        condition.lock()
        while !ready && failure == nil && !closed {
            if !condition.wait(until: deadline) { break }
        }
        var result: Error?
        if let failure {
            result = failure
        } else if !ready {
            let waiting = lastWaitingReason
            if let waiting {
                result = OVPNError.timeout("连接 \(host):\(port) 超时"
                    + "（最近一次等待原因：\(waiting)"
                    + (net.interfaceName.isEmpty ? "" : "；interface-name=\(net.interfaceName)")
                    + "）")
            } else {
                result = OVPNError.timeout("连接 \(host):\(port) 超时")
            }
        }
        condition.unlock()
        if result != nil { close() }
        return result
    }

    func send(_ packet: Data) {
        condition.lock()
        let conn = self.conn
        let closed = self.closed
        condition.unlock()
        guard let conn, !closed, !packet.isEmpty else { return }

        var framed = packet
        if isTCP {
            guard packet.count <= 0xFFFF else {
                Diag.log("openvpn", "TCP 帧过大 \(packet.count)B，丢弃")
                return
            }
            var prefix = Data(capacity: 2 + packet.count)
            var lenHdr: (UInt8, UInt8) = (UInt8((packet.count >> 8) & 0xFF), UInt8(packet.count & 0xFF))
            withUnsafeBytes(of: &lenHdr) { prefix.append(contentsOf: $0) }
            prefix.append(packet)
            framed = prefix
        }
        conn.send(content: framed, contentContext: .defaultMessage, isComplete: true,
                  completion: .contentProcessed { [weak self] error in
            guard let error, let self else { return }
            if self.isTCP {
                self.setFailure(OVPNError.tls("发送失败：\(error)"))
                return
            }
            // UDP 的发送错误是逐包的（EMSGSIZE / EHOSTUNREACH 等），
            // 关掉整条连接会把一个过大的包升级成断线重连。
            self.condition.lock()
            self.udpSendErrors += 1
            let count = self.udpSendErrors
            self.condition.unlock()
            if count <= 5 || count % 500 == 0 {
                Diag.log("openvpn", "UDP 发送失败 #\(count)：\(error)")
            }
        })
    }

    func close() {
        condition.lock()
        if closed {
            condition.unlock()
            return
        }
        closed = true
        let conn = self.conn
        self.conn = nil
        condition.broadcast()
        condition.unlock()
        conn?.close()
    }

    private func setFailure(_ error: Error) {
        condition.lock()
        if failure == nil { failure = error }
        condition.broadcast()
        let closed = self.closed
        condition.unlock()
        if !closed { onFailure?(error) }
    }

    private func receiveLoop() {
        condition.lock()
        let conn = self.conn
        let closed = self.closed
        condition.unlock()
        guard let conn, !closed else { return }
        if isTCP {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 262_144) { [weak self] data, _, isComplete, error in
                guard let self else { return }
                if let data, !data.isEmpty {
                    if self.tcpOffset == self.tcpBuffer.count {
                        self.tcpBuffer = data
                        self.tcpOffset = 0
                    } else {
                        self.tcpBuffer.append(data)
                    }
                    self.drainTCPFrames()
                }
                if let error {
                    self.setFailure(OVPNError.tls("接收失败：\(error)"))
                    self.close()
                    return
                }
                if isComplete {
                    self.setFailure(OVPNError.closed)
                    self.close()
                    return
                }
                self.receiveLoop()
            }
        } else {
            conn.receiveMessage { [weak self] data, _, _, error in
                guard let self else { return }
                if let data, !data.isEmpty { self.onPacket?(data) }
                if let error {
                    self.setFailure(OVPNError.tls("接收失败：\(error)"))
                    self.close()
                    return
                }
                // UDP 的 receiveMessage 对每个 datagram 都返回 isComplete=true，
                // 它表示「这条消息完整」，不是连接关闭——不能用它判断退出。
                self.receiveLoop()
            }
        }
    }

    private func drainTCPFrames() {
        while tcpBuffer.count - tcpOffset >= 2 {
            let base = tcpBuffer.startIndex + tcpOffset
            let size = Int(tcpBuffer[base]) << 8 | Int(tcpBuffer[base + 1])
            guard size > 0 else {
                setFailure(OVPNError.protocolViolation("OpenVPN TCP 帧长度为 0"))
                return
            }
            guard tcpBuffer.count - tcpOffset >= 2 + size else { break }
            let packet = Data(tcpBuffer[(base + 2)..<(base + 2 + size)])
            tcpOffset += 2 + size
            onPacket?(packet)
        }
        if tcpOffset == tcpBuffer.count {
            if !tcpBuffer.isEmpty {
                tcpBuffer = Data()
                tcpOffset = 0
            }
        } else if tcpOffset >= 65_536 && tcpOffset * 2 >= tcpBuffer.count {
            tcpBuffer.removeFirst(tcpOffset)
            tcpOffset = 0
        }
    }
}

// MARK: - 控制通道（reliability + ACK + 重传）

/// OpenVPN 的可靠控制通道。
///
/// 所有可变状态只在控制线程上访问（`pump` / `readTLS` / `writeTLS`）。
/// 传输层回调只做一件事：把整个 datagram 放进队列并唤醒。
final class OVPNControlChannel: @unchecked Sendable {
    private let transport: OVPNTransport
    let cryptor: OVPNControlCryptor?
    let localSession: [UInt8]

    private let condition = NSCondition()
    private var rawQueue: [Data] = []
    private var tlsInbox: [UInt8] = []

    private(set) var remoteSession: [UInt8] = []
    private(set) var keyID: UInt8 = 0
    private var closed = false
    private var terminalError: Error?

    private var sendMessage: UInt32 = 0
    private var recvMessage: UInt32 = 0
    private var pending: [UInt32: OVPNControlPacket] = [:]
    /// 每包独立的可靠层重传状态：下次可重传时刻 + 当前退避间隔
    /// （每次发送后翻倍，封顶 64×initial，对齐上游 reliable_entry 的
    /// next_try/timeout 双字段）。与 pending 同步增删。
    private struct PendingRetry {
        var nextTry: Date
        var interval: TimeInterval
    }
    private var pendingRetry: [UInt32: PendingRetry] = [:]
    private var recvPending: [UInt32: OVPNControlPacket] = [:]
    private var ackPending: [UInt32] = []
    private var ackMRU: [UInt32] = []

    private var sendPacketID: UInt32 = 0
    private var sendPacketTime: UInt32 = 0
    private var pendingSoftReset: OVPNControlPacket?
    private(set) var lastReceive = Date()

    // 控制通道的抗重放窗口（tls-auth / tls-crypt 的 packet-id + 时间戳）
    private var replaySeen = false
    private var replayTime: UInt32 = 0
    private var replayHigh: UInt32 = 0
    private var replaySlots = [Bool](repeating: false, count: OVPN.controlReplayWindow)
    private let isTCP: Bool

    init(transport: OVPNTransport, cryptor: OVPNControlCryptor?, isTCP: Bool = false) {
        self.transport = transport
        self.cryptor = cryptor
        self.isTCP = isTCP
        self.localSession = (try? ovpnRandomBytes(OVPN.sessionIDSize)) ?? [UInt8](repeating: 0, count: 8)
    }

    var initialResetOpcode: OVPNOpcode {
        cryptor is OVPNTLSCryptV2 ? .controlHardResetClientV3 : .controlHardResetClientV2
    }

    /// 传输层回调调用：入队并唤醒控制线程。
    func enqueue(_ packet: Data) {
        condition.lock()
        rawQueue.append(packet)
        condition.broadcast()
        condition.unlock()
    }

    func close(error: Error? = nil) {
        condition.lock()
        if terminalError == nil { terminalError = error }
        closed = true
        condition.broadcast()
        condition.unlock()
        transport.close()
    }

    var isClosed: Bool {
        condition.lock(); defer { condition.unlock() }
        return closed
    }

    // MARK: 发送

    /// 发 hard reset（客户端第一包）。
    func sendInitialReset() throws {
        try sendReliable(opcode: initialResetOpcode, payload: [])
    }

    /// 发 soft reset（重协商时使用）。
    func sendSoftReset() throws {
        try sendReliable(opcode: .controlSoftResetV1, payload: [])
    }

    func sendReliable(opcode: OVPNOpcode, payload: [UInt8]) throws {
        guard !isClosed else { throw OVPNError.closed }
        let messageID = sendMessage
        sendMessage &+= 1
        var packet = OVPNControlPacket(opcode: opcode, keyID: keyID, localSession: localSession)
        // 首包 hard reset 还没有 remote session，不能带 ACK
        if !remoteSession.isEmpty {
            packet.ackIDs = takeAcks(max: OVPN.controlSendAckMax)
            packet.ackRemoteSession = remoteSession
        }
        packet.messageID = messageID
        packet.payload = payload
        pending[messageID] = packet
        // 与上游 reliable_mark_active 一致：入队即带 initial 间隔，本次发送后
        // advanceRetry 把 next_try 推到 now+initial 并把间隔翻倍。
        pendingRetry[messageID] = PendingRetry(nextTry: Date(),
                                                interval: OVPN.reliableInitialTimeout)
        try write(packet)
        advanceRetry(messageID, now: Date())
    }

    /// 一次（重）发送之后推进该包的退避：nextTry=now+当前间隔，间隔翻倍
    /// 并封顶 64×initial（上游 RELIABLE_MAX_TIMEOUT_SHIFT=6）。
    private func advanceRetry(_ messageID: UInt32, now: Date) {
        var state = pendingRetry[messageID]
            ?? PendingRetry(nextTry: now, interval: OVPN.reliableInitialTimeout)
        let maxInterval = OVPN.reliableInitialTimeout
            * Double(1 << OVPN.reliableMaxTimeoutShift)
        state.nextTry = now.addingTimeInterval(state.interval)
        state.interval = min(state.interval * 2, maxInterval)
        pendingRetry[messageID] = state
    }

    private func write(_ packet: OVPNControlPacket) throws {
        guard sendPacketID < UInt32.max else {
            throw OVPNError.crypto("控制通道 packet id 用尽")
        }
        sendPacketID &+= 1
        if sendPacketTime == 0 {
            sendPacketTime = UInt32(clamping: Int(Date().timeIntervalSince1970))
        }
        var encoded = try packet.encode(cryptor: cryptor, packetID: sendPacketID, unixTime: sendPacketTime)
        // tls-crypt-v2：首包（V3 hard reset）后面要附加 wrapped client key，
        // 服务端用它解出本客户端的会话密钥。
        if let v2 = cryptor as? OVPNTLSCryptV2,
           packet.opcode == .controlHardResetClientV3, packet.messageID == 0 {
            encoded.append(contentsOf: v2.wrappedClientKey)
        }
        transport.send(Data(encoded))
    }

    private func takeAcks(max: Int) -> [UInt32] {
        if !ackPending.isEmpty {
            let n = min(max, ackPending.count)
            for id in ackPending.prefix(n) {
                ackMRU.removeAll { $0 == id }
                ackMRU.insert(id, at: 0)
            }
            if ackMRU.count > OVPN.reliableAckSize { ackMRU.removeLast(ackMRU.count - OVPN.reliableAckSize) }
            ackPending.removeFirst(n)
        }
        return Array(ackMRU.prefix(max))
    }

    private func flushAcks() throws {
        guard !ackPending.isEmpty, !remoteSession.isEmpty else { return }
        // 无 tls-auth/tls-crypt 时最多发 4 个 ACK（SoftEther 兼容）。
        let ackLimit = cryptor == nil ? min(4, OVPN.reliableAckSize) : OVPN.reliableAckSize
        let acks = takeAcks(max: ackLimit)
        var packet = OVPNControlPacket(opcode: .ackV1, keyID: keyID, localSession: localSession)
        packet.ackIDs = acks
        packet.ackRemoteSession = remoteSession
        try write(packet)
    }

    private func retransmitIfNeeded() throws {
        guard !isTCP, !pending.isEmpty else { return }
        let now = Date()
        // 只重传各自到达 next_try 的包（每包独立指数退避），不再 1Hz 全量重传。
        let due = pending.keys.sorted().filter { messageID in
            guard let state = pendingRetry[messageID] else { return true }
            return now >= state.nextTry
        }
        guard !due.isEmpty else { return }
        let acks = takeAcks(max: OVPN.controlSendAckMax)
        for messageID in due {
            guard var packet = pending[messageID] else { continue }
            packet.ackIDs = acks
            packet.ackRemoteSession = remoteSession
            try write(packet)
            advanceRetry(messageID, now: now)
        }
    }

    // MARK: 接收

    /// 处理队列里的控制包，直到 tlsInbox 有数据 / 软重置 / 到 deadline。
    func pump(deadline: Date, stopOnSoftReset: Bool) throws {
        while true {
            let raws: [Data] = {
                condition.lock()
                let out = rawQueue
                rawQueue.removeAll()
                condition.unlock()
                return out
            }()
            for raw in raws { process(raw) }

            if let terminalError { throw terminalError }
            try flushAcks()
            try retransmitIfNeeded()
            if !tlsInbox.isEmpty { return }
            if stopOnSoftReset && pendingSoftReset != nil { return }

            let now = Date()
            if now >= deadline { return }
            // 最多睡 0.5s：keepalive/重传都要在这个粒度上被驱动；最近一个
            // pending 包的 next_try 更早时按它唤醒（上游 reliable_send_timeout）。
            var wake = min(deadline, now.addingTimeInterval(0.5))
            if let earliest = pendingRetry.values.map(\.nextTry).min(), earliest > now {
                wake = min(wake, earliest)
            }
            condition.lock()
            if rawQueue.isEmpty && !closed {
                condition.wait(until: wake)
            }
            let wasClosed = closed
            condition.unlock()
            if wasClosed { throw terminalError ?? OVPNError.closed }
        }
    }

    private func process(_ raw: Data) {
        let bytes = [UInt8](raw)
        guard !bytes.isEmpty else { return }
        let decoded: (packet: OVPNControlPacket, packetID: UInt32, unixTime: UInt32)
        do {
            decoded = try OVPNControlPacket.decode(cryptor: cryptor, packet: bytes)
        } catch {
            // UDP 上坏包/重放包按丢包处理，不能打断 TLS 流
            return
        }
        let packet = decoded.packet

        // 先校验 localSession 非零、remoteSession 与 keyID，再执行抗重放窗口更新，
        // 避免伪造/跨会话/错 epoch 包污染 replaySlots。
        guard packet.localSession.contains(where: { $0 != 0 }) else { return }

        let isSoftReset = packet.opcode == .controlSoftResetV1
        if remoteSession.isEmpty {
            let initial = (packet.opcode == .controlHardResetServerV2 || packet.opcode == .controlHardResetServerV1)
                && packet.keyID == keyID && packet.messageID == 0
            guard initial else { return }
            if packet.opcode == .controlHardResetServerV1 {
                terminalError = OVPNError.protocolViolation("服务端使用 key method 1（不支持），需要 OpenVPN 2.4+ 的 key method 2")
                return
            }
        } else {
            guard packet.localSession == remoteSession else { return }
            if isSoftReset {
                guard packet.keyID == OVPN.nextKeyID(keyID) else { return }
            } else {
                guard packet.keyID == keyID else { return }
            }
        }

        if cryptor != nil {
            guard checkReplay(packetID: decoded.packetID, unixTime: decoded.unixTime) else { return }
        }

        if remoteSession.isEmpty {
            remoteSession = packet.localSession
        }

        if !packet.ackIDs.isEmpty && packet.ackRemoteSession == localSession {
            for ack in packet.ackIDs {
                pending.removeValue(forKey: ack)
                pendingRetry.removeValue(forKey: ack)
            }
        }
        lastReceive = Date()

        if isSoftReset {
            let expected = OVPN.nextKeyID(keyID)
            if packet.keyID == expected && packet.messageID == 0 && pendingSoftReset == nil {
                var reset = packet
                reset.receivedAt = Date()
                pendingSoftReset = reset
            }
            return
        }

        if packet.opcode == .ackV1 {
            return
        }
        guard packet.opcode.hasMessageID else { return }

        if isMessageBefore(packet.messageID, recvMessage) {
            // 已投递过的重传：重新 ACK，但不再投递
            noteAck(packet.messageID)
            return
        }
        if packet.messageID == recvMessage {
            noteAck(packet.messageID)
            deliver(packet)
            recvMessage &+= 1
            drainInOrder()
            return
        }
        // 乱序但仍在窗口内：缓存并 ACK
        if packet.messageID &- recvMessage < UInt32(OVPN.reliableCapacity),
           recvPending.count < OVPN.reliableCapacity,
           recvPending[packet.messageID] == nil {
            recvPending[packet.messageID] = packet
            noteAck(packet.messageID)
        }
    }

    private func drainInOrder() {
        while let packet = recvPending[recvMessage] {
            recvPending.removeValue(forKey: recvMessage)
            deliver(packet)
            recvMessage &+= 1
        }
    }

    private func deliver(_ packet: OVPNControlPacket) {
        guard packet.opcode == .controlV1, !packet.payload.isEmpty else { return }
        tlsInbox.append(contentsOf: packet.payload)
    }

    private func noteAck(_ messageID: UInt32) {
        if !ackPending.contains(messageID) { ackPending.append(messageID) }
    }

    /// 32 位回绕安全的「a 在 b 之前」判断。
    private func isMessageBefore(_ a: UInt32, _ b: UInt32) -> Bool {
        b &- a < UInt32(1) << 31 && b != a
    }

    private func checkReplay(packetID: UInt32, unixTime: UInt32) -> Bool {
        guard packetID != 0 else { return false }
        if !replaySeen || unixTime > replayTime {
            replaySeen = true
            replayTime = unixTime
            replayHigh = packetID
            replaySlots = [Bool](repeating: false, count: OVPN.controlReplayWindow)
            replaySlots[0] = true
            return true
        }
        if unixTime < replayTime { return false }
        if packetID > replayHigh {
            let shift = packetID &- replayHigh
            if shift >= UInt32(OVPN.controlReplayWindow) {
                replaySlots = [Bool](repeating: false, count: OVPN.controlReplayWindow)
            } else {
                var shifted = [Bool](repeating: false, count: OVPN.controlReplayWindow)
                for i in 0..<(OVPN.controlReplayWindow - Int(shift)) {
                    shifted[i + Int(shift)] = replaySlots[i]
                }
                replaySlots = shifted
            }
            replayHigh = packetID
            replaySlots[0] = true
            return true
        }
        let diff = replayHigh &- packetID
        guard diff < UInt32(OVPN.controlReplayWindow) else { return false }
        if replaySlots[Int(diff)] { return false }
        replaySlots[Int(diff)] = true
        return true
    }

    // MARK: TLS 字节流

    /// 读 TLS 明文字节。返回 nil 表示 deadline 到 / 通道关闭。
    func readTLS(max: Int, deadline: Date) -> [UInt8]? {
        while tlsInbox.isEmpty {
            if isClosed { return nil }
            let now = Date()
            if now >= deadline { return nil }
            do {
                try pump(deadline: min(deadline, now.addingTimeInterval(0.5)), stopOnSoftReset: false)
            } catch {
                // 控制通道内部错误（packet id 用尽 / 写失败）必须让 TLS 层
                // 也看到关闭，否则握手会一直等下去。
                close(error: error)
                return nil
            }
        }
        let n = min(max, tlsInbox.count)
        let out = Array(tlsInbox.prefix(n))
        tlsInbox.removeFirst(n)
        return out
    }

    func writeTLS(_ data: [UInt8]) throws {
        var offset = 0
        while offset < data.count {
            let end = min(offset + OVPN.maxTLSControlPayload, data.count)
            try sendReliable(opcode: .controlV1, payload: Array(data[offset..<end]))
            offset = end
        }
    }

    /// 重协商：切到新的 key epoch 并清空可靠层状态。
    func adoptEpoch(_ newKeyID: UInt8) {
        keyID = newKeyID & OVPN.keyIDMask
        sendMessage = 0
        recvMessage = 0
        ackPending.removeAll()
        ackMRU.removeAll()
        pending.removeAll()
        pendingRetry.removeAll()
        recvPending.removeAll()
        tlsInbox.removeAll()
        pendingSoftReset = nil
    }

    func markReceived(_ messageID: UInt32) {
        noteAck(messageID)
        if messageID &+ 1 != recvMessage {
            recvMessage = messageID &+ 1
        }
        recvPending.removeValue(forKey: messageID)
    }

    func takePendingSoftReset() -> OVPNControlPacket? {
        let packet = pendingSoftReset
        pendingSoftReset = nil
        return packet
    }

    func discardTLSInbox() { tlsInbox.removeAll() }
}

// MARK: - TLS（BoringSSL over 控制通道）

/// 把控制通道接到 BoringSSL 包装层的字节流接口。
final class OVPNControlTLSIO: NSObject, OVPNTLSIO {
    private let control: OVPNControlChannel

    init(control: OVPNControlChannel) { self.control = control }

    func readTLS(_ max: UInt, deadline: Date) -> Data? {
        guard let bytes = control.readTLS(max: Int(max), deadline: deadline) else { return nil }
        return Data(bytes)
    }

    func writeTLS(_ data: Data) throws {
        try control.writeTLS([UInt8](data))
    }

    func isTLSClosed() -> Bool { control.isClosed }
}

/// 跑在 OpenVPN 控制通道之上的 TLS 客户端。
///
/// 为什么是 BoringSSL + memory BIO：OpenVPN 的 TLS 握手不是跑在 TCP 上，
/// 而是作为可靠控制通道（自定义 ACK/重传）里的字节流。Network.framework
/// 的 TLS 只能挂在 NWConnection 上，SecureTransport 又最高只到 TLS 1.2；
/// BoringSSL 的 memory BIO 允许把 TLS 记录的输入/输出交给任意字节流，
/// 因此这里直接把 `OVPNControlChannel.readTLS/writeTLS` 接过去。
///
/// `OVPNTLSClient` 负责 SSL_CTX/SSL、证书校验与 BIO；这里只保留 Swift
/// 侧与现有调用点一致的阻塞接口。TLS 1.3 的 CertificateRequest /
/// NewSessionTicket / KeyUpdate 都在 BoringSSL 内部处理，不会进入
/// OpenVPN 的 P_CONTROL 帧分类逻辑。
final class OVPNTLSConnection: @unchecked Sendable {
    private let io: OVPNControlTLSIO
    private let client: OVPNTLSClient

    init(control: OVPNControlChannel, config: OVPNClientConfiguration) throws {
        self.io = OVPNControlTLSIO(control: control)
        do {
            self.client = try OVPNTLSClient(io: io,
                                            caPEM: config.caPEM,
                                            clientCert: config.certPEM.isEmpty ? nil : config.certPEM,
                                            clientKey: config.keyPEM.isEmpty ? nil : config.keyPEM,
                                            minimumVersion: config.tlsVersionMin,
                                            remoteCertTLS: config.remoteCertTLS,
                                            verifyX509Name: config.verifyX509Name,
                                            verifyX509NameType: config.verifyX509NameType)
        } catch {
            // init 只做配置解析/证书加载，失败属于配置问题，不能按 TLS 会话
            // 错误无限重连。
            throw OVPNError.config(error.localizedDescription)
        }
    }

    func handshake(deadline: Date) throws {
        do {
            try client.handshake(deadline: deadline)
        } catch {
            throw OVPNError.tls(error.localizedDescription)
        }
    }

    func read(max: Int, deadline: Date) throws -> [UInt8]? {
        let result = client.readMax(UInt(max), deadline: deadline)
        switch result.status {
        case .OK:
            return result.data.map { [UInt8]($0) } ?? []
        case .timeout:
            return nil
        case .closed:
            throw OVPNError.closed
        case .error:
            throw OVPNError.tls(result.error?.localizedDescription ?? "TLS 读取失败")
        @unknown default:
            throw OVPNError.tls("未知的 TLS 读取状态")
        }
    }

    func write(_ data: [UInt8], deadline: Date) throws {
        do {
            try client.write(Data(data), deadline: deadline)
        } catch {
            throw OVPNError.tls(error.localizedDescription)
        }
    }

    func close() {
        client.close()
    }

    var negotiatedVersion: String? { client.negotiatedVersion }
    var negotiatedCipher: String? { client.negotiatedCipher }
    var peerSubject: String? { client.peerSubject }

#if OVPN_TLS_SELFTEST
    func sendKeyUpdateForTesting() throws {
        do {
            try client.sendKeyUpdateForTesting()
        } catch {
            throw OVPNError.tls(error.localizedDescription)
        }
    }
#endif
}

// MARK: - 数据通道集合（含 rekey 的旧密钥过渡）

final class OVPNActiveChannels: @unchecked Sendable {
    private let lock = NSLock()
    private var byKey: [UInt8: OVPNDataChannel] = [:]
    private var current: OVPNDataChannel?
    private var outbound: OVPNDataChannel?
    private var outboundStart = Date()
    private var retiringKeyID: UInt8?
    private var retiringExpiry: Date?

    func reset() {
        lock.lock()
        byKey.removeAll()
        current = nil
        outbound = nil
        retiringKeyID = nil
        retiringExpiry = nil
        lock.unlock()
    }

    func install(_ channel: OVPNDataChannel, transitionWindow: TimeInterval = OVPN.transitionWindow) {
        lock.lock()
        let old = current
        current = channel
        if old != nil {
            // 重协商后出向仍用旧密钥，直到收到新密钥的包证明对端已激活
            // （OpenVPN 的 deferred auth / lame-duck 行为）
            outbound = old
        } else {
            outbound = channel
        }
        outboundStart = Date()
        if let old {
            byKey[old.keyID] = old
            retiringKeyID = old.keyID
            retiringExpiry = Date().addingTimeInterval(transitionWindow)
        }
        byKey[channel.keyID] = channel
        for id in Array(byKey.keys) where id != channel.keyID && id != old?.keyID {
            byKey.removeValue(forKey: id)
        }
        lock.unlock()
    }

    func outboundChannel() -> OVPNDataChannel? {
        lock.lock()
        defer { lock.unlock() }
        pruneLocked()
        guard let cur = current else { return outbound }
        if let out = outbound, out.keyID != cur.keyID {
            let retiringExpired = retiringExpiry.map { Date() > $0 } ?? false
            if cur.peerActive || Date().timeIntervalSince(outboundStart) >= OVPN.authDeferredExpire || retiringExpired {
                outbound = cur
                outboundStart = Date()
            }
        }
        return outbound ?? cur
    }

    /// 按 key id 找到对应 epoch 并解密；未知/过期 epoch 直接丢弃。
    func decrypt(_ packet: [UInt8]) -> (plain: [UInt8], channel: OVPNDataChannel)? {
        guard !packet.isEmpty, let (opcode, keyID) = Optional(OVPN.parseOpcode(packet[0])).map({ ($0.opcode, $0.keyID) }),
              opcode == .dataV1 || opcode == .dataV2 else { return nil }
        lock.lock()
        pruneLocked()
        let channel = byKey[keyID]
        let isCurrent = channel != nil && channel === current
        lock.unlock()
        guard let channel else { return nil }
        do {
            let plain = try channel.decrypt(packet)
            if isCurrent { channel.markPeerActive() }
            return (plain, channel)
        } catch {
            return nil
        }
    }

    /// 零拷贝 Data 解密快路径：消除 [UInt8](raw) 与 Data(decoded.plain) 往返拷贝。
    func decryptData(_ packet: Data) -> (plain: Data, channel: OVPNDataChannel)? {
        guard !packet.isEmpty else { return nil }
        let (opcode, keyID) = OVPN.parseOpcode(packet[packet.startIndex])
        guard opcode == .dataV1 || opcode == .dataV2 else { return nil }
        lock.lock()
        pruneLocked()
        let channel = byKey[keyID]
        let isCurrent = channel != nil && channel === current
        lock.unlock()
        guard let channel else { return nil }
        do {
            let plain = try channel.decryptData(packet)
            if isCurrent { channel.markPeerActive() }
            return (plain, channel)
        } catch {
            return nil
        }
    }

    private func pruneLocked() {
        if let expiry = retiringExpiry, Date() > expiry, let id = retiringKeyID {
            byKey.removeValue(forKey: id)
            retiringKeyID = nil
            retiringExpiry = nil
            if outbound?.keyID == id { outbound = current }
        }
    }
}

// MARK: - 延迟探测

/// 与 WG 相同的思路：往隧道里塞一个 TCP SYN，对端必然回 RST/SYN-ACK，
/// 在数据面解密循环里配对并算 RTT。OpenVPN 的数据通道本身没有 ping 应答，
/// 所以不能靠 keepalive ping 测 RTT。
final class OVPNProbe: @unchecked Sendable {
    static let shared = OVPNProbe()

    private struct Pending {
        let engine: String
        let sent: Date
        let source: UInt32
        let target: UInt32
    }

    private var nextPort: UInt16 = 43000
    private var pending: [UInt16: Pending] = [:]
    private let lock = NSLock()

    private init() {}

    func makeProbe(engine: String, target: String, source: String) -> Data? {
        guard let src = IPPrefix.parseIP(source), let dst = IPPrefix.parseIP(target) else { return nil }
        lock.lock()
        nextPort = nextPort >= 44000 ? 43000 : nextPort + 1
        let srcPort = nextPort
        pending[srcPort] = Pending(engine: engine, sent: Date(), source: src, target: dst)
        if pending.count > 64 {
            if let oldest = pending.min(by: { $0.value.sent < $1.value.sent }) {
                pending.removeValue(forKey: oldest.key)
            }
        }
        lock.unlock()
        return Self.buildSYN(src: source, dst: target, srcPort: srcPort)
    }

    func handleReply(_ packet: Data, engine: String) -> Bool {
        guard let dstPort = IPPrefix.destinationPort(of: packet),
              let src = IPPrefix.source(of: packet),
              let dst = IPPrefix.destination(of: packet) else { return false }
        lock.lock()
        guard let entry = pending[dstPort], entry.source == dst, entry.target == src,
              entry.engine == engine else {
            lock.unlock()
            return false
        }
        pending.removeValue(forKey: dstPort)
        lock.unlock()
        let rtt = Date().timeIntervalSince(entry.sent)
        LatencyStore.shared.report(engine: engine, rtt: rtt)
        Diag.log("latency", "\(engine) OpenVPN SYN 往返 \(Int(rtt * 1000))ms")
        return true
    }

    func sweep() {
        lock.lock(); defer { lock.unlock() }
        let now = Date()
        pending = pending.filter { now.timeIntervalSince($0.value.sent) < 3 }
    }

    private static func buildSYN(src: String, dst: String, srcPort: UInt16) -> Data? {
        guard let s = IPPrefix.parseIP(src), let d = IPPrefix.parseIP(dst) else { return nil }
        let srcBytes = withUnsafeBytes(of: s) { Array($0) }
        let dstBytes = withUnsafeBytes(of: d) { Array($0) }
        let dstPort: UInt16 = 9
        let seq = UInt32.random(in: 1...UInt32.max)
        var tcp: [UInt8] = []
        tcp += [UInt8(srcPort >> 8), UInt8(srcPort & 0xFF)]
        tcp += [UInt8(dstPort >> 8), UInt8(dstPort & 0xFF)]
        tcp += [UInt8(seq >> 24), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF)]
        tcp += [0, 0, 0, 0]
        tcp += [0x50, 0x02]
        tcp += [0xFF, 0xFF, 0, 0, 0, 0]
        let pseudo = srcBytes + dstBytes + [0, 6, 0, 20]
        var sum: UInt32 = 0
        var i = 0
        while i < pseudo.count { sum += UInt32(pseudo[i]) << 8 | UInt32(pseudo[i + 1]); i += 2 }
        i = 0
        while i < tcp.count { sum += UInt32(tcp[i]) << 8 | UInt32(tcp[i + 1]); i += 2 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let ck = UInt16(~sum & 0xFFFF)
        tcp[16] = UInt8(ck >> 8)
        tcp[17] = UInt8(ck & 0xFF)

        let totalLen = 20 + tcp.count
        var out: [UInt8] = [0x45, 0x00, UInt8(totalLen >> 8), UInt8(totalLen & 0xFF),
                            0x00, 0x00, 0x00, 0x00, 64, 6, 0x00, 0x00]
        out += srcBytes
        out += dstBytes
        out += tcp
        var ipSum: UInt32 = 0
        i = 0
        while i < 20 { ipSum += UInt32(out[i]) << 8 | UInt32(out[i + 1]); i += 2 }
        while ipSum >> 16 != 0 { ipSum = (ipSum & 0xFFFF) + (ipSum >> 16) }
        let ipCk = UInt16(~ipSum & 0xFFFF)
        out[10] = UInt8(ipCk >> 8)
        out[11] = UInt8(ipCk & 0xFF)
        return Data(out)
    }
}

// MARK: - 客户端

/// OpenVPN 会话与重连计数（线程安全），供 `Diag` 周期采样。
enum OVPNMetrics {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var registered = false
    nonisolated(unsafe) private static var activeSessions = 0
    nonisolated(unsafe) private static var reconnectTotal = 0
    nonisolated(unsafe) private static var consecutiveFailures = 0

    static func register() {
        lock.lock()
        let already = registered
        registered = true
        lock.unlock()
        guard !already else { return }
        Diag.registerLinkMetricsSource("openvpn") { OVPNMetrics.snapshot() }
    }

    static func sessionStarted() {
        lock.lock(); activeSessions += 1; lock.unlock()
    }

    static func sessionEnded() {
        lock.lock(); activeSessions = max(0, activeSessions - 1); lock.unlock()
    }

    static func recordReconnect() {
        lock.lock(); reconnectTotal += 1; consecutiveFailures += 1; lock.unlock()
    }

    static func established() {
        lock.lock(); consecutiveFailures = 0; lock.unlock()
    }

    static func snapshot() -> ProtocolLinkMetrics {
        lock.lock(); defer { lock.unlock() }
        return ProtocolLinkMetrics(activeConnections: activeSessions,
                                   reconnectCount: reconnectTotal,
                                   inFlight: 0,
                                   consecutiveFailures: consecutiveFailures)
    }
}

/// 一次 OpenVPN 会话（含重连与重协商）。
final class OVPNClient: @unchecked Sendable {
    private let config: OVPNClientConfiguration
    private let engineName: String
    private let queue = DispatchQueue(label: "com.alick.flame.ovpn.client")
    private let stopCondition = NSCondition()

    private var stopped = false
    private var finished = false
    private var transport: OVPNTransport?
    private var control: OVPNControlChannel?
    private var tls: OVPNTLSConnection?
    private let channels = OVPNActiveChannels()

    private var tlsBuffer: [UInt8] = []
    /// 已建立阶段收到的 push-continuation 分段（极少见）
    private var establishedPushPending: OVPNPushReply?
    private var push: OVPNPushReply?
    private var authUser: String
    private var authPass: String
    private var pingInterval: Int = 0
    private var pingRestart: Int = 0
    /// 当前数据密钥建立时刻（installDataChannel 时打戳，客户端主动
    /// 重协商的 key 龄从这里算）。只在控制线程（runSession）读写。
    private var dataKeyEstablishedAt: Date?
    /// 本次会话的握手硬截止时间（`handshake-timeout`）；nil 表示不设总上限。
    /// 只在控制线程（runSession 及其被调函数）上读写。
    private var handshakeHardDeadline: Date?
    /// 数据通道最近一次成功发送/接收的时间。发送在 dispatcher 线程、
    /// 接收在 transport 线程、keepalive 判定在控制线程，因此由 stateLock 保护。
    private var lastDataSend = Date()
    private var lastDataReceive = Date()

    private let stateLock = NSLock()
    private var established = false
    private var lastError: String?
    private var stateCipher: String?
    private var stateTLSVersion: String?
    private var stateTLSCipher: String?
    private var stateLocalIP: String?
    private var statePeerID: UInt32 = OVPN.peerIDUnset
    private var stateKeyID: UInt8 = 0
    private var stateCompression: OVPNCompression = .none
    /// 最近一次 key-method-2 里发给服务端的 OCC options 字符串（诊断/自检用）。
    private var stateOCCOptions: String?
    private var rxPackets = 0
    private var txPackets = 0
    private var rxBytes = 0
    private var txBytes = 0
    private var lastReceiveAt = Date()

    var onPacket: ((Data) -> Void)?
    var onReady: ((OVPNPushReply) -> Void)?
    var onStateChange: ((Bool) -> Void)?

    init(config: OVPNClientConfiguration, name: String) {
        self.config = config
        self.engineName = name
        self.authUser = config.username
        self.authPass = config.password
    }

    func start() {
        OVPNMetrics.register()
        queue.async { [weak self] in self?.runLoop() }
    }

    func stop() {
        stopCondition.lock()
        stopped = true
        stopCondition.broadcast()
        stopCondition.unlock()
        stateLock.lock()
        let activeControl = control
        let activeTransport = transport
        stateLock.unlock()
        activeControl?.close(error: OVPNError.closed)
        activeTransport?.close()
        // 等控制线程退出对共享状态的访问（最多 1s），避免 TLS/控制通道
        // 在 stop() 返回后还被另一个线程读取。
        stopCondition.lock()
        let deadline = Date().addingTimeInterval(1)
        while !finished, stopCondition.wait(until: deadline) {}
        stopCondition.unlock()
    }

    private static let pingPayloadData = Data(OVPN.pingPayload)

    func deliver(_ packet: Data) {
        guard !packet.isEmpty else { return }
        guard let channel = channels.outboundChannel() else { return }
        do {
            let encrypted = try channel.encryptData(packet)
            stateLock.lock()
            let activeTransport = transport
            stateLock.unlock()
            activeTransport?.send(encrypted)
            stateLock.lock()
            lastDataSend = Date()
            txPackets += 1
            txBytes += packet.count
            let seq = txPackets
            stateLock.unlock()
            if seq <= 8 || seq % 2000 == 0 {
                Diag.log(.verbose, "openvpn", "\(engineName) 发送 #\(seq) \(packet.count)B keyID=\(channel.keyID)")
            }
        } catch {
            Diag.log("openvpn", "\(engineName) 加密失败：\(error.localizedDescription)")
        }
    }

    struct Health {
        var established: Bool
        var lastReceive: Date
        var lastError: String?
        var cipher: String?
        var tlsVersion: String?
        var tlsCipher: String?
        var localIP: String?
        var peerID: UInt32
        var keyID: UInt8
        /// 最近一次 key-method-2 里发给服务端的 OCC options 字符串。
        var occOptions: String?
        /// 当前用于**发送**的数据密钥 epoch。重协商完成后它与 keyID 可能短暂
        /// 不同（旧密钥过渡窗口），`tran-window` 控制这段延迟。
        var outKeyID: UInt8
        var rxPackets: Int
        var txPackets: Int
        var rxBytes: Int
        var txBytes: Int
    }

    func health() -> Health {
        stateLock.lock()
        // 这里同时读数据通道集合的锁，但任何持有该锁的路径都不会反过来
        // 等 stateLock（install/deliver 都是先放锁再取 stateLock），无死锁。
        let outKeyID = channels.outboundChannel()?.keyID ?? stateKeyID
        defer { stateLock.unlock() }
        return Health(established: established, lastReceive: lastReceiveAt, lastError: lastError,
                      cipher: stateCipher, tlsVersion: stateTLSVersion,
                      tlsCipher: stateTLSCipher, localIP: stateLocalIP, peerID: statePeerID,
                      keyID: stateKeyID, occOptions: stateOCCOptions, outKeyID: outKeyID,
                      rxPackets: rxPackets, txPackets: txPackets,
                      rxBytes: rxBytes, txBytes: txBytes)
    }

    // MARK: 会话循环

    private func runLoop() {
        defer {
            stopCondition.lock()
            finished = true
            stopCondition.broadcast()
            stopCondition.unlock()
        }
        stopCondition.lock()
        let alreadyStopped = stopped
        stopCondition.unlock()
        guard !alreadyStopped else { return }

        var backoff: TimeInterval = 2
        while true {
            stopCondition.lock()
            let stop = stopped
            stopCondition.unlock()
            if stop { break }

            do {
                try runSession()
                // runSession 只在被停止时正常返回
                backoff = 2
            } catch {
                stopCondition.lock()
                let stopping = stopped
                stopCondition.unlock()
                if !stopping {
                    recordError(error)
                    Diag.log("openvpn", "\(engineName) 会话结束：\(error.localizedDescription)")
                }
                // 密码/证书被拒、配置本身无效时重试没有意义：前者会让服务端
                // 持续记录失败登录，后者不会自己变好。配置修好会由
                // MergedProvider 热更新重建引擎。
                if case OVPNError.authentication = error {
                    cleanupSession()
                    setEstablished(false)
                    break
                }
                if case OVPNError.config = error {
                    cleanupSession()
                    setEstablished(false)
                    break
                }
            }
            cleanupSession()
            setEstablished(false)
            OVPNProbe.shared.sweep()

            stopCondition.lock()
            let stopNow = stopped
            if !stopNow {
                OVPNMetrics.recordReconnect()
                // 有上限的指数退避 + 抖动，避免服务端故障时所有节点同一时刻重连。
                let delay = min(30, backoff * Double.random(in: 0.8...1.2))
                _ = stopCondition.wait(until: Date().addingTimeInterval(delay))
            }
            let stillStopped = stopped
            stopCondition.unlock()
            if stopNow || stillStopped { break }
            backoff = min(backoff * 2, 30)
        }
    }

    private func recordError(_ error: Error) {
        stateLock.lock()
        lastError = error.localizedDescription
        established = false
        stateLock.unlock()
        Diag.log("openvpn", "\(engineName) 错误：\(error.localizedDescription)")
    }

    private func setEstablished(_ value: Bool) {
        stateLock.lock()
        established = value
        stateLock.unlock()
        if value { OVPNMetrics.established() }
        onStateChange?(value)
    }

    private func cleanupSession() {
        stateLock.lock()
        let activeControl = control
        let activeTransport = transport
        control = nil
        transport = nil
        stateLock.unlock()
        if activeTransport != nil { OVPNMetrics.sessionEnded() }
        activeControl?.close()
        activeTransport?.close()
        // TLS 对象只在控制线程上释放（SSL 句柄不跨线程）
        tls = nil
        channels.reset()
        tlsBuffer.removeAll()
    }

    private func runSession() throws {
        handshakeHardDeadline = config.handshakeTimeout.map { Date().addingTimeInterval($0) }
        let transport = OVPNTransport(host: config.host, port: config.port,
                                      proto: config.proto, net: config.netOptions)
        stateLock.lock()
        self.transport = transport
        stateLock.unlock()
        OVPNMetrics.sessionStarted()
        let cryptor = try config.controlCryptor()
        let control = OVPNControlChannel(transport: transport, cryptor: cryptor,
                                         isTCP: config.proto == "tcp")
        stateLock.lock()
        self.control = control
        stateLock.unlock()
        transport.onPacket = { [weak self, weak control] raw in
            guard let self, let control else { return }
            self.handleRawPacket(raw, control: control)
        }
        transport.onFailure = { [weak self] error in
            self?.control?.close(error: error)
        }
        transport.start()
        if let error = transport.waitReady(timeout: max(0.05, phaseDeadline(15).timeIntervalSinceNow)) {
            try handshakeFailed(error)
        }
        try checkHandshakeDeadline()

        Diag.log("openvpn", "\(engineName) 连接 \(config.remoteAddress) proto=\(config.proto)")

        // 1. 发 hard reset，等 server reset
        try control.sendInitialReset()
        let resetDeadline = phaseDeadline(10)
        while control.remoteSession.isEmpty {
            if Date() >= resetDeadline {
                try checkHandshakeDeadline()
                throw OVPNError.timeout("等不到服务端 hard reset")
            }
            try control.pump(deadline: min(Date().addingTimeInterval(0.5), resetDeadline),
                             stopOnSoftReset: false)
        }
        Diag.log("openvpn", "\(engineName) 收到服务端 reset，开始 TLS 握手")

        // 2. TLS 握手（BoringSSL over 控制通道）
        let tls = try OVPNTLSConnection(control: control, config: config)
        self.tls = tls
        do {
            try tls.handshake(deadline: phaseDeadline(30))
        } catch {
            try handshakeFailed(error)
        }
        try checkHandshakeDeadline()
        tlsBuffer.removeAll()
        printTLSVersion(tls)
#if OVPN_TLS_SELFTEST
        if ProcessInfo.processInfo.environment["OVPN_TLS_KEY_UPDATE_TEST"] == "1" {
            try tls.sendKeyUpdateForTesting()
            Diag.log("openvpn", "\(engineName) 自检：已发送 TLS 1.3 KeyUpdate")
            // 自检脚本据此确认这条代码路径真的执行了（生产构建不包含）。
            FileHandle.standardError.write(Data("OVPN_TLS_SELFTEST_KEY_UPDATE_SENT\n".utf8))
        }
#endif

        // 3. key method 2 交换
        let keys = try doKeyExchange(tls: tls, control: control, isRekey: false)
        // 4. PUSH_REQUEST / PUSH_REPLY
        let push = try requestPush(tls: tls, control: control)
        try checkHandshakeDeadline()
        // 握手成功后清掉总上限：已建立阶段的重协商用各阶段内建超时，
        // 不能被建连时的 handshake-timeout 误伤。
        handshakeHardDeadline = nil
        // auth-gen-token 服务端会推送一次性令牌，后续重协商必须用它代替密码
        if let user = push.authTokenUser, !user.isEmpty { authUser = user }
        if let token = push.authToken { authPass = token }
        let negotiated = try config.negotiateCipher(pushed: push)
        try installDataChannel(keys: keys, push: push, cipher: negotiated, keyID: control.keyID)
        Diag.log("openvpn", "\(engineName) 握手完成 local=\(push.localIP ?? "?")"
                 + "\(push.ipv6Local.map { " local6=\($0)/\(push.ipv6Prefix ?? 64)" } ?? "")"
                 + "\(push.ipv6Remote.map { " remote6=\($0)" } ?? "")"
                 + " tun-ipv6=\(push.tunIPv6)"
                 + " peerID=\(push.peerID == OVPN.peerIDUnset ? "v1" : "\(push.peerID)")"
                 + " cipher=\(negotiated.rawValue)"
                 + " comp=\(push.pushedCompression ? push.compression.rawValue : config.compression.rawValue)"
                 + " routes=\(push.routes) routes6=\(push.ipv6Routes) dns=\(push.dns)")

        stateLock.lock()
        lastError = nil
        stateLock.unlock()
        setEstablished(true)
        onReady?(push)

        // 5. 已建立：驱动 ACK/重传/keepalive，并处理服务端发起的重协商
        while true {
            stopCondition.lock()
            let stop = stopped
            stopCondition.unlock()
            if stop { throw OVPNError.closed }

            try control.pump(deadline: Date().addingTimeInterval(0.5), stopOnSoftReset: true)
            if let reset = control.takePendingSoftReset() {
                try performRekey(reset: reset)
            }
            // 客户端主动重协商（O2）：key 龄超过 reneg-sec 时走与服务端
            // 发起同一条 soft-reset 路径（performRekeyClientInitiated →
            // finishRekey），不另起一套 TLS/密钥流程。
            try maybeInitiateRenegotiation()
            // 服务端可能在已建立阶段主动推送 auth-token / AUTH_FAILED / RESTART。
            // 不读 TLS 的话这些字节会一直堆在 tlsInbox 里（内存增长），而且
            // 下一次重协商会因为令牌过期而失败。
            if let tls = self.tls {
                try drainEstablishedTLS(tls: tls)
            }
            try keepaliveTick(control: control)
        }
    }

    private func printTLSVersion(_ tls: OVPNTLSConnection) {
        let version = tls.negotiatedVersion ?? "?"
        let cipher = tls.negotiatedCipher ?? "?"
        stateLock.lock()
        stateTLSVersion = version
        stateTLSCipher = cipher
        stateLock.unlock()
        Diag.log("openvpn", "\(engineName) TLS 版本=\(version) cipher=\(cipher)"
                 + "\(tls.peerSubject.map { " peer=\($0)" } ?? "")")
    }

    // MARK: key method 2

    /// 阶段 deadline：永远不晚于 `handshake-timeout` 的硬截止时间。
    private func phaseDeadline(_ seconds: TimeInterval) -> Date {
        let deadline = Date().addingTimeInterval(seconds)
        guard let hard = handshakeHardDeadline else { return deadline }
        return min(deadline, hard)
    }

    private var handshakeTimeoutError: OVPNError {
        .timeout("握手超过 handshake-timeout \(Int(config.handshakeTimeout ?? 0))s")
    }

    /// 总超时已到点时抛出明确的 handshake-timeout 错误；否则原样抛底层错误
    /// （证书/协议错误不能被伪装成超时）。返回 Never，调用点不用再兜一层。
    private func handshakeFailed(_ error: Error) throws -> Never {
        // 传输层已经给出「连接为什么建不起来」的具体原因（例如
        // interface-name 绑到不可达网卡时的 NWConnection waiting 原因）：
        // 即使恰好撞上 handshake-timeout 截止时间，也要把根因报出来，
        // 不能换成一句笼统的「握手超时」。
        if case OVPNError.timeout(let message) = error, message.contains("等待原因") {
            throw error
        }
        if let hard = handshakeHardDeadline, Date() >= hard {
            throw handshakeTimeoutError
        }
        throw error
    }

    /// 没有底层错误时检查总超时是否已到点。
    private func checkHandshakeDeadline() throws {
        if let hard = handshakeHardDeadline, Date() >= hard {
            throw handshakeTimeoutError
        }
    }

    private func doKeyExchange(tls: OVPNTLSConnection, control: OVPNControlChannel,
                               isRekey: Bool) throws -> OVPNKeyMaterial {
        let tunMTU = max(576, config.mtu ?? 1500)
        let occCipher = config.dataCiphers.first ?? config.cipher
        let options = ovpnInstallScriptOptionsString(proto: config.proto, cipher: occCipher,
                                                     auth: config.auth,
                                                     compression: config.compression,
                                                     tunMTU: tunMTU)
        let peerInfo = ovpnInstallScriptPeerInfo(cipher: config.cipher,
                                                 dataCiphers: config.dataCiphers,
                                                 compression: config.compression,
                                                 extra: config.peerInfo)
        stateLock.lock()
        stateOCCOptions = options
        stateLock.unlock()
        var record = OVPNKeyMethod2Record()
        record.client = try OVPNKeySource.random()
        record.options = options
        record.peerInfo = peerInfo
        record.username = authUser
        record.password = authPass
        try tls.write(record.marshalClient(), deadline: phaseDeadline(10))

        var serverRecord: OVPNKeyMethod2Record?
        let deadline = phaseDeadline(30)
        while serverRecord == nil {
            switch ovpnParseServerKeyMethod2(tlsBuffer) {
            case .complete(let parsed, let consumed):
                tlsBuffer.removeFirst(consumed)
                serverRecord = parsed
            case .invalid(let message):
                throw OVPNError.protocolViolation("服务端 key-method-2 记录无效：\(message)")
            case .incomplete:
                if Date() >= deadline {
                    try checkHandshakeDeadline()
                    throw OVPNError.timeout("读服务端 key-method-2 记录超时")
                }
                guard let chunk = try tls.read(max: 4096, deadline: deadline) else {
                    try checkHandshakeDeadline()
                    throw OVPNError.timeout("读服务端 key-method-2 记录超时")
                }
                tlsBuffer.append(contentsOf: chunk)
                if tlsBuffer.count > 1 << 20 { throw OVPNError.protocolViolation("TLS 控制缓冲过大") }
            }
        }
        guard let server = serverRecord else { throw OVPNError.protocolViolation("没有服务端记录") }
        record.server = server.server
        let keys = try ovpnDeriveClientKeyMaterial(sources: record,
                                                   clientSession: control.localSession,
                                                   serverSession: control.remoteSession)
        if isRekey {
            Diag.log("openvpn", "\(engineName) 重协商 key 派生完成（keyID=\(control.keyID)）")
        }
        return keys
    }

    // MARK: PUSH

    private func requestPush(tls: OVPNTLSConnection, control: OVPNControlChannel) throws -> OVPNPushReply {
        var overall = phaseDeadline(90)
        var pending: OVPNPushReply?
        var nextRequest = Date()
        while true {
            if Date() >= overall {
                try checkHandshakeDeadline()
                throw OVPNError.timeout("等待 PUSH_REPLY 超时")
            }
            if Date() >= nextRequest {
                try tls.write(Array("PUSH_REQUEST\u{0}".utf8), deadline: phaseDeadline(5))
                nextRequest = Date().addingTimeInterval(5)
            }
            let deadline = min(overall, Date().addingTimeInterval(5))
            guard let message = try readControlMessage(tls: tls, deadline: deadline) else {
                // AUTH_PENDING 可能已经把 overall 延长，但绝不能越过
                // handshake-timeout 的总截止时间。
                if let hard = handshakeHardDeadline, overall > hard { overall = hard }
                continue
            }
            if let reply = try handleControlMessage(message, pending: &pending,
                                                    overallDeadline: &overall, extendAuthPending: true) {
                return reply
            }
            if let hard = handshakeHardDeadline, overall > hard { overall = hard }
        }
    }

    /// 读一条 NUL 结尾的 TLS 控制消息；超时返回 nil。
    private func readControlMessage(tls: OVPNTLSConnection, deadline: Date) throws -> String? {
        while true {
            if let index = tlsBuffer.firstIndex(of: 0) {
                let message = String(decoding: tlsBuffer[0..<index], as: UTF8.self)
                tlsBuffer.removeFirst(index + 1)
                return message
            }
            if Date() >= deadline { return nil }
            guard let chunk = try tls.read(max: 4096, deadline: deadline) else { return nil }
            tlsBuffer.append(contentsOf: chunk)
            if tlsBuffer.count > 1 << 20 { throw OVPNError.protocolViolation("TLS 控制缓冲过大") }
        }
    }

    /// 已建立阶段把 TLS 里所有完整控制消息消费掉。
    ///
    /// 这里用极短的 deadline：没有消息时 SSLRead 会立刻返回 wouldBlock，
    /// 不会拖慢控制循环。
    private func drainEstablishedTLS(tls: OVPNTLSConnection) throws {
        while true {
            var deadline = Date().addingTimeInterval(0.002)
            guard let message = try readControlMessage(tls: tls, deadline: deadline) else {
                return
            }
            if let reply = try handleControlMessage(message, pending: &establishedPushPending,
                                                    overallDeadline: &deadline,
                                                    extendAuthPending: false) {
                establishedPushPending = nil
                let merged = ovpnMergePushReply(push, reply)
                push = merged
                if let user = merged.authTokenUser, !user.isEmpty { authUser = user }
                if let token = merged.authToken { authPass = token }
                Diag.log("openvpn", "\(engineName) 已建立阶段收到控制消息：\(reply.raw.prefix(120))")
            }
        }
    }

    /// 处理一条控制消息。返回非 nil 表示 PUSH_REPLY 已完整。
    private func handleControlMessage(_ message: String, pending: inout OVPNPushReply?,
                                      overallDeadline: inout Date,
                                      extendAuthPending: Bool) throws -> OVPNPushReply? {
        if message.hasPrefix("AUTH_FAILED") {
            throw OVPNError.authentication(message)
        }
        if message.hasPrefix("AUTH_PENDING") {
            let timeout = Self.authPendingTimeout(message)
            Diag.log("openvpn", "\(engineName) 服务端要求延迟认证 timeout=\(timeout)s")
            // 仅初始握手的 PUSH 等待可以延长；重协商里的 token 探测必须保持短。
            if extendAuthPending {
                overallDeadline = max(overallDeadline, Date().addingTimeInterval(Double(timeout)))
            }
            return nil
        }
        if message.hasPrefix("RESTART") || message.hasPrefix("HALT") || message.hasPrefix("EXIT") {
            throw OVPNError.serverTerminated(message)
        }
        if message.hasPrefix("PUSH_REPLY") {
            let reply = try ovpnParsePushReply(message)
            let merged = ovpnMergePushReply(pending, reply)
            pending = merged
            if reply.pushContinuation == 2 { return nil }
            pending = nil
            return merged
        }
        if message.hasPrefix("INFO") {
            Diag.log("openvpn", "\(engineName) 服务端消息：\(message)")
            return nil
        }
        return nil
    }

    private static func authPendingTimeout(_ message: String) -> Int {
        for part in message.split(separator: ",") {
            let fields = part.split(whereSeparator: { $0 == " " })
            if fields.count == 2, fields[0] == "timeout", let n = Int(fields[1]) {
                return min(n, 1800)
            }
        }
        return 60
    }

    private func installDataChannel(keys: OVPNKeyMaterial, push: OVPNPushReply,
                                    cipher: OVPNCipher, keyID: UInt8) throws {
        // 服务端推送的压缩设置优先于本地配置（与 OpenVPN 的 push 语义一致）；
        // 但实际压缩（推送 comp-lzo/compress lzo → .lzo）另受一道门：本地配置
        // 没显式启用过（config.compression != .lzo）时默认拒绝推送的 LZO，
        // 对齐上游 2.4+ 默认禁用压缩的姿态（VORACLE）。stub 类帧不压缩数据，
        // 不受此门限制。OVPNLZO 实现本身不因这道门改动。
        if push.pushedCompression, push.compression == .lzo, config.compression != .lzo {
            throw OVPNError.protocolViolation(
                "服务端推送 comp-lzo 压缩，但本地未显式配置启用压缩；默认拒绝"
                    + "（对齐上游默认禁用压缩，防 VORACLE）。如需启用，请在节点配置"
                    + "设置 comp-lzo yes（或 comp-lzo adaptive / compress lzo）")
        }
        let compression = push.pushedCompression ? push.compression : config.compression
        let channel = try OVPNDataChannel(keys: keys, cipher: cipher, auth: config.auth,
                                          peerID: push.peerID, keyID: keyID,
                                          compression: compression)
        // mihomo `tran-window`：重协商后旧密钥还能被接受/继续用于发送的时长。
        // 未配置时用 OpenVPN 默认的 3600s（官方 behavior）。
        channels.install(channel, transitionWindow: config.transitionWindow ?? OVPN.transitionWindow)
        self.push = push
        stateLock.lock()
        stateCompression = compression
        stateLock.unlock()
        self.pingInterval = push.ping ?? config.ping ?? 0
        self.pingRestart = push.pingRestart ?? config.pingRestart ?? 0
        dataKeyEstablishedAt = Date()
        stateLock.lock()
        lastDataReceive = Date()
        lastDataSend = Date()
        stateCipher = cipher.rawValue
        stateLocalIP = push.localIP
        statePeerID = push.peerID
        stateKeyID = keyID
        lastReceiveAt = Date()
        stateLock.unlock()
    }

    // MARK: 数据面

    private func handleRawPacket(_ raw: Data, control: OVPNControlChannel) {
        guard !raw.isEmpty else { return }
        let (opcode, _) = OVPN.parseOpcode(raw[raw.startIndex])
        if opcode == .dataV1 || opcode == .dataV2 {
            guard let decoded = channels.decryptData(raw) else { return }
            let plainData = decoded.plain
            stateLock.lock()
            let now = Date()
            lastDataReceive = now
            rxPackets += 1
            rxBytes += plainData.count
            lastReceiveAt = now
            stateLock.unlock()
            if plainData.count == Self.pingPayloadData.count && plainData == Self.pingPayloadData { return }
            if OVPNProbe.shared.handleReply(plainData, engine: engineName) { return }
            onPacket?(plainData)
        } else {
            control.enqueue(raw)
        }
    }

    private func keepaliveTick(control: OVPNControlChannel) throws {
        let now = Date()
        stateLock.lock()
        let sinceSend = now.timeIntervalSince(lastDataSend)
        let lastReceive = lastDataReceive
        stateLock.unlock()
        if pingInterval > 0, sinceSend >= Double(pingInterval) {
            if let channel = channels.outboundChannel() {
                do {
                    let encrypted = try channel.encryptData(Self.pingPayloadData)
                    transport?.send(encrypted)
                    stateLock.lock()
                    lastDataSend = now
                    stateLock.unlock()
                    Diag.log("openvpn", "\(engineName) 空闲 \(pingInterval)s，发送 keepalive ping")
                } catch {
                    throw error
                }
            }
        }
        // 控制包（含 ACK）也算「收到过东西」：服务端的 ping 可能被它自己
        // 的 ping-restart 覆盖，但数据面完全静默时控制面仍可能有流量。
        let lastAny = max(lastReceive, control.lastReceive)
        if pingRestart > 0, now.timeIntervalSince(lastAny) >= Double(pingRestart) {
            throw OVPNError.timeout("\(pingRestart)s 内没有收到任何数据包（ping-restart）")
        }
    }

    // MARK: 重协商

    /// 生效 reneg-sec（秒）：PUSH_REPLY 里的 `reneg-sec` 优先，其次本地
    /// 配置，最后上游默认 3600（options.c 的 renegotiate_seconds 初值）。
    /// 0 表示禁用——上游 `should_trigger_renegotiation` 在值为 0 时时间
    /// 条件恒假，两侧各自的 0 只禁用自己这侧的触发。
    private func effectiveRenegSec() -> Int {
        if let push = self.push {
            for option in push.raw.split(separator: ",") {
                let fields = option.split(whereSeparator: { $0 == " " || $0 == "\t" })
                    .map(String.init)
                guard fields.first == "reneg-sec", fields.count >= 2 else { continue }
                if fields[1].lowercased() == "never" { return 0 }
                if let value = Int(fields[1]) { return value }
            }
        }
        return config.renegSec ?? 3600
    }

    /// 数据密钥年龄到达 reneg-sec 时由客户端发起 soft reset（O2）。
    /// 与上游一致：只按时间触发（字节/包数触发 reneg-bytes/pkts 不实现，
    /// 配置里出现会经通用分支明确拒绝）；客户端生效值恒等配置上限、无
    /// 服务端那侧的 10% 抖动（renegotiation.rst）。
    private func maybeInitiateRenegotiation() throws {
        let renegSec = effectiveRenegSec()
        guard renegSec > 0, let establishedAt = dataKeyEstablishedAt,
              Date().timeIntervalSince(establishedAt) >= Double(renegSec) else {
            return
        }
        try performRekeyClientInitiated()
    }

    private func performRekeyClientInitiated() throws {
        guard push != nil, let control else {
            throw OVPNError.protocolViolation("客户端主动重协商时还没有可用的会话状态")
        }
        let newKeyID = OVPN.nextKeyID(control.keyID)
        Diag.log("openvpn", "\(engineName) 客户端发起重协商（reneg-sec=\(effectiveRenegSec())s 到期）keyID=\(newKeyID)")
        // 与服务端发起时的回复对称：先切到新 epoch（清可靠层状态），
        // 再以新 keyID 发 soft reset，后续 TLS/密钥流程共用 finishRekey。
        control.adoptEpoch(newKeyID)
        try control.sendSoftReset()
        try finishRekey()
    }

    private func performRekey(reset: OVPNControlPacket) throws {
        guard let push else {
            throw OVPNError.protocolViolation("收到 soft reset 但还没有可用的会话状态")
        }
        let newKeyID = reset.keyID
        guard newKeyID == OVPN.nextKeyID(control?.keyID ?? 0) else {
            throw OVPNError.protocolViolation("soft reset 的 keyID 不是下一 epoch")
        }
        guard let control else { throw OVPNError.closed }
        Diag.log("openvpn", "\(engineName) 服务端发起重协商 keyID=\(newKeyID)")
        control.adoptEpoch(newKeyID)
        control.markReceived(reset.messageID)
        try control.sendSoftReset()
        try finishRekey()
    }

    /// 两种发起方向共用的重协商尾段：关旧 TLS、新 TLS 握手、key-method-2、
    /// 短暂探测新 auth-token 的 PUSH_REPLY、安装新数据密钥。
    private func finishRekey() throws {
        guard let push, let control else {
            throw OVPNError.protocolViolation("重协商时还没有可用的会话状态")
        }

        tls?.close()
        tls = nil
        let tls = try OVPNTLSConnection(control: control, config: config)
        self.tls = tls
        tlsBuffer.removeAll()
        try tls.handshake(deadline: Date().addingTimeInterval(30))
        printTLSVersion(tls)
        let keys = try doKeyExchange(tls: tls, control: control, isRekey: true)

        // OpenVPN 2.6 重协商时通常不重发 PUSH_REPLY，但可能推送新的 auth-token。
        // 这里只做很短的探测，不能因为服务端不发而卡住重协商。
        var newPush = push
        var pending: OVPNPushReply?
        var tokenDeadline = Date().addingTimeInterval(0.3)
        while true {
            if let message = try readControlMessage(tls: tls, deadline: tokenDeadline) {
                if let reply = try handleControlMessage(message, pending: &pending,
                                                        overallDeadline: &tokenDeadline,
                                                        extendAuthPending: false) {
                    newPush = ovpnMergePushReply(push, reply)
                }
            } else {
                break
            }
            if Date() >= tokenDeadline { break }
        }
        if let user = newPush.authTokenUser, !user.isEmpty { authUser = user }
        if let token = newPush.authToken { authPass = token }

        let cipher = try config.negotiateCipher(pushed: newPush)
        try installDataChannel(keys: keys, push: newPush, cipher: cipher, keyID: control.keyID)
        Diag.log("openvpn", "\(engineName) 重协商完成 keyID=\(control.keyID)")
    }
}

// MARK: - 引擎

/// 合并模式下的原生 OpenVPN 引擎（L3 / tun 透传）。
///
/// 与 WGEngine 同类：把明文 IP 包加密后发往服务端，回包解密后交给
/// PacketDispatcher。源地址由 dispatcher 改写成 PUSH_REPLY 里的 ifconfig
/// 地址（三层隧道必须，否则服务端按源地址回包对不上）。
final class OpenVPNEngine: TunnelEngine, TunnelStreamDialerSource, @unchecked Sendable {
    let name: String
    private(set) var routes: [String] = []
    /// PUSH 下发的本地地址（仅供协议栈使用，不挂 utun）。
    private(set) var assignedAddresses: [String] = []
    /// 四层模式不向 utun 挂载任何地址。
    var addresses: [String] { [] }
    var operatesAsL4Tunnel: Bool { true }
    private let stackSlot = TunnelStackSlot()
    private(set) var dnsServers: [String] = []
    let dnsMatchDomain = ""
    private(set) var mtu = 1500
    private(set) var outboundTargets: [String] = []
    var terminatesFlows: Bool { false }

    var tunnelSourceAddress: String? {
        guard let first = assignedAddresses.first(where: { !$0.contains(":") }) else { return nil }
        return first.split(separator: "/").first.map(String.init) ?? first
    }

    var tunnelSourceAddress6: String? {
        guard let first = assignedAddresses.first(where: { $0.contains(":") }) else { return nil }
        return first.split(separator: "/").first.map(String.init) ?? first
    }

    private let stateLock = NSLock()
    private var configuration: OVPNClientConfiguration?
    private var configError: Error?
    private var discoveredPush: OVPNPushReply?
    private var client: OVPNClient?
    private var outbound: ((Data) -> Void)?
    private var networkChange: (() -> Void)?

    init(name: String) {
        self.name = name
    }

    /// 只计算路由 / 地址 / DNS / MTU。PUSH_REPLY 要等握手之后才拿到，
    /// 因此这里先用配置值；拿到 push 后由 onReady 重新计算并触发重下发。
    func prepare(config: [String: Any]) {
        stateLock.lock()
        defer { stateLock.unlock() }
        do {
            let parsed = try OVPNClientConfiguration.parse(config)
            configuration = parsed
            configError = nil
            outboundTargets = [parsed.remoteAddress]
        } catch {
            configError = error
            outboundTargets = []
        }
        recomputeLocked()
    }

    private func recomputeLocked() {
        guard let configuration else {
            routes = []
            assignedAddresses = []
            dnsServers = []
            mtu = 1500
            return
        }
        if let push = discoveredPush {
            if configuration.routes.isEmpty {
                var pushed = push.routes
                if push.redirect {
                    pushed = ["0.0.0.0/1", "128.0.0.0/1"] + pushed
                }
                // `route-ipv6` 推送与 IPv4 路由独立：即使服务端没推 IPv4
                // 路由，IPv6 路由也必须装上。
                routes = pushed + push.ipv6Routes
            } else {
                routes = configuration.routes + push.ipv6Routes
            }
            var configured = configuration.addresses
            if configured.isEmpty, let ip = push.localIP {
                configured = ["\(ip)/\(push.localPrefix ?? 32)"]
            }
            if let ip6 = push.ipv6Local {
                let cidr = "\(ip6)/\(push.ipv6Prefix ?? 64)"
                if !configured.contains(cidr) { configured.append(cidr) }
            }
            assignedAddresses = configured
            // 隧道内网段本身也要进分类表（四层模式下路由表项指向
            // .stream(本节点)）：内核把该网段的包送进 utun 后由分类器
            // 送进流式引擎；若分类器不认识它就会判成 DIRECT 再写回
            // flow，形成回环（与 WG 的 10.0.0.0/24 同理）。IPv6 同理。
            if let ip = push.localIP, let addr = IPPrefix.parseIP(ip) {
                let covered = routes.contains { cidr in
                    IPPrefix(cidr: cidr)?.contains(addr) == true
                }
                if !covered, let prefixLength = push.localPrefix, prefixLength < 32,
                   let subnet = IPPrefix(cidr: "\(ip)/\(prefixLength)") {
                    routes.append("\(IPPrefix.string(subnet.address))/\(prefixLength)")
                }
            }
            if let ip6 = push.ipv6Local, let prefixLength = push.ipv6Prefix, prefixLength < 128,
               let prefix = IPv6Prefix(cidr: "\(ip6)/\(prefixLength)") {
                let cidr = "\(IPv6Prefix.string(prefix.address))/\(prefixLength)"
                if !routes.contains(cidr) { routes.append(cidr) }
            }
            dnsServers = configuration.dns.isEmpty ? push.dns : configuration.dns
            let pushedMTU = push.tunMTU ?? configuration.mtu ?? 1500
            mtu = max(576, pushedMTU)
        } else {
            routes = configuration.routes
            assignedAddresses = configuration.addresses
            dnsServers = configuration.dns
            mtu = max(576, configuration.mtu ?? 1500)
        }
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        prepare(config: config)
        stateLock.lock()
        let configuration = self.configuration
        let error = self.configError
        stateLock.unlock()
        if let error {
            completion(error)
            return
        }
        guard let configuration else {
            completion(OVPNError.config("配置为空"))
            return
        }
        let client = OVPNClient(config: configuration, name: name)
        client.onPacket = { [weak self] packet in
            guard let self else { return }
            if let stack = self.streamStack(), stack.handleInboundIPPacket(packet) {
                return
            }
            // 四层模式：未被协议栈终结的包不写回 utun（PUSH 地址无接口）。
        }
        client.onReady = { [weak self] push in
            guard let self else { return }
            Diag.log("openvpn", "\(self.name) PUSH_REPLY local=\(push.localIP ?? "?")/"
                     + "\(push.localPrefix ?? 32) routes=\(push.routes.count) dns=\(push.dns.count)")
            self.stateLock.lock()
            self.discoveredPush = push
            self.recomputeLocked()
            self.stateLock.unlock()
            // 真实地址/路由只有握手后才知道，必须让 MergedProvider 重算并
            // 重新下发 utun 设置（与 Tailscale 拿到真实 100.x 的处理相同）。
            DispatchQueue.global(qos: .userInitiated).async {
                self.networkChange?()
            }
        }
        stateLock.lock()
        self.client = client
        stateLock.unlock()
        client.start()
        completion(nil)
    }

    func stop() {
        stackSlot.stop()
        stateLock.lock()
        let client = self.client
        self.client = nil
        stateLock.unlock()
        client?.stop()
        OVPNProbe.shared.sweep()
    }

    /// 四层拨号器：经协议栈拨号进入统一四层引擎（地址 PUSH 后才就绪，
    /// 拨号器恒注册、建连时实时读栈）。
    func makeStreamDialer() -> ProxyDialer? {
        return TunnelStreamDialer(name: name) { [weak self] in
            self?.streamStack()
        }
    }

    private func streamStack() -> TunnelNetstack? {
        stateLock.lock()
        let assigned = assignedAddresses
        let dns = dnsServers
        let currentMTU = mtu
        let allowInbound = configuration?.allowInbound ?? false
        stateLock.unlock()
        guard let raw = assigned.first(where: { !$0.contains(":") }) else {
            stackSlot.stop()
            return nil
        }
        let address = raw.split(separator: "/").first.map(String.init) ?? raw
        guard !address.isEmpty else {
            stackSlot.stop()
            return nil
        }
        return stackSlot.get(address: address, dnsServers: dns, mtu: currentMTU,
                             allowInbound: allowInbound) { [weak self] pkt in
            self?.deliver(pkt, domain: nil, policy: nil)
        }
    }

    func deliver(_ packet: Data, domain: String?, policy: String?) {
        client?.deliver(packet)
    }

    func onOutbound(_ handler: @escaping (Data) -> Void) {
        outbound = handler
    }

    func setNetworkChangeHandler(_ handler: @escaping () -> Void) {
        networkChange = handler
    }

    func health() -> Bool? {
        guard let client else { return nil }
        let health = client.health()
        if health.established { return true }
        return health.lastError == nil ? nil : false
    }

    /// 控制通道实际协商到的 TLS 版本/套件（未握手时为 nil）。
    /// 自检与状态日志用；证书校验失败时这里也是 nil。
    var tlsVersion: String? { client?.health().tlsVersion }
    var tlsCipher: String? { client?.health().tlsCipher }

    /// 数据通道当前协商到的 cipher（未握手时为 nil）。
    var negotiatedCipher: String? { client?.health().cipher }
    /// 最近一次 key-method-2 里发给服务端的 OCC options 字符串。
    var occOptionsString: String? { client?.health().occOptions }
    /// 当前数据密钥 epoch 与出向使用的 epoch（重协商过渡期两者不同）。
    var keyID: UInt8? { client?.health().keyID }
    var outboundKeyID: UInt8? { client?.health().outKeyID }

    /// 已解密的数据通道包数。自检用：验证对端 keepalive ping 真的到达并
    /// 被数据面处理（ping 就是一条普通的数据通道包）。
    var receivedPacketCount: Int? { client?.health().rxPackets }

    /// 最近一次会话错误（自检在握手失败时用它尽快退出）。
    var currentError: String? { client?.health().lastError }

    func freshness() -> Double? {
        guard let client else { return nil }
        let health = client.health()
        guard health.established else { return nil }
        return Date().timeIntervalSince(health.lastReceive)
    }

    func logStatus(_ reason: String) {
        guard let client else {
            Diag.log("openvpn", "\(name) 状态(\(reason))：未启动")
            return
        }
        let health = client.health()
        let peer = health.peerID == OVPN.peerIDUnset ? "P_DATA_V1" : "P_DATA_V2 peer-id=\(health.peerID)"
        let state = health.established
            ? "已连接 local=\(health.localIP ?? "?") cipher=\(health.cipher ?? "?") tls=\(health.tlsVersion ?? "?")/\(health.tlsCipher ?? "?") \(peer) keyID=\(health.keyID)"
            : "未连接 error=\(health.lastError ?? "无")"
        Diag.log("openvpn", "\(name) 状态(\(reason))：\(state) rx=\(health.rxPackets)包/\(health.rxBytes)B tx=\(health.txPackets)包/\(health.txBytes)B")
    }

    /// 延迟探测：构造 TCP SYN 从本引擎送进隧道，回包在数据面被拦截并记 RTT。
    func probeLatency(completion: @escaping (Double?) -> Void) {
        stateLock.lock()
        let push = discoveredPush
        let source = tunnelSourceAddress
        let routeList = routes
        stateLock.unlock()
        guard health() != false, let source else {
            completion(nil)
            return
        }
        guard let target = Self.probeTarget(push: push, source: source, routes: routeList) else {
            Diag.log("latency", "\(name) 算不出 OpenVPN 探测目标")
            completion(nil)
            return
        }
        guard let packet = OVPNProbe.shared.makeProbe(engine: name, target: target, source: source) else {
            completion(nil)
            return
        }
        Diag.log("latency", "\(name) OpenVPN 发出 SYN \(source) → \(target)")
        deliver(packet, domain: nil, policy: nil)
        // 回包异步到达，由数据面记录到 LatencyStore
        completion(nil)
    }

    private static func probeTarget(push: OVPNPushReply?, source: String, routes: [String]) -> String? {
        if let remote = push?.remoteIP, remote != source { return remote }
        if let gateway = push?.gateway, gateway != source { return gateway }
        if let local = push?.localIP, let prefix = push?.localPrefix,
           let cidr = IPPrefix(cidr: "\(local)/\(prefix)") {
            var candidate = cidr.address &+ (1 << 24)
            if IPPrefix.string(candidate) == source { candidate = cidr.address &+ (2 << 24) }
            if cidr.contains(candidate) { return IPPrefix.string(candidate) }
        }
        for cidr in routes where !cidr.contains(":") {
            guard let prefix = IPPrefix(cidr: cidr) else { continue }
            var candidate = prefix.address &+ (1 << 24)
            if IPPrefix.string(candidate) == source { candidate = prefix.address &+ (2 << 24) }
            if prefix.contains(candidate) { return IPPrefix.string(candidate) }
        }
        return nil
    }

    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) {
        let command = String(data: message, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard command == "status" else {
            completion(nil)
            return
        }
        stateLock.lock()
        let currentClient = client
        let cfg = configuration
        let push = discoveredPush
        let assigned = assignedAddresses
        let currentRoutes = routes
        let currentDNS = dnsServers
        let currentMTU = mtu
        let cfgErr = configError?.localizedDescription ?? ""
        stateLock.unlock()

        guard currentClient != nil || cfg != nil else {
            completion(nil)
            return
        }
        let health = currentClient?.health()
        let payload: [String: Any] = [
            "engine": name,
            "type": "openvpn",
            "state": (health?.established ?? false) ? "connected" : "disconnected",
            "server": cfg?.remoteAddress ?? "",
            "proto": cfg?.proto.uppercased() ?? "",
            "localIP": health?.localIP ?? "",
            "assigned": assigned,
            "gateway": push?.gateway ?? push?.remoteIP ?? "",
            "routes": currentRoutes,
            "dns": currentDNS,
            "mtu": currentMTU,
            "cipher": health?.cipher ?? "",
            "occ": health?.occOptions ?? "",
            "tlsVersion": health?.tlsVersion ?? "",
            "tlsCipher": health?.tlsCipher ?? "",
            "peerID": (health == nil || health?.peerID == OVPN.peerIDUnset) ? -1 : Int(health!.peerID),
            "keyID": Int(health?.keyID ?? 0),
            "outKeyID": Int(health?.outKeyID ?? 0),
            "rxPackets": health?.rxPackets ?? 0,
            "txPackets": health?.txPackets ?? 0,
            "rxBytes": health?.rxBytes ?? 0,
            "txBytes": health?.txBytes ?? 0,
            "lastReceive": health.map { Int64($0.lastReceive.timeIntervalSince1970) } ?? Int64(0),
            "error": health?.lastError ?? cfgErr,
        ]
        completion(try? JSONSerialization.data(withJSONObject: payload))
    }
}
