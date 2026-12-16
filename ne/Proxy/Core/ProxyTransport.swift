import Foundation
import Network
import Security

/// 代理服务器的 TLS 参数。
///
/// 除了 Network.framework 能表达的 sni/skip-verify/alpn，还有 mihomo 的通用
/// TLS 修饰器：mTLS（certificate/private-key）、ECH（ech-opts）、证书 pinning
/// （fingerprint）与显式名字校验（name-cert-verify）。这些选项在
/// `BoringTLSStream` 上生效；一个都没配时仍走原来的系统 TLS，行为不变。
struct ProxyTLS {
    /// SNI。留空时用服务器地址（域名），IP 地址时置空（不写入 ClientHello SNI）。
    var serverName: String
    /// 证书主机名/IP 校验目标（保留 IP 字面量，供 BoringTLS 启用 IP SAN 校验）。
    var verifyHost: String = ""
    var skipVerify: Bool
    var alpn: [String]

    /// 客户端证书/私钥（已解析成 PEM 文本；原值可能是 PEM 文本或文件路径）。
    var clientCertificatePEM: String = ""
    var clientPrivateKeyPEM: String = ""

    /// ECH：已解码的 ECHConfigList（含 2 字节长度前缀）。
    var echConfigList: Data?
    /// 证书 pinning。与 mihomo `component/ca` 一致：**整张证书 DER** 的
    /// SHA-256（十六进制，可带冒号），命中链上任意一张即通过；不是 SPKI 哈希。
    var fingerprint: String = ""
    /// 显式证书名字校验；为空时用 serverName。
    var nameCertVerify: String = ""

    /// 解析阶段发现的配置问题。dialer 在 connect 时必须把它当错误抛出，
    /// 不能忽略后按普通 TLS 连接。
    var configError: String?

    /// 是否必须走 BoringSSL 路径。默认（只有 sni/skip/alpn）仍用系统 TLS。
    var needsBoringTLS: Bool {
        !clientCertificatePEM.isEmpty || echConfigList != nil
            || !fingerprint.isEmpty || !nameCertVerify.isEmpty
    }

    /// 从节点配置里取 TLS 参数。
    /// - sni：显式覆盖；否则用 server（仅当 server 是域名）。
    static func from(config: [String: String], server: String,
                     maps: [String: [String: String]] = [:]) -> ProxyTLS {
        var name = config["sni"] ?? config["servername"] ?? ""
        if name.isEmpty { name = server }
        let rawHost = name
        // 对 IP 不设 ClientHello SNI（RFC 6066 §3），但保留在 verifyHost 中供 BoringTLS 做 IP SAN 校验
        if IPv4Address(name) != nil || IPv6Address(name) != nil { name = "" }
        let skip = config.bool("skip-cert-verify")
        let alpn = (config["alpn"] ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        var tls = ProxyTLS(serverName: name, verifyHost: rawHost, skipVerify: skip, alpn: alpn)
        tls.applyModifiers(config: config, maps: maps)
        return tls
    }

    /// 解析通用 TLS 修饰器。任何「看起来配了但实现不了」的形态都写进
    /// `configError`，由 dialer 明确失败——静默退回系统 TLS 会让 ECH 的
    /// 外层 SNI、mTLS 的客户端证书全部失效。
    private mutating func applyModifiers(config: [String: String],
                                         maps: [String: [String: String]]) {
        let certificate = (config["certificate"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let privateKey = (config["private-key"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if certificate.isEmpty != privateKey.isEmpty {
            configError = "certificate 与 private-key 必须成对配置"
            return
        }
        if !certificate.isEmpty {
            let cert = Self.loadPEM(certificate, label: "certificate")
            if let error = cert.error { configError = error; return }
            let key = Self.loadPEM(privateKey, label: "private-key")
            if let error = key.error { configError = error; return }
            clientCertificatePEM = cert.pem ?? ""
            clientPrivateKeyPEM = key.pem ?? ""
        }

        let rawFingerprint = (config["fingerprint"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !rawFingerprint.isEmpty {
            let normalized = rawFingerprint
                .replacingOccurrences(of: ":", with: "")
                .lowercased()
            // mihomo 对这个字段的语义是「证书 DER 的 SHA-256」。浏览器指纹
            // 名字（chrome/firefox/...）是 client-fingerprint，混用要明确报错。
            let browserNames: Set<String> = ["chrome", "firefox", "safari", "ios",
                                             "android", "edge", "360", "qq",
                                             "random", "randomized"]
            if browserNames.contains(normalized) {
                configError = "fingerprint=「\(rawFingerprint)」是浏览器指纹；"
                    + "pinning 需要证书 DER 的 SHA-256 十六进制（浏览器指纹见 client-fingerprint）"
                return
            }
            guard normalized.count == 64,
                  normalized.allSatisfy({ $0.isHexDigit }) else {
                configError = "fingerprint 必须是 32 字节（sha256）十六进制"
                return
            }
            fingerprint = normalized
        }

        let nameVerify = (config["name-cert-verify"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !nameVerify.isEmpty { nameCertVerify = nameVerify }

        guard let ech = maps["ech-opts"], !ech.isEmpty else { return }
        let allowed: Set<String> = ["enable", "config", "query-server-name"]
        if let unknown = ech.keys.first(where: { !allowed.contains($0) }) {
            configError = "ech-opts 不支持字段「\(unknown)」"
            return
        }
        let enabled = ["true", "1", "yes"].contains((ech["enable"] ?? "").lowercased())
        if !enabled {
            // mihomo：enable=false 时即使带了 config 也不开 ECH。
            return
        }
        let query = (ech["query-server-name"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !query.isEmpty {
            configError = "ech-opts.query-server-name 未实现（不做 DNS HTTPS 记录查询，请直接给 config）"
            return
        }
        let encoded = (ech["config"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if encoded.isEmpty {
            configError = "ech-opts.enable=true 需要 ech-opts.config（base64 ECHConfigList；未实现 HTTPS 记录自动查询）"
            return
        }
        guard let list = Data(base64Encoded: encoded), !list.isEmpty else {
            configError = "ech-opts.config 不是合法 base64"
            return
        }
        echConfigList = list
    }

    /// certificate/private-key 的值可能是 PEM 文本，也可能是文件路径
    /// （mihomo 两种都支持）。NE 沙箱里读不到文件时必须明确报错。
    private static func loadPEM(_ value: String, label: String)
        -> (pem: String?, error: String?) {
        if value.contains("-----BEGIN") { return (value, nil) }
        let path = value
        guard let data = FileManager.default.contents(atPath: path),
              let text = String(data: data, encoding: .utf8) else {
            return (nil, "\(label) 既不是 PEM 文本，也不是可读文件：\(path)"
                + "（NE 扩展沙箱里只能用扩展可访问的路径）")
        }
        guard text.contains("-----BEGIN") else {
            return (nil, "\(label) 文件 \(path) 里没有 PEM 内容")
        }
        return (text, nil)
    }

#if BORING_TLS
    /// 转成 BoringSSL 路径的参数。
    func boringOptions() -> BoringTLSOptions {
        let options = BoringTLSOptions()
        options.serverName = serverName.isEmpty ? verifyHost : serverName
        options.skipVerify = skipVerify
        options.alpn = alpn
        options.clientCertificatePEM = clientCertificatePEM.isEmpty
            ? nil : clientCertificatePEM
        options.clientPrivateKeyPEM = clientPrivateKeyPEM.isEmpty
            ? nil : clientPrivateKeyPEM
        options.echConfigList = echConfigList
        options.fingerprintHex = fingerprint.isEmpty ? nil : fingerprint
        options.nameCertVerify = nameCertVerify.isEmpty ? nil : nameCertVerify
        return options
    }
#endif
}

/// mihomo 每节点网络选项（`adapter/outbound/base.go` 的 BasicOption：
/// `interface-name` / `tfo` / `mptcp` / `routing-mark` / `ip-version`）。
///
/// 解析与拒绝语义集中在这一个结构里：各协议拨号器只负责把选项传给共享拨号层
/// （`ProxyTransport.connect/connectStream`、`DirectEgress.dial`），不在协议
/// 实现里各写一遍。**空选项 = 完全不修改 NWParameters**，默认行为与实现该
/// 功能之前完全一致。
///
/// 平台语义（都实测过，不是猜测）：
/// - `interface-name`：Network.framework 用 `NWParameters.requiredInterface`
///   表达，NWInterface 只能从 NWPath 里取；网卡不存在（if_nametoindex=0）在
///   解析阶段拒绝，存在但不在当前网络路径上在建连阶段明确报错。
/// - `ip-version`：mihomo 的合法值只有 dual / ipv4 / ipv6 / ipv4-prefer /
///   ipv6-prefer（constant.DNSPrefer）。dual 保持本仓库原有解析策略；
///   其它值按「域名解析族 + 连接族」强制。
/// - `tfo` / `mptcp`：Network.framework 的实现路径在本平台不可用（见下面
///   `parse` 里的实测结论），明确拒绝而不是静默忽略。
/// - `routing-mark`：BSD socket 没有 SO_MARK（Linux 专有），明确拒绝。
struct NetOptions: Sendable, Equatable {
    /// mihomo `ip-version` 的全部合法取值（constant.DNSPrefer）。
    enum IPVersion: String, Sendable {
        case dual
        case ipv4
        case ipv6
        case ipv4Prefer = "ipv4-prefer"
        case ipv6Prefer = "ipv6-prefer"
    }

    /// 出站 socket 绑定的网卡；空 = 不绑定（走系统路由，保持原行为）。
    var interfaceName = ""
    /// 见 `IPVersion`。
    var ipVersion: IPVersion = .dual

    var hasOptions: Bool { !interfaceName.isEmpty || ipVersion != .dual }

    struct Parsed {
        let options: NetOptions
        /// 非 nil = 该节点的网络选项必须被拒绝（注册与建连阶段都要用）。
        let error: String?
    }

    /// 从节点配置解析。任何非法/未实现的取值都返回明确原因，绝不静默降级。
    static func parse(config: [String: String]) -> Parsed {
        var options = NetOptions()

        let interfaceName = (config["interface-name"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !interfaceName.isEmpty {
            guard if_nametoindex(interfaceName) != 0 else {
                return Parsed(options: options,
                              error: "interface-name=\(interfaceName) 不存在"
                                  + "（if_nametoindex=0），无法绑定指定网卡")
            }
            options.interfaceName = interfaceName
        }

        if config.bool("tfo") {
            return Parsed(options: options,
                          error: "tfo=true 未实现：Network.framework 的 TCP Fast Open"
                              + "（NWParameters.allowFastOpen）要求调用方在连接 ready 之前"
                              + "发送幂等早期数据，本拨号层在 ready 之后才发协议握手；实测"
                              + "allowFastOpen=true 时连接停在 preparing 永不 ready，单独设置"
                              + "NWProtocolTCP.Options.enableFastOpen 也没有任何 TFO 行为"
                              + "（netstat 的 TFO 计数不变）。明确拒绝，不静默忽略。")
        }

        if config.bool("mptcp") {
            return Parsed(options: options,
                          error: "mptcp=true 未实现：需要 Multipath Networking Entitlement"
                              + "（com.apple.developer.networking.multipath），本项目"
                              + " entitlements 未包含该权限；实测设置"
                              + " NWParameters.multipathServiceType=.handover 后连接成功但"
                              + " netstat 的 MPTCP attempt / handover 计数始终为 0（系统按普通"
                              + " TCP 走）。明确拒绝，不静默降级。")
        }

        let routingMark = (config["routing-mark"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !routingMark.isEmpty {
            guard let mark = Int(routingMark) else {
                return Parsed(options: options,
                              error: "routing-mark=\(routingMark) 不是整数")
            }
            // mihomo 默认 0 = 不打 mark；非零值在 macOS 上没有对应实现。
            if mark != 0 {
                return Parsed(options: options,
                              error: "routing-mark=\(mark) 在 macOS 上不支持：BSD socket"
                                  + " 没有 Linux 的 SO_MARK（mihomo 在非 Linux 平台也只是"
                                  + "打一条警告后忽略）。明确拒绝，不静默忽略。")
            }
        }

        let rawIPVersion = (config["ip-version"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !rawIPVersion.isEmpty {
            guard let version = IPVersion(rawValue: rawIPVersion.lowercased()) else {
                return Parsed(options: options,
                              error: "ip-version=\(rawIPVersion) 非法（mihomo 取值："
                                  + "dual / ipv4 / ipv6 / ipv4-prefer / ipv6-prefer）")
            }
            options.ipVersion = version
        }

        return Parsed(options: options, error: nil)
    }

    /// 已经接线网络选项的协议类型。
    ///
    /// 其余类型收到合法选项时不能静默忽略：注册阶段明确拒绝。每个协议接线
    /// 只需要在 connect 里把解析出的 `net` 传给共享拨号层（ProxyTransport /
    /// DirectEgress），语义自动一致。
    static let supportedTypes: Set<String> = [
        "socks5", "socks5-tls", "socks", "http", "https", "trojan",
        "vless", "hysteria2", "hy2", "hysteria",
        "ss", "shadowsocks", "vmess", "ssr", "shadowsocksr",
        "tuic", "shadowquic", "anytls", "trusttunnel",
    ]

    /// 注册阶段的统一校验（`StreamProxyEngine.register` 与自检共用）。
    ///
    /// 返回 nil = 接受；否则是必须拒绝的明确原因。三类：
    /// 1. 非法/平台不支持的取值（由 `parse` 判定）；
    /// 2. 链式拨号（dialer-proxy / underlying-proxy）：网络选项属于本节点的
    ///    出站连接，链式下底层连接由前置拨号器建立，配了不会生效；
    /// 3. 该协议类型还没接线网络选项。
    static func registrationRejection(type: String,
                                      config: [String: String]) -> String? {
        let parsed = parse(config: config)
        if let error = parsed.error { return error }
        guard parsed.options.hasOptions else { return nil }
        let chainKey = ["dialer-proxy", "underlying-proxy"].first {
            !(config[$0] ?? "").trimmingCharacters(in: .whitespaces).isEmpty
        }
        if let chainKey {
            return "同时配置了 \(chainKey) 与网络选项（interface-name/ip-version）："
                + "链式拨号下本节点的出站连接由前置拨号器建立，网络选项不会生效"
        }
        if !supportedTypes.contains(type.lowercased()) {
            return "type \(type) 尚未接线网络选项（当前已实现：socks5 / socks5-tls /"
                + " http / https / trojan 与 DIRECT），拒绝注册而不是静默忽略"
        }
        return nil
    }
}

// MARK: - NetOptions 生效

extension NetOptions {
    /// 按 `ip-version` 得到真正要拨的地址。
    ///
    /// dual 保持本仓库原有策略（原样返回，由调用方决定 IPv4 优先等既有行为）；
    /// 单一族 / prefer 才在这里解析，并把「目标地址族与配置冲突」明确报错。
    func dialAddress(for host: String) -> Result<String, Error> {
        let bare = Self.bareAddress(host)
        let isIPv4 = IPv4Address(bare) != nil
        let isIPv6 = IPv6Address(bare) != nil
        let literal = isIPv4 || isIPv6

        switch (ipVersion, literal) {
        case (.dual, _):
            return .success(host)
        case (.ipv4Prefer, _), (.ipv6Prefer, _):
            // prefer 只影响域名解析；字面量目标没有第二种地址可选，原样使用。
            return literal ? .success(host) : resolveDomain(host)
        case (.ipv4, true):
            return isIPv4 ? .success(host)
                : .failure(DialerError.badConfig(
                    "ip-version=ipv4 与 IPv6 目标 \(host) 冲突（明确拒绝，不改地址族）"))
        case (.ipv6, true):
            return isIPv6 ? .success(host)
                : .failure(DialerError.badConfig(
                    "ip-version=ipv6 与 IPv4 目标 \(host) 冲突（明确拒绝，不改地址族）"))
        case (.ipv4, false), (.ipv6, false):
            return resolveDomain(host)
        }
    }

    /// 只按配置的族解析域名。prefer 是「优先族有结果就用它，没有回退另一族」。
    private func resolveDomain(_ host: String) -> Result<String, Error> {
        let prefer: (first: Int32, second: Int32?, label: String)
        switch ipVersion {
        case .ipv4: prefer = (AF_INET, nil, "ipv4")
        case .ipv6: prefer = (AF_INET6, nil, "ipv6")
        case .ipv4Prefer: prefer = (AF_INET, AF_INET6, "ipv4-prefer")
        case .ipv6Prefer: prefer = (AF_INET6, AF_INET, "ipv6-prefer")
        case .dual: prefer = (AF_INET, AF_INET6, "dual")
        }
        if let address = Self.resolve(host, family: prefer.first) {
            return .success(address)
        }
        if let second = prefer.second, let address = Self.resolve(host, family: second) {
            return .success(address)
        }
        return .failure(DialerError.badConfig(
            "ip-version=\(prefer.label) 解析 \(host) 失败：没有可用的"
            + (prefer.first == AF_INET6 ? " IPv6（AAAA）" : " IPv4（A）") + "地址"))
    }

    private static func resolve(_ host: String, family: Int32) -> String? {
        var hints = addrinfo()
        hints.ai_family = family
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let first = result else {
            return nil
        }
        defer { freeaddrinfo(first) }
        var pointer: UnsafeMutablePointer<addrinfo>? = first
        while let info = pointer {
            if let addr = info.pointee.ai_addr {
                var buffer = [CChar](repeating: 0,
                                     count: Int(INET6_ADDRSTRLEN))
                if family == AF_INET6 {
                    var raw = addr.withMemoryRebound(to: sockaddr_in6.self,
                                                    capacity: 1) { $0.pointee.sin6_addr }
                    if inet_ntop(AF_INET6, &raw, &buffer,
                                 socklen_t(INET6_ADDRSTRLEN)) != nil {
                        return String(cString: buffer)
                    }
                } else {
                    var raw = addr.withMemoryRebound(to: sockaddr_in.self,
                                                    capacity: 1) { $0.pointee.sin_addr }
                    if inet_ntop(AF_INET, &raw, &buffer,
                                 socklen_t(INET_ADDRSTRLEN)) != nil {
                        return String(cString: buffer)
                    }
                }
            }
            pointer = info.pointee.ai_next
        }
        return nil
    }

    /// 把 `interface-name` 应用到一条 NWConnection 的参数上。
    ///
    /// - Parameter destination: 实际要连的地址。回环 / 未指定地址**不绑定**：
    ///   与 mihomo `component/dialer/bind_darwin.go` 一致（非 global unicast
    ///   目的地跳过绑定），且对回环目标绑物理网卡会让连接直接失败（实测）。
    /// - Returns: nil = 成功或无需绑定；否则是明确失败原因。
    func applyInterface(to params: NWParameters, destination: String) -> String? {
        guard !interfaceName.isEmpty else { return nil }
        guard !Self.skipsInterfaceBinding(destination) else { return nil }
        guard let interface = NetInterfaceResolver.shared.interface(named: interfaceName)
        else {
            return "interface-name=\(interfaceName) 无法绑定：该网卡不在当前网络路径上"
                + "（Network.framework 只允许用 NWPath 提供的 NWInterface 表达"
                + " requiredInterface）"
        }
        params.requiredInterface = interface
        return nil
    }

    static func bareAddress(_ host: String) -> String {
        host.split(separator: "%", maxSplits: 1).first.map(String.init) ?? host
    }

    /// 不能/不需要绑定网卡的目标：回环与未指定地址（0.0.0.0 / ::）。
    static func skipsInterfaceBinding(_ host: String) -> Bool {
        let bare = bareAddress(host)
        if bare.lowercased() == "localhost" { return true }
        var v4 = in_addr()
        if bare.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            // s_addr 是网络序：127.0.0.0/8 的第一个八位组在最低字节。
            return (v4.s_addr & 0xff) == 127 || v4.s_addr == 0
        }
        var v6 = in6_addr()
        guard bare.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 else {
            return false
        }
        return withUnsafeBytes(of: v6) { raw in
            guard raw.count == 16 else { return false }
            for i in 0..<15 where raw[i] != 0 { return false }
            return raw[15] == 0 || raw[15] == 1
        }
    }
}

/// 配置里的网卡名 → `NWInterface`。
///
/// NWInterface 没有公开构造器，只能从 NWPath 里拿；所以维护一个共享的
/// NWPathMonitor 缓存。配置的网卡必须出现在当前 path 上；不存在由
/// `NetOptions.parse`（if_nametoindex）拒绝，存在但不在 path 上在这里明确报错，
/// 绝不静默改走默认路由。
final class NetInterfaceResolver: @unchecked Sendable {
    static let shared = NetInterfaceResolver()

    private let cond = NSCondition()
    private let monitor = NWPathMonitor()
    private let monitorQueue = DispatchQueue(label: "com.alick.flame.net.interface")
    private var interfaces: [String: NWInterface] = [:]
    private var started = false
    private var firstPathArrived = false

    /// 预热（注册阶段校验过网卡名后调用，避免第一次建连时等待 path）。
    func warmUp() { startIfNeeded() }

    func interface(named name: String) -> NWInterface? {
        startIfNeeded()
        // 最多等 3 秒拿到第一份 path（与 PhysicalPath.start 的等待一致）；
        // 使用 NSCondition 阻塞等待并由 pathUpdateHandler 立即唤醒，消除 20ms usleep 轮询。
        let deadline = Date().addingTimeInterval(3)
        cond.lock()
        defer { cond.unlock() }
        while true {
            if let found = interfaces[name] { return found }
            if firstPathArrived || Date() >= deadline { return nil }
            if !cond.wait(until: deadline) {
                return interfaces[name]
            }
        }
    }

    private func startIfNeeded() {
        cond.lock()
        if started {
            cond.unlock()
            return
        }
        started = true
        cond.unlock()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            var map: [String: NWInterface] = [:]
            map.reserveCapacity(path.availableInterfaces.count)
            for interface in path.availableInterfaces {
                map[interface.name] = interface
            }
            self.cond.lock()
            self.interfaces = map
            self.firstPathArrived = true
            self.cond.broadcast()
            self.cond.unlock()
        }
        monitor.start(queue: monitorQueue)
    }
}

/// 建链与握手阶段的共享工具。
/// Network.framework 在对端正常关闭时，有时把「没有更多数据」报成
/// `NWError.posix(ENOMSG)` 而不是 `isComplete = true`。只有 TLS 连接会稳定
/// 给出 close_notify；明文 TCP（ss/socks5/http）上这个误报很常见。
func isPeerClosed(_ error: Error?) -> Bool {
    // ENODATA（96，"No message available on STREAM"）是 Network.framework 对
    // 明文 TCP 被对端正常关闭时的常见报法；TLS 连接一般给 isComplete。
    func closed(_ code: POSIXErrorCode) -> Bool { code == .ENODATA || code == .ENOMSG }
    if let nw = error as? NWError, case .posix(let code) = nw { return closed(code) }
    // Network.framework 有时直接把 POSIXError 传出来
    if let p = error as? POSIXError { return closed(p.code) }
    return false
}

/// 订阅/节点常见的 `client-fingerprint` 短名归一化（对齐 mihomo/Xray uTLS 常用别名）。
enum ClientFingerprint {
    private static let randomPool = ["chrome-133", "firefox-148", "safari-26"]

    /// 将用户输入归一化为 `RealityTLSStream` 支持的 profile 名；不支持时返回 nil。
    ///
    /// 裸短名（chrome/firefox/safari 等）默认指向带 X25519MLKEM768 的当前浏览器
    /// 形态；显式写出旧版本号（chrome-120/firefox-120/safari-16）仍走旧形态，
    /// 作为老版本 REALITY 服务端的回退选项保留。
    static func normalize(_ raw: String) -> String? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !value.isEmpty else { return nil }
        switch value {
        case "chrome", "edge", "android", "360", "qq":
            return "chrome-133"
        case "chrome-120":
            return "chrome"
        case "chrome-133":
            return "chrome-133"
        case "firefox":
            return "firefox-148"
        case "firefox-120":
            return "firefox-120"
        case "firefox-148":
            return "firefox-148"
        case "safari", "ios":
            return "safari-26"
        case "safari-16":
            return "safari-16"
        case "safari-26":
            return "safari-26"
        case "random", "randomized":
            return randomPool.randomElement() ?? "chrome-133"
        default:
            return nil
        }
    }
}

enum ProxyTransport {
    /// 默认物理出口网卡提供者（由 MergedProvider 注入 `PhysicalPath.shared.interface` / `.index`）。
    /// 当节点未指定 `interface-name` 且目标为公网 IP 时自动绑定，避免外联依赖脆弱的 `/32` 排除路由。
    nonisolated(unsafe) static var defaultPhysicalInterface: (@Sendable () -> NWInterface?)?
    nonisolated(unsafe) static var defaultPhysicalInterfaceIndex: (@Sendable () -> UInt32)?

    // MARK: - REALITY 直连建流（混合 key_share 回退）

    /// 混合 key_share（X25519MLKEM768）握手失败缓存：按 host:port 记一次
    /// 认证失败时刻，TTL 内同一目标直接走无混合组形态，避免连老服务端时
    /// 每次建连都先交一轮必然失败的 PQ 握手。
    private static let pqFailureLock = NSLock()
    // 由 pqFailureLock 保护，Swift 6 并发检查需要 unsafe 标注。
    nonisolated(unsafe) private static var pqFailureCache: [String: Date] = [:]
    private static let pqFailureTTL: TimeInterval = 600

    private static func realityPQFailureCached(host: String, port: UInt16) -> Bool {
        pqFailureLock.lock()
        defer { pqFailureLock.unlock() }
        let key = "\(host):\(port)"
        guard let at = pqFailureCache[key] else { return false }
        if Date().timeIntervalSince(at) > pqFailureTTL {
            pqFailureCache.removeValue(forKey: key)
            return false
        }
        return true
    }

    private static func recordRealityPQFailure(host: String, port: UInt16) {
        pqFailureLock.lock()
        let now = Date()
        pqFailureCache["\(host):\(port)"] = now
        let cutoff = now.addingTimeInterval(-pqFailureTTL)
        pqFailureCache = pqFailureCache.filter { $0.value >= cutoff }
        pqFailureLock.unlock()
    }

    /// 是否是 REALITY 认证拒绝（拿到真实站证书）：RTLErrorCode 顺序
    /// Config=1, Resolve=2, Socket=3, HandshakeTimeout=4, Handshake=5,
    /// RealityAuth=6（见 RealityTLS.h）。普通网络超时/RST 不算在内，
    /// 不触发回退。
    private static func isRealityAuthError(_ error: Error?) -> Bool {
        guard let ns = error as NSError? else { return false }
        return ns.domain == RTLErrorDomain && ns.code == 6
    }

    /// REALITY 直连建流：默认带 X25519MLKEM768 混合 key_share（当前版服务端
    /// 要求）；仅当握手以认证拒绝失败时回退无混合组重试一次并记短期缓存。
    static func connectRealityStream(host: String, port: UInt16, sni: String,
                                     publicKey: Data, shortId: Data?,
                                     alpn: [String]?, queue: DispatchQueue,
                                     completion: @escaping (RealityTLSStream, Error?) -> Void) {
        func attempt(preferHybrid: Bool) {
            let stream = RealityTLSStream(host: host, port: port, sni: sni,
                                          publicKey: publicKey, shortId: shortId,
                                          alpn: alpn,
                                          preferHybridKeyShare: preferHybrid)
            stream.whenReady { error in
                if let error, preferHybrid, isRealityAuthError(error) {
                    recordRealityPQFailure(host: host, port: port)
                    stream.cancel()
                    attempt(preferHybrid: false)
                    return
                }
                queue.async { completion(stream, error) }
            }
        }
        attempt(preferHybrid: !realityPQFailureCached(host: host, port: port))
    }

    /// 判断是否为公网 IPv4（排除回环、RFC1918 私网、CGNAT 100.64/10、链路本地），
    /// 防止把经 WG/Tailnet 内网可达的代理服务器错误绑到物理网卡。
    private static func isPublicIPv4(_ host: String) -> Bool {
        var addr = in_addr()
        guard host.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return false }
        let v = UInt32(bigEndian: addr.s_addr)
        let a = (v >> 24) & 0xFF
        let b = (v >> 16) & 0xFF
        if a == 0 || a == 10 || a == 127 { return false }
        if a == 100 && (b >= 64 && b <= 127) { return false }
        if a == 169 && b == 254 { return false }
        if a == 172 && (b >= 16 && b <= 31) { return false }
        if a == 192 && b == 168 { return false }
        if a >= 224 { return false }
        return true
    }

    private static func isPublicIPv6(_ host: String) -> Bool {
        var addr = in6_addr()
        guard host.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return false }
        return withUnsafeBytes(of: addr) { raw in
            guard raw.count == 16 else { return false }
            var allZero = true
            for i in 0..<15 where raw[i] != 0 { allZero = false; break }
            if allZero && (raw[15] == 0 || raw[15] == 1) { return false }
            if (raw[0] & 0xFE) == 0xFC { return false }
            if raw[0] == 0xFE && (raw[1] & 0xC0) == 0x80 { return false }
            if raw[0] == 0xFF { return false }
            return true
        }
    }

    private static func isPublicSockaddr(_ addr: UnsafePointer<sockaddr>) -> Bool {
        let family = Int32(addr.pointee.sa_family)
        if family == AF_INET {
            let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let v = UInt32(bigEndian: sin.sin_addr.s_addr)
            let a = (v >> 24) & 0xFF
            let b = (v >> 16) & 0xFF
            if a == 0 || a == 10 || a == 127 { return false }
            if a == 100 && (b >= 64 && b <= 127) { return false }
            if a == 169 && b == 254 { return false }
            if a == 172 && (b >= 16 && b <= 31) { return false }
            if a == 192 && b == 168 { return false }
            if a >= 224 { return false }
            return true
        }
        if family == AF_INET6 {
            var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            return withUnsafeBytes(of: &sin6.sin6_addr) { raw in
                guard raw.count == 16 else { return false }
                var allZero = true
                for i in 0..<15 where raw[i] != 0 { allZero = false; break }
                if allZero && (raw[15] == 0 || raw[15] == 1) { return false }
                if (raw[0] & 0xFE) == 0xFC { return false }
                if raw[0] == 0xFE && (raw[1] & 0xC0) == 0x80 { return false }
                if raw[0] == 0xFF { return false }
                return true
            }
        }
        return false
    }

    private static func isLoopbackOrUnspecified(_ addr: UnsafePointer<sockaddr>) -> Bool {
        let family = Int32(addr.pointee.sa_family)
        if family == AF_INET {
            let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let v = UInt32(bigEndian: sin.sin_addr.s_addr)
            return ((v >> 24) & 0xFF) == 127 || v == 0
        }
        if family == AF_INET6 {
            var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            return withUnsafeBytes(of: &sin6.sin6_addr) { raw in
                guard raw.count == 16 else { return false }
                for i in 0..<15 where raw[i] != 0 { return false }
                return raw[15] == 0 || raw[15] == 1
            }
        }
        return false
    }

    /// 为直连 NWConnection（UDP/TCP）绑定默认物理网卡，避免 TUN 模式下公网目标回环进 utun。
    static func applyDefaultPhysicalInterface(to params: NWParameters, host: String,
                                              net: NetOptions = NetOptions()) {
        let bare = NetOptions.bareAddress(host)
        if !net.interfaceName.isEmpty {
            _ = net.applyInterface(to: params, destination: bare)
            return
        }
        guard !NetOptions.skipsInterfaceBinding(bare), let iface = defaultPhysicalInterface?() else {
            return
        }
        if IPv4Address(bare) != nil {
            if isPublicIPv4(bare) { params.requiredInterface = iface }
        } else if IPv6Address(bare) != nil {
            if isPublicIPv6(bare) { params.requiredInterface = iface }
        } else if let v4 = resolvedIPv4(bare) {
            if isPublicIPv4(v4) { params.requiredInterface = iface }
        } else {
            params.requiredInterface = iface
        }
    }

    /// 为直连 POSIX socket 绑定物理网卡（IP_BOUND_IF / IPV6_BOUND_IF），避免 TUN 回环。
    static func bindDefaultPhysicalInterface(fd: Int32, addr: UnsafePointer<sockaddr>?,
                                             family: Int32, explicitInterface: String = "") {
        guard let addr else { return }
        var bindIdx: UInt32 = 0
        if !explicitInterface.isEmpty {
            let idx = if_nametoindex(explicitInterface)
            if idx > 0 && !isLoopbackOrUnspecified(addr) { bindIdx = idx }
        } else if let idx = defaultPhysicalInterfaceIndex?(), idx > 0, isPublicSockaddr(addr) {
            bindIdx = idx
        }
        guard bindIdx > 0 else { return }
        var idx = bindIdx
        if family == AF_INET {
            setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
        } else if family == AF_INET6 {
            setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
        }
    }

    private static let globalRuntimeLock = NSLock()
    private nonisolated(unsafe) static var _keepAliveInterval: Int = 0
    private nonisolated(unsafe) static var _tcpConcurrent: Bool = false
    private nonisolated(unsafe) static var _defaultInterfaceName: String = ""

    static func setKeepAliveInterval(_ seconds: Int) {
        globalRuntimeLock.lock()
        _keepAliveInterval = max(0, seconds)
        globalRuntimeLock.unlock()
    }

    static func setTCPConcurrent(_ enabled: Bool) {
        globalRuntimeLock.lock()
        _tcpConcurrent = enabled
        globalRuntimeLock.unlock()
    }

    static func setDefaultInterfaceName(_ name: String) {
        globalRuntimeLock.lock()
        _defaultInterfaceName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        globalRuntimeLock.unlock()
    }

    private static var keepAliveInterval: Int {
        globalRuntimeLock.lock(); defer { globalRuntimeLock.unlock() }
        return _keepAliveInterval
    }

    private static var tcpConcurrent: Bool {
        globalRuntimeLock.lock(); defer { globalRuntimeLock.unlock() }
        return _tcpConcurrent
    }

    private static var defaultInterfaceName: String {
        globalRuntimeLock.lock(); defer { globalRuntimeLock.unlock() }
        return _defaultInterfaceName
    }

    private static func resolveAllIPs(_ host: String, limit: Int = 4) -> [String] {
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 { return [host] }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, host, &v6) == 1 { return [host] }
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return [] }
        defer { freeaddrinfo(first) }
        var out: [String] = []
        var seen = Set<String>()
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur, out.count < limit {
            if info.pointee.ai_family == AF_INET, let sa = info.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let ip = String(cString: buf)
                    if seen.insert(ip).inserted { out.append(ip) }
                }
            } else if info.pointee.ai_family == AF_INET6, let sa = info.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                var addr = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                if inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    let ip = String(cString: buf)
                    if seen.insert(ip).inserted { out.append(ip) }
                }
            }
            cur = info.pointee.ai_next
        }
        return out
    }

    /// 建一条到代理服务器的连接，TCP 就绪（TLS 则握手完成）后回调。
    ///
    /// `net` 是该节点的 mihomo 网络选项；空选项（默认）时不修改任何参数，
    /// 行为与之前完全一致。
    static func connect(server: String, port: UInt16, tls: ProxyTLS?,
                        net: NetOptions = NetOptions(),
                        queue: DispatchQueue,
                        completion: @escaping @Sendable (Result<ManagedNWConnection, Error>) -> Void) {
        var effectiveNet = net
        if effectiveNet.interfaceName.isEmpty, !defaultInterfaceName.isEmpty {
            effectiveNet.interfaceName = defaultInterfaceName
        }
        if tcpConcurrent {
            let candidates = Self.resolveAllIPs(server)
            if candidates.count > 1 {
                final class NWRace: @unchecked Sendable {
                    let lock = NSLock()
                    var settled = false
                    var remaining: Int
                    var conns: [ManagedNWConnection] = []
                    var lastError: Error = DialerError.transport("代理并发建连失败")
                    init(total: Int) { self.remaining = total }
                }
                let race = NWRace(total: candidates.count)
                for ip in candidates {
                    connectSingle(endpointHost: ip, port: port, tls: tls, net: effectiveNet, queue: queue) { result in
                        switch result {
                        case .success(let conn):
                            race.lock.lock()
                            let won = !race.settled
                            if won { race.settled = true }
                            let losers = won ? race.conns.filter { $0 !== conn } : []
                            race.lock.unlock()
                            if won {
                                for c in losers { c.close() }
                                completion(.success(conn))
                            } else {
                                conn.close()
                            }
                        case .failure(let err):
                            race.lock.lock()
                            race.lastError = err
                            race.remaining -= 1
                            let allFailed = !race.settled && race.remaining <= 0
                            if allFailed { race.settled = true }
                            let finalErr = race.lastError
                            race.lock.unlock()
                            if allFailed {
                                completion(.failure(finalErr))
                            }
                        }
                    }
                }
                return
            }
        }
        let endpointHost: String
        switch effectiveNet.dialAddress(for: server) {
        case .failure(let error):
            completion(.failure(error))
            return
        case .success(let address):
            endpointHost = effectiveNet.ipVersion == .dual
                ? (Self.resolvedIPv4(address) ?? address) : address
        }
        connectSingle(endpointHost: endpointHost, port: port, tls: tls, net: effectiveNet, queue: queue, completion: completion)
    }

    private static func connectSingle(endpointHost: String, port: UInt16, tls: ProxyTLS?,
                                      net: NetOptions,
                                      queue: DispatchQueue,
                                      completion: @escaping @Sendable (Result<ManagedNWConnection, Error>) -> Void) {
        let tcp = NWProtocolTCP.Options()
        // 代理协议都是小包交互，Nagle 会和延迟 ACK 一起制造 40ms 停顿
        tcp.noDelay = true
        let ka = keepAliveInterval
        if ka > 0 {
            tcp.enableKeepalive = true
            tcp.keepaliveIdle = ka
            tcp.keepaliveInterval = ka
        }
        let params: NWParameters
        if let tls {
            let options = NWProtocolTLS.Options()
            let sec = options.securityProtocolOptions
            if !tls.serverName.isEmpty {
                sec_protocol_options_set_tls_server_name(sec, tls.serverName)
            }
            if tls.skipVerify {
                sec_protocol_options_set_verify_block(sec, { _, _, complete in
                    complete(true)
                }, queue)
            }
            for proto in tls.alpn {
                sec_protocol_options_add_tls_application_protocol(sec, proto)
            }
            params = NWParameters(tls: options, tcp: tcp)
        } else {
            params = NWParameters(tls: nil, tcp: tcp)
        }
        if let error = net.applyInterface(to: params, destination: endpointHost) {
            completion(.failure(DialerError.badConfig(error)))
            return
        }
        if net.interfaceName.isEmpty,
           !NetOptions.skipsInterfaceBinding(endpointHost),
           Self.isPublicIPv4(endpointHost),
           let iface = Self.defaultPhysicalInterface?() {
            params.requiredInterface = iface
        }
        let conn = ManagedNWConnection(host: NWEndpoint.Host(endpointHost),
                                       port: NWEndpoint.Port(rawValue: port)!,
                                       using: params)
        // 失败与成功可能先后到达（例如先 ready 后 failed）。状态回调强持有 conn，
        // 直到 ready 交接或终态 close() 摘掉回调打破自环；否则局部变量释放后连接会被
        // 封装层的 deinit 提前取消。
        let once = OnceFlag()
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                guard once.fire() else {
                    // 完成回调已由失败/超时路径交付：迟到 ready 必须摘回调并关闭，
                    // 否则连接被状态回调自环持有而滞留。
                    conn.stateUpdateHandler = nil
                    conn.close()
                    return
                }
                conn.stateUpdateHandler = nil
                completion(.success(conn))
            case .failed(let e):
                conn.close()
                if once.fire() { completion(.failure(DialerError.transport("TCP \(e)"))) }
            case .cancelled:
                conn.close()
                if once.fire() { completion(.failure(DialerError.transport("连接被取消"))) }
            case .waiting(let e):
                // TLS 握手/证书校验失败在 Network.framework 里表现为 .waiting，
                // 不是 .failed；继续等只会挂到超时，错误也丢了。证书问题等不到
                // 网络恢复，明确失败（详见 Self.isFatalWaiting）。
                if Self.isFatalWaiting(e) {
                    conn.close()
                    if once.fire() {
                        completion(.failure(DialerError.transport(
                            Self.describeFatalWaiting(e))))
                    }
                }
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    /// 建一条到代理服务器的字节流。普通节点与 `connect` 完全等价（返回
    /// NWConnectionStream 包装的系统 TLS/TCP）；只有出现 mTLS / ECH /
    /// fingerprint / name-cert-verify 时才改走 BoringSSL（BoringTLSStream）。
    ///
    /// 为什么单独一个入口：这三个协议（trojan/anytls/https）现在都按
    /// ProxyStream 工作，但在需要自定义 ClientHello 的节点上系统 TLS 根本
    /// 表达不了；分层放在这里，协议的握手代码不用关心 TLS 是谁跑的。
    static func connectStream(server: String, port: UInt16, tls: ProxyTLS?,
                              net: NetOptions = NetOptions(),
                              queue: DispatchQueue,
                              completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let tls else {
            connect(server: server, port: port, tls: nil, net: net,
                    queue: queue) { result in
                switch result {
                case .failure(let error): completion(.failure(error))
                case .success(let conn): completion(.success(NWConnectionStream(conn)))
                }
            }
            return
        }
        if let configError = tls.configError {
            completion(.failure(DialerError.badConfig(configError)))
            return
        }
        guard tls.needsBoringTLS else {
            connect(server: server, port: port, tls: tls, net: net,
                    queue: queue) { result in
                switch result {
                case .failure(let error): completion(.failure(error))
                case .success(let conn): completion(.success(NWConnectionStream(conn)))
                }
            }
            return
        }
#if BORING_TLS
        // 自定义 TLS 需要裸 TCP：先建明文连接，再在其上跑 BoringSSL。
        connect(server: server, port: port, tls: nil, net: net, queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let conn):
                BoringTLSStream.connect(base: NWConnectionStream(conn),
                                        options: tls.boringOptions(),
                                        queue: queue) { tlsResult in
                    completion(tlsResult.map { $0 as ProxyStream })
                }
            }
        }
#else
        // 这个构建没编 BoringTLS（大多数自检脚本按最小源清单编译）。
        // 特殊 TLS 修饰器无法实现，必须明确失败——绝不静默退回系统 TLS。
        completion(.failure(DialerError.badConfig(
            "该构建未启用 BoringTLS，无法使用 mTLS/ECH/fingerprint/name-cert-verify")))
#endif
    }

    /// `.waiting` 里哪些错误是真的等不到恢复的。
    ///
    /// 证书链/主机名/协议版本这类 TLS 错误不会因为网络恢复而变好；而
    /// `.waiting` 的其它原因（例如暂时没有可用网络路径）Network.framework
    /// 会自己重试，不应该当成失败。
    ///
    /// `ECONNREFUSED` 同样是定论：对端主机上没有监听者，重试不会变好
    /// （Network.framework 却把它报成 `.waiting` 并永远不重试成功）。不在这里
    /// 失败的话，任何代理拨号——包括链式拨号的前置——都会一直挂到上层超时，
    /// 真实错误也丢了。
    static func isFatalWaiting(_ error: NWError) -> Bool {
        if case .tls = error { return true }
        if case .posix(let code) = error, code == .ECONNREFUSED { return true }
        return false
    }

    /// `.waiting` 里致命错误的可读文案：TLS 失败保留 "TLS " 前缀（既有日志/
    /// 自检按它断言），连接被拒绝说明是端口上没有监听者而不是超时。
    static func describeFatalWaiting(_ error: NWError) -> String {
        if case .tls = error { return "TLS \(error)" }
        return "连接被拒绝（对端端口没有监听）：\(error)"
    }

    private static func resolvedIPv4(_ host: String) -> String? {
        if IPv4Address(host) != nil { return host }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        hints.ai_flags = AI_ADDRCONFIG
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let info = result else {
            return nil
        }
        defer { freeaddrinfo(info) }
        var addr = sockaddr_in()
        memcpy(&addr, info.pointee.ai_addr, min(MemoryLayout<sockaddr_in>.size,
                                                Int(info.pointee.ai_addrlen)))
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &addr.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
            return nil
        }
        return String(cString: buf)
    }

    static func send(_ conn: ManagedNWConnection, _ data: Data,
                     completion: @escaping (Error?) -> Void) {
        conn.send(content: data, completion: .contentProcessed { err in
            completion(err.map { DialerError.transport("\($0)") })
        })
    }

    /// 握手阶段精确读取 n 字节。只读 n 字节，不会把后续数据吞掉。
    static func readExactly(_ conn: ManagedNWConnection, _ n: Int,
                            completion: @escaping @Sendable (Result<[UInt8], Error>) -> Void) {
        conn.receive(minimumIncompleteLength: n, maximumLength: n) { data, _, isDone, err in
            if let err {
                completion(.failure(DialerError.transport("\(err)")))
                return
            }
            guard let data, data.count == n else {
                completion(.failure(DialerError.transport(isDone ? "连接已关闭" : "读到的字节数不足")))
                return
            }
            completion(.success([UInt8](data)))
        }
    }

    /// 读到标记为止（HTTP 代理的响应头）。多读到的字节通过 leftover 返回，
    /// 不能丢——那可能已经是目标端发来的数据。
    static func readUntil(_ conn: ManagedNWConnection, marker: Data, limit: Int,
                          completion: @escaping @Sendable (Result<(Data, Data), Error>) -> Void) {
        final class BufBox: @unchecked Sendable { var buffer = Data() }
        let box = BufBox()
        @Sendable func step() {
            if let range = box.buffer.range(of: marker) {
                let head = box.buffer[..<range.upperBound]
                let tail = box.buffer[range.upperBound...]
                completion(.success((Data(head), Data(tail))))
                return
            }
            if box.buffer.count > limit {
                completion(.failure(DialerError.transport("响应头过长")))
                return
            }
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isDone, err in
                if let err {
                    completion(.failure(DialerError.transport("\(err)")))
                    return
                }
                if let data, !data.isEmpty {
                    box.buffer.append(data)
                    step()
                } else if isDone {
                    completion(.failure(DialerError.transport("连接在响应头之前关闭")))
                } else {
                    step()
                }
            }
        }
        step()
    }
}

/// 帧格式协议共用的精确读取。
enum StreamRead {
    /// 读满 n 字节。对端在帧边界（一字节都没读到）正常关闭时返回 `.success(nil)`；
    /// 读到一半被截断则报错。
    static func exactly(_ conn: ManagedNWConnection, _ n: Int, queue: DispatchQueue,
                        completion: @escaping @Sendable (Result<Data?, Error>) -> Void) {
        guard n > 0 else { completion(.success(Data())); return }
        final class BufBox: @unchecked Sendable { var buffer = Data() }
        let box = BufBox()
        @Sendable func step() {
            let want = n - box.buffer.count
            conn.receive(minimumIncompleteLength: want, maximumLength: want) {
                data, _, isDone, err in
                if let err {
                    if box.buffer.isEmpty && isPeerClosed(err) {
                        completion(.success(nil))
                    } else {
                        completion(.failure(DialerError.transport("\(err)")))
                    }
                    return
                }
                if let data, !data.isEmpty {
                    box.buffer.append(data)
                    if box.buffer.count >= n {
                        completion(.success(box.buffer))
                    } else {
                        step()
                    }
                } else if isDone {
                    if box.buffer.isEmpty {
                        completion(.success(nil))
                    } else {
                        completion(.failure(DialerError.transport("帧被截断")))
                    }
                } else {
                    queue.async { step() }
                }
            }
        }
        step()
    }
}

extension StreamRead {
    /// 从任意 ProxyStream 精确读 n 字节（WebSocket 叠在 TCP/TLS 之上时用）。
    static func exactly(stream: ProxyStream, _ n: Int,
                        completion: @escaping @Sendable (Result<Data?, Error>) -> Void) {
        guard n > 0 else { completion(.success(Data())); return }
        let reader = ExactlyReader(stream: stream, need: n, completion: completion)
        reader.step()
    }

    /// 从任意 ProxyStream 读到 marker 为止，多读到的字节作为 leftover 返回
    /// （HTTP 升级响应后可能紧跟首批数据，不能丢）。
    static func until(stream: ProxyStream, marker: Data, limit: Int,
                      completion: @escaping @Sendable (Result<(Data, Data), Error>) -> Void) {
        let reader = UntilReader(stream: stream, marker: marker, limit: limit,
                                 completion: completion)
        reader.step()
    }
}

/// 读到标记为止的累加器（同 ExactlyReader：类里存可变状态，避免跨 @Sendable 闭包）。
private final class UntilReader: @unchecked Sendable {
    private let stream: ProxyStream
    private let marker: Data
    private let limit: Int
    private let completion: (Result<(Data, Data), Error>) -> Void
    private var buffer = Data()
    private var finished = false

    init(stream: ProxyStream, marker: Data, limit: Int,
         completion: @escaping (Result<(Data, Data), Error>) -> Void) {
        self.stream = stream
        self.marker = marker
        self.limit = limit
        self.completion = completion
    }

    func step() {
        guard !finished else { return }
        if let range = buffer.range(of: marker) {
            finished = true
            completion(.success((Data(buffer[..<range.upperBound]),
                                 Data(buffer[range.upperBound...]))))
            return
        }
        if buffer.count > limit {
            finished = true
            completion(.failure(DialerError.transport("响应头过大（\(buffer.count)B）")))
            return
        }
        stream.receive(maximumLength: 16 * 1024) { data, isDone, err in
            guard !self.finished else { return }
            if let err {
                self.finished = true
                self.completion(.failure(err))
                return
            }
            if let data, !data.isEmpty {
                self.buffer.append(data)
                self.step()
                return
            }
            self.finished = true
            self.completion(.failure(DialerError.transport(
                isDone ? "握手时连接被关闭" : "读取握手响应失败")))
        }
    }
}

/// 精确读取的累加器（放类里是为了避免跨 @Sendable 闭包捕获可变局部变量）。
private final class ExactlyReader: @unchecked Sendable {
    private let stream: ProxyStream
    private let need: Int
    private let completion: (Result<Data?, Error>) -> Void
    private var buffer = Data()
    private var finished = false

    init(stream: ProxyStream, need: Int,
         completion: @escaping (Result<Data?, Error>) -> Void) {
        self.stream = stream
        self.need = need
        self.completion = completion
    }

    func step() {
        guard !finished else { return }
        if buffer.count >= need {
            finished = true
            completion(.success(buffer))
            return
        }
        // 必须强持有：exactly() 返回后局部变量就没了，weak 捕获会让回调拿到 nil，
        // 表现为「数据到了但永远没人处理」。
        stream.receive(maximumLength: need - buffer.count) { data, isDone, err in
            guard !self.finished else { return }
            if let err {
                self.finished = true
                self.completion(.failure(DialerError.transport("\(err)")))
                return
            }
            if let data, !data.isEmpty {
                self.buffer.append(data)
                self.step()
                return
            }
            if isDone {
                self.finished = true
                if self.buffer.isEmpty {
                    self.completion(.success(nil))
                } else {
                    self.completion(.failure(DialerError.transport("帧被截断")))
                }
                return
            }
            self.step()
        }
    }
}

/// 把一条 NWConnection 包装成 ProxyStream。
///
/// 状态机失败与 receive 完成回调都在 `conn.start(queue:)` 的同一个串行队列上，
/// 但 `send` / `finishSend` / `cancel` 来自调用方队列，所以下面的标志用锁保护。
final class NWConnectionStream: ProxyStream, @unchecked Sendable {
    private let conn: ManagedNWConnection
    /// 握手时多读到的字节（HTTP 代理响应之后的早期数据）
    private var prefix: Data
    private var prefixOffset = 0
    var onFailure: ((Error) -> Void)?

    private let lock = NSLock()
    /// 是否有 receive 在途。在途时不能直接用状态机失败把它顶掉：
    /// Network.framework 在「我方已发 FIN、对端正常关闭」时会给出
    /// `.failed(POSIXErrorCode 50 / ENETDOWN)`，而**同一个连接**的 pending
    /// receive 仍会正常交付数据 + isDone。状态回调通常先于 receive 完成回调
    /// 到达，直接 onFailure 会把一次正常半关闭判成「Network is down」
    /// （ss/vless 等设置 `transport.onFailure` 的上层因此随机失败）。
    private var pendingReceive = false
    /// 有在途 receive 时先记下状态机失败，等该 receive 的完成回调决定终态。
    private var deferredFailure: Error?
    /// 状态机失败只上报一次。
    private var failureReported = false
    /// 读侧已经干净结束（isDone / 对端正常关闭）。
    private var readClosed = false
    /// 写侧已半关闭（finishSend）。
    private var sendFinished = false

    /// 兼容系统监听器/旧入口交出的裸连接：统一交给生命周期封装持有。
    convenience init(_ conn: NWConnection, prefix: Data = Data()) {
        self.init(ManagedNWConnection(conn), prefix: prefix)
    }

    init(_ conn: ManagedNWConnection, prefix: Data = Data()) {
        self.conn = conn
        self.prefix = prefix
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let e):
                self?.reportFailure(DialerError.transport("\(e)"), state: e)
            case .cancelled:
                self?.reportFailure(DialerError.transport("连接被取消"), state: nil)
            default:
                break
            }
        }
    }

    /// 状态机的失败通知。真正的错误照旧上报；只有在途 receive 未完成、
    /// 或读侧已干净结束时才推迟/忽略，避免和 receive 完成回调抢终态。
    private func reportFailure(_ error: Error, state: NWError?) {
        lock.lock()
        if failureReported || readClosed {
            lock.unlock()
            return
        }
        if pendingReceive {
            if deferredFailure == nil { deferredFailure = error }
            lock.unlock()
            return
        }
        // 写侧已半关闭后对端正常关闭会报 .failed(ENETDOWN)（macOS 27 /
        // Swift 6.4 实测），这是 FIN 之后的连接拆解信号，不是流错误。
        // 读侧真正的问题仍会由 receive 完成回调带 error 上报，所以不在这里
        // 把流判死；否则会在 finishSend 与下一次 receive 之间的窗口里误报。
        if sendFinished, let state, case .posix(let code) = state, code == .ENETDOWN {
            lock.unlock()
            return
        }
        failureReported = true
        lock.unlock()
        onFailure?(error)
    }

    /// 在途 receive 已结束、但仍不是干净 EOF 时，把之前推迟的状态机失败补报。
    private func flushDeferredFailure(_ error: Error) {
        lock.lock()
        if failureReported || readClosed {
            lock.unlock()
            return
        }
        failureReported = true
        lock.unlock()
        onFailure?(error)
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        ProxyTransport.send(conn, data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        let prefixAvailable = prefix.count - prefixOffset
        if prefixAvailable > 0 {
            let n = min(prefixAvailable, max(1, maximumLength))
            if prefixOffset == 0 && n == prefix.count {
                let whole = prefix
                prefix = Data()
                completion(whole, false, nil)
                return
            }
            let start = prefix.startIndex + prefixOffset
            let chunk = Data(prefix[start..<(start + n)])
            prefixOffset += n
            if prefixOffset == prefix.count {
                prefix = Data()
                prefixOffset = 0
            } else if prefixOffset >= 65_536 && prefixOffset * 2 >= prefix.count {
                prefix.removeFirst(prefixOffset)
                prefixOffset = 0
            }
            completion(chunk, false, nil)
            return
        }
        lock.lock()
        pendingReceive = true
        lock.unlock()
        conn.receive(minimumIncompleteLength: 1, maximumLength: maximumLength) {
            [weak self] data, _, isDone, err in
            guard let self else { return }
            let peerClosed = isPeerClosed(err)
            let cleanEOF = peerClosed || (err == nil && isDone)
            self.lock.lock()
            self.pendingReceive = false
            if cleanEOF {
                // 干净 EOF：之前推迟的状态机失败（典型是半关闭后的 ENETDOWN）
                // 确认是连接拆解噪声，丢弃。
                self.readClosed = true
                self.deferredFailure = nil
            } else if err != nil {
                // 真正的传输错误：由本次 completion 上报，状态机失败也就不必
                // 再补报。
                self.deferredFailure = nil
            }
            // 只有「还有数据、非终态」时保留 deferredFailure：connection
            // failed 之后 Network.framework 仍会把已在途/后续 receive 正常
            // 交付完，直到给出 isDone 或 error。
            let deferred = self.deferredFailure
            self.lock.unlock()

            if peerClosed {
                completion(data, true, nil)
            } else {
                completion(data, isDone, err.map { DialerError.transport("\($0)") })
            }
            if let deferred, err != nil {
                self.flushDeferredFailure(deferred)
            }
        }
    }

    func finishSend() {
        lock.lock()
        sendFinished = true
        lock.unlock()
        // 必须用 .finalMessage：.defaultMessage + isComplete 只会把消息标记为
        // 完成，不会发 TCP FIN（实测对端永远读不到 EOF）。
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        conn.close()
    }
}

// MARK: - QUIC 连接与流（TUIC / trojan 的 network: quic 共用）

/// QUIC 连接建立、流包装与 ready 等待的公共部分。
///
/// SNI 由 Network.framework 取连接 endpoint 的 host——QUIC 的 TLS 选项没有
/// 暴露 server_name（旧的 NWProtocolQUIC 有 securityProtocolOptions，但它
/// 不支持多流；新的 NetworkConnection<QUIC> 没有这个入口）。
// MARK: - QUIC 传输（TUIC / trojan 的 network: quic 共用）

/// v2ray 的 QUIC 传输基座：一条 QUIC 连接、每次拨号一条双向流。
/// TUIC 与 trojan 的 quic 传输都建立在这上面；QUICProxyStream 是流到
/// ProxyStream 的适配。
///
/// SNI 由 Network.framework 取连接 endpoint 的 host——QUIC 的 TLS 选项没有
/// 暴露 server_name，和 TUIC 的情况相同。

final class QUICReadyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Error>?

    init(_ continuation: CheckedContinuation<Void, Error>) {
        self.continuation = continuation
        DispatchQueue.global().asyncAfter(deadline: .now() + 15) { [weak self] in
            self?.finish(.failure(DialerError.transport("QUIC 连接超时")))
        }
    }

    func update(_ state: NetworkChannel<QUIC>.State) {
        switch state {
        case .ready:
            finish(.success(()))
        case .failed(let error):
            finish(.failure(DialerError.transport("QUIC 连接失败：\(error)")))
        case .cancelled:
            finish(.failure(DialerError.transport("tuic 连接被取消")))
        default:
            break
        }
    }

    private func finish(_ result: Result<Void, Error>) {
        lock.lock()
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(with: result)
    }
}

/// 一条 QUIC 双向流，对转发层暴露 ProxyStream（TUIC / trojan 的 quic 传输共用）。
///
/// 发送走 AsyncStream 队列（保证顺序），接收用按需拉取（天然背压）：
/// 只有转发层要数据时才 await QUIC 的 receive。
final class QUICProxyStream: ProxyStream, @unchecked Sendable {
    private enum Outgoing: @unchecked Sendable {
        case data(Data, (Error?) -> Void)
        case finish
    }

    private let stream: QUIC.Stream<QUICStream>
    private let queue: DispatchQueue
    private let sendStream: AsyncStream<Outgoing>
    private let sendContinuation: AsyncStream<Outgoing>.Continuation

    private var inbound = Data()
    private var inboundOffset = 0
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var pulling = false
    private var closed = false

    var onFailure: ((Error) -> Void)?

    init(stream: QUIC.Stream<QUICStream>, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
        let pair = AsyncStream.makeStream(of: Outgoing.self)
        sendStream = pair.stream
        sendContinuation = pair.continuation
        Task { [weak self] in
            for await item in pair.stream {
                guard let self else { return }
                switch item {
                case .data(let data, let completion):
                    do {
                        try await self.stream.send(data)
                        self.queue.async { completion(nil) }
                    } catch {
                        self.queue.async {
                            completion(error)
                            self.fail(error)
                        }
                        return
                    }
                case .finish:
                    do {
                        try await self.stream.send(Data(), endOfStream: true)
                    } catch {
                        self.queue.async { self.fail(error) }
                    }
                    return
                }
            }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard failure == nil, !closed else {
            completion(failure ?? DialerError.transport("流已关闭"))
            return
        }
        sendContinuation.yield(.data(data, completion))
    }

    private func consumeInbound(maximumLength: Int) -> Data? {
        let available = inbound.count - inboundOffset
        guard available > 0 else { return nil }
        let n = min(available, max(1, maximumLength))
        if inboundOffset == 0 && n == inbound.count {
            let whole = inbound
            inbound = Data()
            return whole
        }
        let start = inbound.startIndex + inboundOffset
        let chunk = Data(inbound[start..<(start + n)])
        inboundOffset += n
        if inboundOffset == inbound.count {
            inbound = Data()
            inboundOffset = 0
        } else if inboundOffset >= 65_536 && inboundOffset * 2 >= inbound.count {
            inbound.removeFirst(inboundOffset)
            inboundOffset = 0
        }
        return chunk
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if let failure { completion(nil, false, failure); return }
        if let chunk = consumeInbound(maximumLength: maximumLength) {
            completion(chunk, false, nil)
            return
        }
        if eof {
            completion(nil, true, nil)
            return
        }
        pendingReceive = completion
        pendingMaximum = maximumLength
        pull()
    }

    func finishSend() {
        guard !closed else { return }
        closed = true
        sendContinuation.yield(.finish)
    }

    func cancel() {
        guard !closed else { return }
        closed = true
        sendContinuation.yield(.finish)
    }

    private func pull() {
        guard !pulling, !closed, failure == nil, !eof else { return }
        pulling = true
        Task { [weak self] in
            guard let self else { return }
            do {
                let message = try await self.stream.receive(atLeast: 1, atMost: 256 * 1024)
                let data = message.content
                let ended = message.metadata.endOfStream
                self.queue.async {
                    self.pulling = false
                    if !data.isEmpty {
                        if self.inboundOffset == self.inbound.count {
                            self.inbound = data
                            self.inboundOffset = 0
                        } else {
                            self.inbound.append(data)
                        }
                    }
                    if ended { self.eof = true }
                    self.deliver()
                }
            } catch {
                self.queue.async {
                    self.pulling = false
                    self.fail(error)
                }
            }
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if let chunk = consumeInbound(maximumLength: pendingMaximum) {
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        } else {
            pull()
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        sendContinuation.finish()
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        onFailure?(error)
    }
}

/// 将 SwiftQUICStream 适配为 ProxyStream（Trojan `network: quic` 等复用）。
final class SwiftQUICProxyStream: ProxyStream, @unchecked Sendable {
    private let stream: SwiftQUICStream
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard onFailure != nil else { return }
            stream.onFailure = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.onFailure?(error) }
            }
        }
    }

    init(stream: SwiftQUICStream, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        stream.send(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        stream.receive(maximumLength: maximumLength) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() { stream.finishSend() }
    func cancel() { stream.cancel() }
}

/// v2ray/Trojan 的 QUIC 传输（`network: quic`）：基于 SwiftQUICConnection，
/// 支持独立 SNI、证书 pinning、mTLS、ECH、NetOptions 与物理网卡绑定。
actor QUICTransportCore {
    private let host: String
    private let port: UInt16
    private let sni: String
    private let alpn: [String]
    private let skipVerify: Bool
    private let fingerprint: String
    private let echConfigList: Data?
    private let clientCertPEM: String
    private let clientKeyPEM: String
    private let interfaceName: String
    private let ipVersion: String
    private var connection: SwiftQUICConnection?
    private var creating: Task<SwiftQUICConnection, Error>?

    init(host: String, port: UInt16, sni: String = "", alpn: [String],
         skipVerify: Bool, fingerprint: String = "",
         echConfigList: Data? = nil,
         clientCertPEM: String = "", clientKeyPEM: String = "",
         interfaceName: String = "", ipVersion: String = "dual") {
        self.host = host
        self.port = port
        self.sni = sni
        self.alpn = alpn
        self.skipVerify = skipVerify
        self.fingerprint = fingerprint
        self.echConfigList = echConfigList
        self.clientCertPEM = clientCertPEM
        self.clientKeyPEM = clientKeyPEM
        self.interfaceName = interfaceName
        self.ipVersion = ipVersion
    }

    func reset() {
        creating?.cancel()
        creating = nil
        connection?.close()
        connection = nil
    }

    func openStream() async throws -> SwiftQUICStream {
        do {
            return try await openOnce()
        } catch {
            connection?.close()
            connection = nil
            return try await openOnce()
        }
    }

    private func openOnce() async throws -> SwiftQUICStream {
        let conn = try await ensure()
        if case .closed = conn.state { throw DialerError.transport("QUIC 连接已关闭") }
        return conn.openStream()
    }

    private func ensure() async throws -> SwiftQUICConnection {
        if let connection {
            switch connection.state {
            case .connected: return connection
            default: self.connection = nil
            }
        }
        if let creating { return try await creating.value }
        let task = Task { try await self.createConnection() }
        creating = task
        do {
            let conn = try await task.value
            connection = conn
            creating = nil
            return conn
        } catch {
            creating = nil
            throw error
        }
    }

    private func createConnection() async throws -> SwiftQUICConnection {
        var cfg = SwiftQUICConnection.Configuration(alpn: alpn.isEmpty ? ["h3"] : alpn)
        cfg.serverName = sni.isEmpty ? nil : sni
        cfg.insecure = skipVerify
        cfg.pinnedCertificateSHA256 = fingerprint.isEmpty ? nil : fingerprint
        cfg.echConfigList = echConfigList
        if !clientCertPEM.isEmpty && !clientKeyPEM.isEmpty {
            cfg.clientCertificatePEM = clientCertPEM
            cfg.clientPrivateKeyPEM = clientKeyPEM
        }
        cfg.interfaceName = interfaceName
        cfg.ipVersion = ipVersion
        cfg.congestionControl = .bbr
        cfg.initialMaxData = 64 * 1024 * 1024
        cfg.initialMaxStreamData = 16 * 1024 * 1024
        cfg.idleTimeout = 30
        cfg.keepAliveInterval = 10
        cfg.keepAliveMaxIdle = 60
        let conn = SwiftQUICConnection(host: host, port: port, configuration: cfg)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            conn.start { result in
                continuation.resume(with: result)
            }
        }
        return conn
    }
}


import Foundation
import Network
import Security

/// 在已有 `ProxyStream` 之上跑系统 TLS。
///
/// Network.framework 的 TLS 只能挂在 `NWConnection` 的传输上，不能直接包
/// 一个已存在的流。这里在本机回环开一个一次性 TCP 监听，把接到的连接与
/// 底层 ProxyStream 双向桥接，再让 TLS `NWConnection` 连这个回环端口。
/// 对上层来说，返回的仍是普通 `NWConnectionStream`，但字节实际经过链式代理。
enum TLSOverStream {
    static func connect(base: ProxyStream,
                        serverName: String,
                        skipVerify: Bool,
                        alpn: [String] = [],
                        queue: DispatchQueue,
                        timeout: TimeInterval = 12,
                        completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let listener: NWListener
        do {
            let tcp = NWProtocolTCP.Options()
            tcp.noDelay = true
            let params = NWParameters(tls: nil, tcp: tcp)
            params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
            listener = try NWListener(using: params)
        } catch {
            completion(.failure(DialerError.transport("TLS 回环监听失败：\(error)")))
            return
        }

        let lock = NSLock()
        nonisolated(unsafe) var finished = false
        nonisolated(unsafe) var accepted: ManagedNWConnection?
        nonisolated(unsafe) var client: ManagedNWConnection?
        let finish: @Sendable (Result<ProxyStream, Error>) -> Void = { result in
            lock.lock()
            if finished { lock.unlock(); return }
            finished = true
            lock.unlock()
            listener.cancel()
            switch result {
            case .failure:
                accepted?.close()
                client?.close()
                base.cancel()
            case .success:
                break
            }
            completion(result)
        }

        // 回环上的这一端就是“底层流”的替身：仅接受回环来源连接。
        listener.newConnectionHandler = { rawConn in
            if case .hostPort(let h, _) = rawConn.endpoint {
                let s = "\(h)"
                if s != "127.0.0.1" && s != "::1" && !s.hasPrefix("127.0.0.1%") && !s.hasPrefix("::1%") {
                    rawConn.cancel()
                    return
                }
            }
            let conn = ManagedNWConnection(rawConn)
            lock.lock()
            if accepted != nil { lock.unlock(); conn.close(); return }
            accepted = conn
            lock.unlock()
            bridge(conn: conn, base: base, queue: queue) { error in
                finish(.failure(error))
            }
        }

        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                guard let port = listener.port else {
                    finish(.failure(DialerError.transport("TLS 回环端口为空")))
                    return
                }
                let tls = NWProtocolTLS.Options()
                sec_protocol_options_set_tls_server_name(
                    tls.securityProtocolOptions, serverName)
                for proto in alpn {
                    sec_protocol_options_add_tls_application_protocol(
                        tls.securityProtocolOptions, proto)
                }
                if skipVerify {
                    sec_protocol_options_set_verify_block(
                        tls.securityProtocolOptions, { _, _, callback in callback(true) },
                        queue)
                } else {
                    sec_protocol_options_set_verify_block(
                        tls.securityProtocolOptions, { _, secTrust, callback in
                            let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
                            let policy = SecPolicyCreateSSL(true, serverName as CFString)
                            SecTrustSetPolicies(trust, policy)
                            var error: CFError?
                            callback(SecTrustEvaluateWithError(trust, &error))
                        }, queue)
                }
                let tcp = NWProtocolTCP.Options()
                tcp.noDelay = true
                let params = NWParameters(tls: tls, tcp: tcp)
                let conn = ManagedNWConnection(host: NWEndpoint.Host("localhost"),
                                               port: port, using: params)
                lock.lock(); client = conn; lock.unlock()
                conn.stateUpdateHandler = { st in
                    switch st {
                    case .ready:
                        // 交接给 NWConnectionStream：清掉本处理器，由流自己接管失败/取消回调。
                        conn.stateUpdateHandler = nil
                        finish(.success(NWConnectionStream(conn)))
                    case .failed(let e):
                        conn.close()
                        finish(.failure(DialerError.transport("TLS 握手失败：\(e)")))
                    case .cancelled:
                        conn.close()
                        finish(.failure(DialerError.transport("TLS 握手已取消")))
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
            case .failed(let e):
                finish(.failure(DialerError.transport("TLS 回环监听失败：\(e)")))
            default:
                break
            }
        }
        listener.start(queue: queue)
        queue.asyncAfter(deadline: .now() + timeout) {
            finish(.failure(DialerError.transport("TLS over stream 超时")))
        }
    }

    /// 回环 TCP <-> 底层 ProxyStream 双向桥。
    private static func bridge(conn: ManagedNWConnection, base: ProxyStream,
                               queue: DispatchQueue,
                               onError: @escaping @Sendable (Error) -> Void) {
        TLSBridge(conn: conn, base: base, queue: queue, onError: onError).start()
    }

}


private final class TLSBridge: @unchecked Sendable {
    private let conn: ManagedNWConnection
    private let base: ProxyStream
    private let queue: DispatchQueue
    private let onError: @Sendable (Error) -> Void
    private let lock = NSLock()
    private var active = true
    private var started = false

    init(conn: ManagedNWConnection, base: ProxyStream, queue: DispatchQueue,
         onError: @escaping @Sendable (Error) -> Void) {
        self.conn = conn
        self.base = base
        self.queue = queue
        self.onError = onError
    }

    func start() {
        // 强引用 self：TLSBridge 只由这个 handler 持有；weak 会在
        // start() 返回后立刻释放，导致回环桥从未启动、TLS 一直超时。
        conn.stateUpdateHandler = { [self] st in
            switch st {
            case .ready:
                self.begin()
            case .failed(let e):
                self.fail(e)
            case .cancelled:
                self.stop()
            default:
                break
            }
        }
        conn.start(queue: queue)
        // accepted 连接可能在设置 handler 前就已经 ready，错过回调；
        // 这里补一次，begin() 自己保证幂等。
        if conn.state == .ready { begin() }
    }

    private func begin() {
        lock.lock()
        if started || !active { lock.unlock(); return }
        started = true
        lock.unlock()
        readConn()
        readBase()
    }

    private func fail(_ error: Error) {
        onError(error)
        stop()
    }

    private func stop() {
        lock.lock()
        if !active { lock.unlock(); return }
        active = false
        lock.unlock()
        conn.close()
        base.cancel()
    }

    private func readConn() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) {
            [weak self] data, _, complete, error in
            guard let self else { return }
            if let error { self.fail(error); return }
            if let data, !data.isEmpty {
                self.base.send(data) { [weak self] err in
                    guard let self else { return }
                    if let err { self.fail(err) } else { self.readConn() }
                }
            } else if complete {
                self.stop()
            } else {
                self.readConn()
            }
        }
    }

    private func readBase() {
        base.receive(maximumLength: 256 * 1024) { [weak self] data, complete, error in
            guard let self else { return }
            if let error { self.fail(error); return }
            if let data, !data.isEmpty {
                self.conn.send(content: data, completion: .contentProcessed { [weak self] err in
                    guard let self else { return }
                    if let err { self.fail(err) } else { self.readBase() }
                })
            } else if complete {
                self.stop()
            } else {
                self.readBase()
            }
        }
    }
}

/// 在任意 ProxyStream 上读固定长度/读到 marker 的辅助函数。
/// 链式拨号不能在已有流上重新建 NWConnection，所以 HTTP/SOCKS 的握手
/// 需要改成基于 ProxyStream 的通用读写。
enum ProxyStreamIO {
    static func readExactly(_ stream: ProxyStream, _ count: Int,
                            completion: @escaping (Result<Data, Error>) -> Void) {
        var buf = Data()
        func loop() {
            if buf.count >= count {
                completion(.success(Data(buf.prefix(count))))
                return
            }
            stream.receive(maximumLength: count - buf.count) { data, isDone, err in
                if let err { completion(.failure(err)); return }
                if let data { buf.append(data) }
                if buf.count >= count {
                    completion(.success(Data(buf.prefix(count))))
                } else if isDone || data == nil {
                    completion(.failure(DialerError.transport("对端提前关闭连接")))
                } else {
                    loop()
                }
            }
        }
        loop()
    }

    /// 读到 marker 为止。marker 之后多读到的字节通过 leftover 返回，不能丢：
    /// 那可能已经是目标端发来的数据（CONNECT 成功后服务端先说话的场景）。
    static func readUntil(_ stream: ProxyStream, marker: Data, limit: Int,
                          completion: @escaping (Result<(Data, Data), Error>) -> Void) {
        var buf = Data()
        func loop() {
            if let r = buf.range(of: marker) {
                let head = Data(buf[..<r.upperBound])
                let leftover = Data(buf[r.upperBound...])
                completion(.success((head, leftover)))
                return
            }
            if buf.count > limit {
                completion(.failure(DialerError.transport("响应头超过限制")))
                return
            }
            stream.receive(maximumLength: 16 * 1024) { data, isDone, err in
                if let err { completion(.failure(err)); return }
                if let data { buf.append(data) }
                if let r = buf.range(of: marker) {
                    let head = Data(buf[..<r.upperBound])
                    let leftover = Data(buf[r.upperBound...])
                    completion(.success((head, leftover)))
                } else if buf.count > limit {
                    completion(.failure(DialerError.transport("响应头超过限制")))
                } else if isDone || data == nil {
                    completion(.failure(DialerError.transport("对端提前关闭连接")))
                } else {
                    loop()
                }
            }
        }
        loop()
    }
}
