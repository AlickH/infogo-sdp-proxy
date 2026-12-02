import Foundation
import NetworkExtension
import Network

/// Tailscale 引擎的桥接契约与网络设置辅助。
///
/// 合并后 Tailscale 不再是独立的系统扩展，而是 `MergedProvider` 里的一个引擎
/// （见 `Merged/TSEngine.swift`）：`TSEngine` 直接构造 `TSBridgeRuntime`，
/// 具体类型在编译期就绑定好（`Vendor/Tsbridge.xcframework` 静态链接进 SDPNE）。
/// 因此这里**不再需要运行时注册 / 工厂注入**——那套晚绑定是给旧的三扩展架构
/// （宿主层不认识引擎、靠 `TS_BRIDGE_SRC` 在构建期插入适配层）用的。
///
/// 本文件保留：
///
///   - `TailscaleRuntime` 协议：引擎的最小能力集合。生产代码里 `TSBridgeRuntime`
///     直接实现它；同时它是 `Tools/TSTunnelSelfTest.swift` 里 Mock 引擎的接缝，
///     用来在没有真实引擎/扩展上下文的情况下测消息路由与设置下发。
///   - `TSTunnelSettings`：把控制面下发的地址/路由/DNS 转成 `NEPacketTunnelNetworkSettings`
///   - `TSMessageRouter`：App ↔ 扩展消息通道的纯逻辑层（同样服务于自检）
///
/// 官方开源仓库是 `github.com/tailscale/tailscale`（`ipn` / `wgengine` /
/// `cmd/tailscaled`）；按其开源政策，Apple 平台的 NetworkExtension 宿主层闭源，
/// **没有官方公开的 Swift 桥接框架**，引擎适配层由本仓库自行提供。
/// 详见 README「Tailscale」章节。

// MARK: - 引擎桥接协议

/// Tailscale 引擎需要实现的最小能力集合。
///
/// `packetFlow` 在构造时注入：引擎从 `readPackets` 读取本机发往 tailnet 的 IP 包，
/// 经 WireGuard 封装后走 DERP/直连发出；收到的包用 `writePackets` 注入回网络栈。
protocol TailscaleRuntime: AnyObject {
    /// 启动控制面与数据面。
    /// - `configuration`: App 通过 `NETunnelProviderProtocol.providerConfiguration` 下发的字段
    /// - `applySettings`: 引擎在拿到控制面分配的地址后调用，用于设置/更新虚拟网卡路由与 DNS
    /// - `completion`: **必须**在首次 `applySettings` 完成后再调用，否则系统认为隧道建立失败
    func start(configuration: [String: Any],
               applySettings: @escaping (NEPacketTunnelNetworkSettings, @escaping (Error?) -> Void) -> Void,
               completion: @escaping (Error?) -> Void)

    /// 返回运行时状态 JSON（App 侧 `TSManager` 每 2s 拉取一次）。字段约定：
    /// ```json
    /// {
    ///   "backendState": "Running",          // NoState / NeedsLogin / Starting / Running / Stopped
    ///   "selfIPs": ["100.64.0.7"],           // 本机 Tailscale 地址
    ///   "authURL": "",                       // 待登录时的 SSO 链接；登录后留空
    ///   "tailnet": "example.ts.net",
    ///   "peers": [{ "name": "nas", "ip": "100.64.0.8",
    ///               "online": true, "direct": true, "os": "linux", "relay": "" }],
    ///   "rxBytes": 12345, "txBytes": 6789
    /// }
    /// ```
    func statusJSON() -> Data?

    /// 清除本机登录态，控制面会重新给出 AuthURL
    func logout()

    /// 触发交互式登录（`authKey` 留空时由 App 侧「登录」按钮调用）。
    /// 引擎随后会在 `statusJSON` 的 `authURL` 里给出 SSO 链接。
    func loginInteractive()

    /// 停止引擎并释放资源
    func stop(completion: @escaping () -> Void)
}

extension TailscaleRuntime {
    /// 未实现交互式登录的适配层退化为空操作（不影响预授权 authKey 流程）
    func loginInteractive() {}
}


// MARK: - 客户端选项

/// Tailscale 客户端选项（与 mihomo adapter/outbound/tailscale.go 的
/// TailscaleOption 对齐）：
///
///   - `accept-routes`                → prefs RouteAll（只含对端子网路由，
///     **不含** 0.0.0.0/0；默认路由由 exit node 控制）
///   - `accept-dns`                   → prefs CorpDNS + 本机是否使用 MagicDNS
///   - `exit-node`                    → prefs ExitNodeIP/ID（IP 或 MagicDNS 名）
///     或 AutoExitNode（"auto:" 表达式）
///   - `exit-node-allow-lan-access`   → prefs ExitNodeAllowLANAccess
///
/// 配置既接受 Clash 的连字符写法，也接受内部 camelCase；值可能是
/// Bool / NSNumber / "true"/"false" 字符串（profile 解析后统一成 String）。
struct TSOptions: Equatable {
    var exitNode: String?
    var exitNodeAllowLANAccess: Bool?
    var acceptRoutes: Bool?
    var acceptDNS: Bool?
    /// 向控制面注册的设备名。改动会通过 EditPrefs 即时生效，不需要重新登录。
    var hostname: String?
    /// 本机作为出口节点：广告 0.0.0.0/0 与 ::/0，其它设备才能选本机。
    var advertiseExitNode: Bool?

    static let empty = TSOptions()

    var isEmpty: Bool {
        exitNode == nil && exitNodeAllowLANAccess == nil
            && acceptRoutes == nil && acceptDNS == nil && hostname == nil
            && advertiseExitNode == nil
    }

    static func parse(config: [String: Any]) -> TSOptions {
        var options = TSOptions()
        if let raw = stringValue(config, "exit-node", "exitNode") {
            options.exitNode = raw
        }
        options.exitNodeAllowLANAccess = boolValue(
            config, "exit-node-allow-lan-access", "exitNodeAllowLANAccess")
        options.acceptRoutes = boolValue(config, "accept-routes", "acceptRoutes")
        options.acceptDNS = boolValue(config, "accept-dns", "acceptDNS")
        if let raw = stringValue(config, "hostname"), !raw.isEmpty {
            options.hostname = raw
        }
        options.advertiseExitNode = boolValue(config, "advertise-exit-node", "advertiseExitNode")
        return options
    }

    /// 补齐未显式传入的开关与出口节点，确保热更新或重连时能撤销之前写入
    /// `tailscaled.state` 的旧选项（如把开关从开切到关、把出口节点切回不使用）。
    func reconciledForLiveUpdate() -> TSOptions {
        TSOptions(
            exitNode: exitNode ?? "",
            exitNodeAllowLANAccess: exitNodeAllowLANAccess ?? false,
            acceptRoutes: acceptRoutes ?? false,
            acceptDNS: acceptDNS ?? true,
            hostname: hostname,
            advertiseExitNode: advertiseExitNode ?? false
        )
    }

    /// Go 桥 DeviceConfigurePrefs 的入参 JSON。
    func bridgeJSON() -> String? {
        var object: [String: Any] = [:]
        if let exitNode { object["exitNode"] = exitNode }
        if let exitNodeAllowLANAccess {
            object["exitNodeAllowLANAccess"] = exitNodeAllowLANAccess
        }
        if let acceptRoutes { object["acceptRoutes"] = acceptRoutes }
        if let acceptDNS { object["acceptDNS"] = acceptDNS }
        if let hostname, !hostname.isEmpty { object["hostname"] = hostname }
        if let advertiseExitNode { object["advertiseExitNode"] = advertiseExitNode }
        guard !object.isEmpty,
              JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    /// 无需 netmap 的合法性检查（exit node 是否存在要等上线后由 Go 桥判断）。
    func validate() -> Error? {
        guard let exitNode, !exitNode.isEmpty else { return nil }
        if exitNode.hasPrefix("auto:") {
            return exitNode.count > "auto:".count
                ? nil : TSOptionsError.invalidExitNode(exitNode)
        }
        if exitNode.contains(" ") || exitNode.contains("/") || exitNode == "." {
            return TSOptionsError.invalidExitNode(exitNode)
        }
        return nil
    }

    private static func stringValue(_ config: [String: Any], _ keys: String...) -> String? {
        for key in keys {
            if let value = config[key] as? String {
                return value.trimmingCharacters(in: .whitespaces)
            }
            if let value = config[key] as? NSNumber {
                return value.stringValue
            }
        }
        return nil
    }

    private static func boolValue(_ config: [String: Any], _ keys: String...) -> Bool? {
        for key in keys {
            guard let raw = config[key] else { continue }
            if let value = raw as? Bool { return value }
            if let value = raw as? NSNumber { return value.boolValue }
            if let value = raw as? String {
                switch value.trimmingCharacters(in: .whitespaces).lowercased() {
                case "true", "1", "yes", "on": return true
                case "false", "0", "no", "off": return false
                default: continue
                }
            }
        }
        return nil
    }
}

enum TSOptionsError: LocalizedError, Equatable {
    case invalidExitNode(String)

    var errorDescription: String? {
        switch self {
        case let .invalidExitNode(value):
            return "Tailscale exit-node 非法：\(value)（需要 IP、MagicDNS 名或 auto:<表达式>）"
        }
    }
}

// MARK: - NE 路由策略

/// 决定哪些网段要挂进 NE includedRoutes。
///
/// 语义（tailscale.com/ipn/prefs.go 字段注释 + mihomo tailscale.go）：
///
///   - `routes` 是用户显式声明的捕获网段，永远生效；
///   - `accept-routes` 只控制**对端广告的子网路由**，open 后把对端
///     PrimaryRoutes 并进来；关闭时一条都不装。
///   - exit node 是独立开关：0.0.0.0/0 只在 exit node 真正被选中
///     （status.ExitNodeStatus 非空）时装；`accept-routes=false` 不影响它。
///   - 默认路由用 0.0.0.0/1 + 128.0.0.0/1 两段表达而不是单条 0.0.0.0/0：
///     macOS 允许物理网卡与 utun 同时持有 default，/0 最终走哪条没有实测
///     结论；/1 是确定行为（见 PacketDispatcher.buildSettings 的说明）。
enum TSTunnelRoutePolicy {
    static let exitNodeDefaultRoutes = ["0.0.0.0/1", "128.0.0.0/1"]

    static func resolve(configured: [String],
                        acceptRoutes: Bool,
                        peerRoutes: [String],
                        exitNodeActive: Bool) -> [String] {
        var out: [String] = []
        var seen = Set<String>()
        func add(_ cidr: String) {
            let value = cidr.trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty, seen.insert(value).inserted else { return }
            out.append(value)
        }
        configured.forEach(add)
        if acceptRoutes {
            peerRoutes.forEach(add)
        }
        if exitNodeActive {
            exitNodeDefaultRoutes.forEach(add)
        }
        return out
    }
}

// MARK: - 网络设置辅助

/// 把控制面下发的地址/路由/DNS 转成 Packet Tunnel 网络设置，供引擎适配器复用。
enum TSTunnelSettings {
    static func build(remoteAddress: String,
                      addresses: [String],
                      routes: [String],
                      dnsServers: [String],
                      matchDomain: String = "",
                      mtu: Int = 1280) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteAddress)
        settings.mtu = NSNumber(value: max(576, min(mtu, 65535)))

        let ipv4 = NEIPv4Settings(
            addresses: addresses.filter { !$0.contains(":") },
            subnetMasks: Array(repeating: "255.255.255.255",
                               count: addresses.filter { !$0.contains(":") }.count)
        )
        let gateway = ipv4.addresses.first
        var included: [NEIPv4Route] = []
        for cidr in routes where !cidr.contains(":") {
            let parts = cidr.split(separator: "/", maxSplits: 1).map(String.init)
            let prefix = parts.count > 1 ? Int(parts[1]) ?? 32 : 32
            let route = NEIPv4Route(destinationAddress: parts[0], subnetMask: mask(prefix))
            // packet tunnel 里把网关指向虚拟接口地址，否则部分系统上路由不生效
            route.gatewayAddress = gateway
            included.append(route)
        }
        // 默认路由由 exit node 决定，交给引擎按需补充
        ipv4.includedRoutes = included
        settings.ipv4Settings = ipv4

        if !dnsServers.isEmpty {
            let dns = NEDNSSettings(servers: dnsServers)
            // 只把 tailnet 自己的域名交给 MagicDNS，其余查询仍走系统默认解析器
            // （WireGuard / SDPNE 已经提供了默认 DNS，不能整条抢过来）。
            if !matchDomain.isEmpty {
                // 不带 "~"：macOS 上 matchDomains 的条目本身就是「该域及其子域」的后缀匹配；
                // 加了 "~" 反而会被当成 search domain 挂到默认解析器上，
                // 导致 *.ts.net 的查询被发给 WireGuard 的 1.1.1.1 而不是 MagicDNS。
                dns.matchDomains = [matchDomain]
            }
            settings.dnsSettings = dns
        }
        return settings
    }

    /// CIDR 前缀长度 → 点分十进制子网掩码
    static func mask(_ prefix: Int) -> String {
        let p = max(0, min(prefix, 32))
        let bits: UInt32 = p == 0 ? 0 : UInt32.max << (32 - p)
        return "\((bits >> 24) & 255).\((bits >> 16) & 255).\((bits >> 8) & 255).\(bits & 255)"
    }
}

// MARK: - 消息路由

/// App ↔ 扩展消息通道的纯逻辑层：不继承 `NEPacketTunnelProvider`，
/// 因此可以在没有系统扩展上下文的环境里做自检（见 `Tools/TSTunnelSelfTest.swift`）。
struct TSMessageRouter {
    /// 由 provider 注入，返回当前引擎；未启动 / 未链接时为 nil
    var runtime: () -> TailscaleRuntime?

    func handle(_ messageData: Data) -> Data? {
        let cmd = String(data: messageData, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch cmd {
        case "status":
            return runtime()?.statusJSON()
        case "logout":
            runtime()?.logout()
            return Data("ok".utf8)
        case "login":
            // App 侧「登录」按钮：让控制面重新生成 AuthURL（Status 里带出）
            runtime()?.loginInteractive()
            return Data("ok".utf8)
        case "ping":
            return Data("pong".utf8)
        default:
            NSLog("[TS] 未知 App 消息: %@", cmd)
            return nil
        }
    }
}
