import Foundation
import NetworkExtension
import Darwin
import Tsbridge

/// WireGuard 引擎的配置解析结果。
///
/// 把「[String: Any] → UAPI + 路由/地址/DNS/MTU/外联目标」这段纯逻辑从引擎里
/// 拆出来，是为了能脱离 NetworkExtension 单独验证：配置校验（多 peer、
/// AmneziaWG 参数、ip-stack、reserved、mtu、allowed-ips）全部走这一条路径，
/// `Tools/WGWireguardSelfTest.swift` 编译的就是这份生产代码。
struct WGPlan {
    let uapi: String
    let routes: [String]
    let addresses: [String]
    let dns: [String]
    let mtu: Int
    let outboundTargets: [String]
    let keepalive: Int
}

/// WireGuard 配置错误。所有「不支持/非法」都必须抛这里，不能静默降级。
enum WGConfigError: LocalizedError, Equatable {
    case invalid(String)

    var errorDescription: String? {
        switch self {
        case .invalid(let message): return "WireGuard 配置错误: \(message)"
        }
    }
}

/// 合并模式下的 WireGuard 引擎。
///
/// 逻辑来自合并前 WGNE 的 `WGProvider`（该文件已随合并删除），但去掉了 `setTunnelNetworkSettings`
/// 和 `packetFlow` 的持有——这两件事在合并后由 `PacketDispatcher` 统一负责，
/// 这里只保留「吃裸包 / 吐裸包」。
final class WGEngine: TunnelEngine {
    /// 引擎名。默认 "wg"（单节点行为不变）；多节点时由节点 id 决定，
    /// 规则里就可用该名字指名这条隧道。
    let name: String
    /// Go 侧实例句柄。0 = 默认实例，与旧的无参 API 行为一致。
    private let handle: Int32

    init(name: String = "wg", handle: Int32 = 0) {
        self.name = name
        self.handle = handle
    }

    private(set) var routes: [String] = []
    /// WireGuard 自己的内网地址（协议层面必须，用于对端回包匹配），
    /// 但不挂到 utun 上：那是协议内部的标识，内核不需要知道。
    private(set) var localAddresses: [String] = []

    /// **WG 的地址必须挂到 utun 上。**
    ///
    /// 三层隧道的回包（NAS → 我们）目的地址就是 10.0.0.3。若这个地址不在
    /// 本机任何接口上，内核收到回包后无法投递给应用，只能按路由又送回 utun10，
    /// 于是包再次进入分类器、再交给 WG 引擎，形成死循环（日志里成片的
    /// `10.0.0.2 -> 10.0.0.3 -> wg` 就是这个）。
    ///
    /// 同时出去的包源地址也必须改写成 10.0.0.3（见 tunnelSourceAddress）：
    /// 否则 NAS 按源 198.19.0.1 回包，而它那边没有这个地址，根本不会回。
    var addresses: [String] { localAddresses }

    /// 三层隧道：对端按明文包的源 IP 回包，所以必须把它改写成 10.0.0.3。
    ///
    /// 在配置生效时算一次并缓存：这两个值原本是计算属性，每个包都会走
    /// `first(where:)` + `split` + `String` 分配；而它们只在 apply() 时变。
    private(set) var tunnelSourceAddress: String?
    /// 预解析的 IPv4 隧道地址（主机序）。热路径用它跳过每包 `inet_pton`。
    private(set) var tunnelSourceV4: UInt32?
    private(set) var dnsServers: [String] = []
    let dnsMatchDomain = ""
    private(set) var mtu = 1280

    /// WG 的 endpoint（加密 UDP 的收发对端）必须排除出隧道。
    ///
    /// 多 peer 时是**每个** peer 的 endpoint：漏掉任何一个，那条 peer 的
    /// 加密 UDP 会被自己的 utun 吸回隧道，表现是握手永远不成功。
    private(set) var outboundTargets: [String] = []

    private var outbound: ((Data) -> Void)?
    /// 一次从 Go 侧取回的已解密包上限。32 是折中：再大只会把后面的包
    /// 推迟处理（读循环是串行分发），再小则回到逐包跨界的固定成本。
    static let readBatchMax = 32
    private let lock = NSLock()
    private var _stopped = false
    private var stopped: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _stopped }
        set { lock.lock(); defer { lock.unlock() }; _stopped = newValue }
    }

    /// 读循环代次，每次 `start()` 递增；读循环只在自己那一代仍是当前代时运行。
    ///
    /// 为什么需要：restart 时 `start()` 会先把 `stopped` 复位成 false，再调
    /// `TsbridgeWgStartOn`——后者在 Go 侧 Close 旧设备，让阻塞的
    /// `TsbridgeWgReadOutboundPacketOn` 返回 nil。旧循环醒来看到
    /// `stopped == false` 就会继续，于是它可能调 `wgDeviceFor(0)` 抢在
    /// 新设备创建之前**自己造一个**设备，而这个设备随后会被
    /// `WgStartOn` 里的 `wgResetDevice` 直接置 nil（不 Close），旧循环永久
    /// 阻塞在一个被丢弃的设备上（线程泄漏）；即使没抢到，也会和新循环
    /// 一起消费同一条 out 队列。代次判定让旧循环无条件退出。
    private var _generation: UInt64 = 0
    private var generation: UInt64 {
        get { lock.lock(); defer { lock.unlock() }; return _generation }
    }
    /// 开始新一次运行：复位停止标志并递增代次，返回本次运行的代次。
    private func beginRun() -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        _stopped = false
        _generation &+= 1
        return _generation
    }

    /// 解析 + 校验配置，得出 UAPI 与派生的网络设置。
    ///
    /// 纯函数：不碰 wireguard-go、不碰 NetworkExtension，便于自检直接调用。
    /// 校验原则与 mihomo `WireGuardOption` 对齐：
    ///   - `peers[]` 非空即多 peer 模式，每个 peer 必须有自己的 `allowed-ips`
    ///     （mihomo: "missing allowed_ips for peer i"）；单 peer 用全局
    ///     `allowedIPs`。
    ///   - 本地地址（address）必填（mihomo: "missing local address"）。
    ///   - 预留的 `reserved` 必须是 3 个 0...255 字节。
    ///   - `ip-stack`：本引擎是「内核 utun + 用户态加解密」的透传隧道，
    ///     IP 栈就是系统栈，不存在 mihomo 的 gvisor/mips 用户态栈；
    ///     只接受 `system`，其它取值明确拒绝，不静默忽略。
    static func buildPlan(config: [String: Any]) throws -> WGPlan {
        // ---- private key ----
        guard let privateKeyB64 = (config["privateKey"] as? String)
                ?? (config["private-key"] as? String),
              !privateKeyB64.isEmpty else {
            throw WGConfigError.invalid("缺 privateKey")
        }
        guard let privateHex = hex(fromBase64: privateKeyB64) else {
            throw WGConfigError.invalid("privateKey 不是 32 字节 base64")
        }

        // ---- ip-stack：只有 system 有现实语义 ----
        if let raw = config["ip-stack"] ?? config["ipStack"] {
            let mode: String
            if let s = raw as? String {
                mode = s
            } else if let m = raw as? [String: Any], let s = m["mode"] as? String {
                if m["congestion-controller"] != nil || m["congestionController"] != nil {
                    throw WGConfigError.invalid("ip-stack.congestion-controller 不受支持（本引擎没有用户态 IP 栈）")
                }
                mode = s
            } else {
                throw WGConfigError.invalid("ip-stack 必须是字符串或 {mode: ...}")
            }
            let normalized = mode.lowercased()
            guard normalized == "system" else {
                throw WGConfigError.invalid(
                    "ip-stack=\(mode) 不受支持：本引擎是内核 utun 透传隧道，"
                    + "IP 栈固定为系统栈（等价 ip-stack=system）；"
                    + "gvisor/mips/mixed/auto 是 mihomo 用户态 IP 栈的选项，SDPNE 未实现")
            }
        }

        // ---- 地址 / 路由 / DNS ----
        var addresses = (config["addresses"] as? [String]) ?? []
        if addresses.isEmpty {
            if let ip = config["ip"] as? String, !ip.isEmpty {
                addresses.append(ip.contains("/") ? ip : "\(ip)/32")
            }
            if let ip6 = config["ipv6"] as? String, !ip6.isEmpty {
                addresses.append(ip6.contains("/") ? ip6 : "\(ip6)/128")
            }
        }
        guard !addresses.isEmpty else {
            throw WGConfigError.invalid("缺 addresses（本机在该隧道的地址，如 10.0.0.3/32）")
        }
        for cidr in addresses where !isValidCIDR(cidr) {
            throw WGConfigError.invalid("address 不是合法 CIDR: \(cidr)")
        }
        let routes = (config["allowedIPs"] as? [String])
            ?? (config["allowed-ips"] as? [String])
            ?? []
        guard !routes.isEmpty else {
            throw WGConfigError.invalid("缺 allowedIPs（空值会让隧道接管全部流量却没有任何对端可路由）")
        }
        for cidr in routes where !isValidCIDR(cidr) {
            throw WGConfigError.invalid("allowedIPs 不是合法 CIDR: \(cidr)")
        }
        let dns = (config["dns"] as? [String]) ?? []
        for server in dns where !isValidIP(server) {
            throw WGConfigError.invalid("dns 不是合法 IP: \(server)")
        }

        // ---- MTU：默认 1280 保持不变；显式值越界明确拒绝 ----
        var mtu = 1280
        if let raw = config["mtu"] {
            guard let m = asInt(raw) else {
                throw WGConfigError.invalid("mtu 必须是整数")
            }
            guard (576...9000).contains(m) else {
                throw WGConfigError.invalid("mtu=\(m) 超出范围 576...9000")
            }
            mtu = m
        }

        // ---- keepalive：缺省 25（NAT 保活）；显式 0 表示关闭 ----
        var keepalive = 25
        if let raw = config["persistentKeepalive"] ?? config["persistent-keepalive"] {
            guard let ka = asInt(raw) else {
                throw WGConfigError.invalid("persistentKeepalive 必须是整数")
            }
            guard (0...65535).contains(ka) else {
                throw WGConfigError.invalid("persistentKeepalive=\(ka) 超出范围 0...65535")
            }
            keepalive = ka
        }

        // ---- reserved（WARP）：全局 3 字节，Go 桥按全局改写握手包头 ----
        var reserved: [Int]?
        if let raw = config["reserved"] {
            guard let list = raw as? [Int], list.count == 3 else {
                throw WGConfigError.invalid("reserved 必须是 3 个整数（0...255）")
            }
            for v in list where !(0...255).contains(v) {
                throw WGConfigError.invalid("reserved 元素越界: \(v)")
            }
            reserved = list
        }

        // ---- AmneziaWG 混淆参数 ----
        let amneziaLines = try buildAmneziaLines(config["amnezia"] ?? config["amnezia-wg-option"])

        // ---- peers ----
        let rawPeers = (config["peers"] as? [[String: Any]]) ?? []
        var peerUAPI: [String] = []
        var outboundTargets: [String] = []
        var seenKeys = Set<String>()
        var sawEndpoint = false

        func appendEndpoint(_ endpoint: String) throws {
            guard let hostPort = validateEndpoint(endpoint) else {
                throw WGConfigError.invalid("endpoint 不是合法的 host:port: \(endpoint)")
            }
            if !outboundTargets.contains(hostPort) { outboundTargets.append(hostPort) }
            sawEndpoint = true
        }

        if !rawPeers.isEmpty {
            // 多 peer：与 mihomo 一致——peers[] 优先，单 peer 字段被忽略。
            for (index, peer) in rawPeers.enumerated() {
                guard let pk = peer["publicKey"] as? String, let pubHex = hex(fromBase64: pk) else {
                    throw WGConfigError.invalid("peers[\(index)] 缺 publicKey 或不是 32 字节 base64")
                }
                guard seenKeys.insert(pubHex).inserted else {
                    throw WGConfigError.invalid("peers[\(index)] 的 publicKey 与前面的 peer 重复")
                }
                var lines = ["public_key=\(pubHex)"]

                if let psk = peer["presharedKey"] as? String, !psk.isEmpty {
                    guard let pskHex = hex(fromBase64: psk) else {
                        throw WGConfigError.invalid("peers[\(index)].presharedKey 不是 32 字节 base64")
                    }
                    lines.append("preshared_key=\(pskHex)")
                }

                if let r = peer["reserved"] {
                    let list = r as? [Int] ?? []
                    guard list.count == 3 else {
                        throw WGConfigError.invalid("peers[\(index)].reserved 必须是 3 个整数")
                    }
                    throw WGConfigError.invalid(
                        "peers[\(index)].reserved 不受支持：Go 桥的 reserved 是 per-device 全局改写，"
                        + "无法按 peer 区分；请改用顶层 reserved（仅单 peer 语义等价）")
                }

                // mihomo 多 peer 模式要求每个 peer 自己的 allowed-ips。
                guard let ips = peer["allowedIPs"] as? [String], !ips.isEmpty else {
                    throw WGConfigError.invalid("peers[\(index)] 缺 allowedIPs（mihomo 多 peer 模式同样必填）")
                }
                for cidr in ips {
                    guard isValidCIDR(cidr) else {
                        throw WGConfigError.invalid("peers[\(index)].allowedIPs 不是合法 CIDR: \(cidr)")
                    }
                    lines.append("allowed_ip=\(cidr)")
                }

                let endpoint = (peer["endpoint"] as? String) ?? (config["endpoint"] as? String) ?? ""
                if !endpoint.isEmpty {
                    try appendEndpoint(endpoint)
                    lines.append("endpoint=\(endpoint)")
                }

                var peerKeepalive = keepalive
                if let raw = peer["keepalive"] {
                    guard let ka = asInt(raw) else {
                        throw WGConfigError.invalid("peers[\(index)].keepalive 必须是整数")
                    }
                    guard (0...65535).contains(ka) else {
                        throw WGConfigError.invalid("peers[\(index)].keepalive=\(ka) 超出范围 0...65535")
                    }
                    peerKeepalive = ka
                }
                if peerKeepalive > 0 {
                    lines.append("persistent_keepalive_interval=\(peerKeepalive)")
                }
                peerUAPI.append(lines.joined(separator: "\n"))
            }
        } else {
            // 单 peer（旧写法 / mihomo kebab-case）：peerPublicKey/public-key + 全局 allowedIPs。
            let peerKeyB64 = (config["peerPublicKey"] as? String)
                ?? (config["public-key"] as? String)
                ?? (config["publicKey"] as? String) ?? ""
            guard let peerHex = hex(fromBase64: peerKeyB64) else {
                throw WGConfigError.invalid("缺对端公钥：peerPublicKey 或 peers[] 二选一必填")
            }
            var lines = ["public_key=\(peerHex)"]
            if let psk = (config["presharedKey"] as? String)
                ?? (config["pre-shared-key"] as? String)
                ?? (config["preshared-key"] as? String),
               !psk.isEmpty {
                guard let pskHex = hex(fromBase64: psk) else {
                    throw WGConfigError.invalid("presharedKey 不是 32 字节 base64")
                }
                lines.append("preshared_key=\(pskHex)")
            }
            for cidr in routes { lines.append("allowed_ip=\(cidr)") }
            var endpoint = (config["endpoint"] as? String) ?? ""
            if endpoint.isEmpty, let server = config["server"] as? String, !server.isEmpty {
                let portStr: String
                if let p = config["port"] as? Int {
                    portStr = String(p)
                } else if let p = config["port"] as? String {
                    portStr = p.trimmingCharacters(in: .whitespaces)
                } else {
                    portStr = ""
                }
                if !portStr.isEmpty {
                    let host = server.contains(":") && !server.hasPrefix("[") ? "[\(server)]" : server
                    endpoint = "\(host):\(portStr)"
                }
            }
            if !endpoint.isEmpty {
                try appendEndpoint(endpoint)
                lines.append("endpoint=\(endpoint)")
            }
            if keepalive > 0 {
                lines.append("persistent_keepalive_interval=\(keepalive)")
            }
            peerUAPI.append(lines.joined(separator: "\n"))
        }

        guard sawEndpoint else {
            throw WGConfigError.invalid("缺 endpoint（多 peer 时每个 peer 或顶层必须有一个）")
        }

        // ---- 拼 UAPI ----
        // 注意：**不能有空行**——IpcSetOperation 把空行当终止解析。
        var uapi = "private_key=\(privateHex)\n"
        uapi += "listen_port=0\n"
        if let reserved {
            uapi += "reserved=\(reserved[0]),\(reserved[1]),\(reserved[2])\n"
        }
        uapi += amneziaLines
        for peer in peerUAPI {
            uapi += peer + "\n"
        }

        return WGPlan(uapi: uapi, routes: routes, addresses: addresses, dns: dns,
                      mtu: mtu, outboundTargets: outboundTargets,
                      keepalive: keepalive)
    }

    // MARK: - AmneziaWG

    /// amneziawg-go `device`（v3 实现）实际认的 UAPI 键。
    ///
    /// 与 mihomo `AmneziaWGOption` 的配置名对齐，但只列 Go 桥内置实现支持的：
    ///   - v1.5 的 j1/j2/j3/itime 在 v3 实现里已移除 → 明确拒绝；
    ///   - 未知键 → 明确拒绝（旧代码静默忽略，用户以为混淆生效了）。
    /// 数值/区间的合法性在这里先校验，避免把非法值灌进 wireguard-go 后得到
    /// 一条晦涩的 IpcSet 错误。
    static let amneziaNumericKeys: Set<String> = ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"]
    static let amneziaRangeKeys: Set<String> = [
        "h1", "h2", "h3", "h4",
        "content_padding_addition",
        "rekey_after_time", "rekey_timeout", "reject_after_time",
        "keepalive_timeout", "max_handshake_attempts",
    ]
    static let amneziaPacketKeys: Set<String> = ["i1", "i2", "i3", "i4", "i5"]
    static let amneziaBoolKeys: Set<String> = ["random_trailers", "disable_cookies"]

    static func buildAmneziaLines(_ raw: Any?) throws -> String {
        guard let raw else { return "" }
        guard let map = raw as? [String: Any], !map.isEmpty else {
            return ""
        }
        var out = ""
        var numeric: [String: Int] = [:]
        // 按规范化后的 snake_case 排序，保证 kebab-case 与 snake_case 产生一致的 UAPI。
        var normalizedMap: [String: (rawKey: String, value: Any)] = [:]
        for (rawKey, value) in map {
            let norm = rawKey.replacingOccurrences(of: "-", with: "_").lowercased()
            normalizedMap[norm] = (rawKey, value)
        }
        for key in normalizedMap.keys.sorted() {
            guard let entry = normalizedMap[key] else { continue }
            let s = try amneziaString(entry.rawKey, entry.value)
            if key == "version" {
                guard let v = Int(s) else {
                    throw WGConfigError.invalid("amnezia-wg-option.version 必须是整数")
                }
                guard v == 3 else {
                    throw WGConfigError.invalid(
                        "amnezia-wg-option.version=\(v) 不受支持：SDPNE 的 Go 桥内置 AmneziaWG v3 实现，"
                        + "mihomo 的 version<3 走 legacy 实现，这里未实现（明确拒绝，不静默换实现）")
                }
                continue
            }
            if key == "j1" || key == "j2" || key == "j3" || key == "itime" {
                throw WGConfigError.invalid(
                    "amnezia-wg-option.\(key) 是 AmneziaWG v1.5 独有参数，v3 实现已移除，不受支持")
            }
            if amneziaNumericKeys.contains(key) {
                guard let n = Int(s), n >= 0 else {
                    throw WGConfigError.invalid("amnezia-wg-option.\(key) 必须是非负整数: \(s)")
                }
                if key.hasPrefix("s") {
                    guard n <= 65535 else {
                        throw WGConfigError.invalid("amnezia-wg-option.\(key)=\(n) 超出 uint16 范围")
                    }
                }
                numeric[key] = n
                out += "\(key)=\(n)\n"
            } else if amneziaRangeKeys.contains(key) {
                let (lo, hi) = try parseUint32Range(in: key, value: s)
                out += "\(key)=\(lo == hi ? "\(lo)" : "\(lo)-\(hi)")\n"
            } else if amneziaPacketKeys.contains(key) {
                guard !s.isEmpty, !s.contains("\n"), !s.contains("\r") else {
                    throw WGConfigError.invalid("amnezia-wg-option.\(key) 不能为空或含换行")
                }
                out += "\(key)=\(s)\n"
            } else if key == "header_protection_key" {
                guard let data = Data(base64Encoded: s), data.count == 32 else {
                    throw WGConfigError.invalid("amnezia-wg-option.header_protection_key 不是 32 字节 base64")
                }
                out += "header_protection_key=\(data.map { String(format: "%02x", $0) }.joined())\n"
            } else if amneziaBoolKeys.contains(key) {
                let lowered = s.lowercased()
                guard lowered == "true" || lowered == "false" else {
                    throw WGConfigError.invalid("amnezia-wg-option.\(key) 必须是 true/false: \(s)")
                }
                out += "\(key)=\(lowered)\n"
            } else {
                throw WGConfigError.invalid("amnezia-wg-option 里有未知键: \(key)")
            }
        }
        // junk 区间必须 min <= max，否则 wireguard-go 的 fastrandn(max-min+1) 会下溢。
        let jmin = numeric["jmin"] ?? 0
        let jmax = numeric["jmax"] ?? 0
        if jmin > jmax {
            throw WGConfigError.invalid("amnezia-wg-option.jmin(\(jmin)) > jmax(\(jmax))")
        }
        return out
    }

    private static func amneziaString(_ key: String, _ value: Any) throws -> String {
        if let s = value as? String { return s.trimmingCharacters(in: .whitespaces) }
        if let n = value as? Int { return String(n) }
        if let n = value as? NSNumber {
            // YAML/JSON 的标量可能落成 Bool，Bool 必须走 true/false 而不是 1/0。
            if CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue ? "true" : "false" }
            return n.stringValue
        }
        if let b = value as? Bool { return b ? "true" : "false" }
        throw WGConfigError.invalid("amnezia-wg-option.\(key) 的值不是标量")
    }

    private static func parseUint32Range(in key: String, value: String) throws -> (UInt64, UInt64) {
        let parts = value.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2 else {
            throw WGConfigError.invalid("amnezia-wg-option.\(key) 不是合法区间: \(value)")
        }
        guard let lo = UInt64(parts[0].trimmingCharacters(in: .whitespaces)),
              lo <= UInt64(UInt32.max) else {
            throw WGConfigError.invalid("amnezia-wg-option.\(key) 区间起点非法: \(value)")
        }
        var hi = lo
        if parts.count == 2 {
            guard let parsed = UInt64(parts[1].trimmingCharacters(in: .whitespaces)),
                  parsed <= UInt64(UInt32.max) else {
                throw WGConfigError.invalid("amnezia-wg-option.\(key) 区间终点非法: \(value)")
            }
            hi = parsed
        }
        guard hi >= lo else {
            throw WGConfigError.invalid("amnezia-wg-option.\(key) 区间起点大于终点: \(value)")
        }
        return (lo, hi)
    }

    // MARK: - 校验工具

    private static func asInt(_ value: Any) -> Int? {
        if let n = value as? Int { return n }
        if let n = value as? NSNumber { return n.intValue }
        if let s = value as? String { return Int(s.trimmingCharacters(in: .whitespaces)) }
        return nil
    }

    static func hex(fromBase64 s: String) -> String? {
        guard let d = Data(base64Encoded: s), d.count == 32 else { return nil }
        return d.map { String(format: "%02x", $0) }.joined()
    }

    static func isValidIP(_ s: String) -> Bool {
        var v4 = in_addr()
        var v6 = in6_addr()
        return s.withCString { inet_pton(AF_INET, $0, &v4) == 1 }
            || s.withCString { inet_pton(AF_INET6, $0, &v6) == 1 }
    }

    static func isValidCIDR(_ cidr: String) -> Bool {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2, let prefix = Int(parts[1]) else { return false }
        let host = String(parts[0])
        var v4 = in_addr()
        var v6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            return (0...32).contains(prefix)
        }
        if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            return (0...128).contains(prefix)
        }
        return false
    }

    /// 校验 endpoint 是 host:port（IPv6 用 [addr]:port）。
    /// 域名不在这里解析——Go 桥的 `wgResolveEndpoints` 负责解析成 IP。
    static func validateEndpoint(_ endpoint: String) -> String? {
        let trimmed = endpoint.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, !trimmed.contains("\n"), !trimmed.contains("\r") else { return nil }
        var host = ""
        var port = ""
        if trimmed.hasPrefix("[") {
            guard let close = trimmed.firstIndex(of: "]") else { return nil }
            host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
            let rest = trimmed[trimmed.index(after: close)...]
            guard rest.hasPrefix(":") else { return nil }
            port = String(rest.dropFirst())
        } else {
            guard let colon = trimmed.lastIndex(of: ":") else { return nil }
            host = String(trimmed[..<colon])
            port = String(trimmed[trimmed.index(after: colon)...])
        }
        guard !host.isEmpty, !host.contains(" ") else { return nil }
        guard let p = Int(port), (1...65535).contains(p) else { return nil }
        return trimmed
    }

    /// 只算路由 / 地址 / DNS / MTU，供 dispatcher 在建设置前调用。
    ///
    /// 非法配置在这里不改任何设置（start 会带着明确错误失败），而不是带着
    /// 半套值去 setTunnelNetworkSettings。
    func prepare(config: [String: Any]) {
        guard let plan = try? Self.buildPlan(config: config) else { return }
        apply(plan)
    }

    /// 用本引擎的隧道地址/MTU/DNS 建一个流式拨号器（共享同一个 WG device 的
    /// netstack）。地址还没准备好时返回 nil，由调用方跳过注册。
    func makeStreamDialer() -> ProxyDialer? {
        guard let raw = localAddresses.first(where: { !$0.contains(":") }) else {
            return nil
        }
        let address = raw.split(separator: "/").first.map(String.init) ?? raw
        guard !address.isEmpty else { return nil }
        return WGStreamDialer(name: name, handle: handle,
                              localAddress: address,
                              dnsServers: dnsServers, mtu: mtu)
    }

    private func apply(_ plan: WGPlan) {
        routes = plan.routes
        localAddresses = plan.addresses
        tunnelSourceAddress = plan.addresses.first(where: { !$0.contains(":") })
            .flatMap { $0.split(separator: "/").first.map(String.init) }
        tunnelSourceV4 = tunnelSourceAddress.flatMap(SourceRewriter.parseAddress)
        dnsServers = plan.dns
        mtu = plan.mtu
        outboundTargets = plan.outboundTargets
    }

    func start(config: [String: Any], completion: @escaping (Error?) -> Void) {
        let plan: WGPlan
        do {
            plan = try Self.buildPlan(config: config)
        } catch {
            Diag.log("wg", "配置被拒绝: \(error.localizedDescription)")
            completion(error)
            return
        }
        apply(plan)
        // 每次启动复位停止标志并递增代次：配置变化会 stop + start，若沿用
        // 旧的 true，新读循环会立刻退出（旧代码在这里踩过坑）；代次则保证
        // 上一次运行遗留的读循环不会接管新设备。
        let runID = beginRun()

        var startErr: NSError?
        guard TsbridgeWgStartOn(handle, plan.uapi, &startErr) else {
            completion(startErr ?? WGEngineError.invalidConfig)
            return
        }

        // Go → OS：阻塞取已解密的包。
        //
        // 拿不到包时**不能直接退出循环**：`readOutbound` 在设备关闭时返回 nil，
        // 但引擎重启/设备重建期间也可能短暂返回 nil。一旦 break，这个读循环
        // 就永久结束，之后 wireguard-go 解密出来的所有包都不会再写回内核——
        // 现象是「加密包收发都正常、握手也成功，但内网就是不通」。
        // 只有 self.stopped 才是退出条件，其余情况继续等待。
        Diag.log("wg", "启动出向读循环 outbound已注册=\(self.outbound != nil)")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else {
                Diag.log("wg", "读循环启动失败：self 已释放")
                return
            }
            Diag.log("wg", "读循环开始运行 gen=\(runID)")
            var got = 0
            while !self.stopped, self.generation == runID {
                // 批量读：一次 cgo 取最多 32 个已解密包。单包版每包一次跨界
                // （约 1–2µs），在 pps 高时是主要固定成本之一。
                let batch = self.readOutboundBatch(max: Self.readBatchMax)
                if batch.isEmpty {
                    if self.stopped || self.generation != runID { break }
                    Diag.log("wg", "readOutbound 返回 nil（未停止），继续等待")
                    Thread.sleep(forTimeInterval: 0.02)
                    continue
                }
                for bytes in batch {
                    guard !bytes.isEmpty else { continue }
                    // 探测回包：记下 RTT 后吞掉，不写回应用
                    if WGProbe.shared.handleReply(bytes, engine: self.name) { continue }
                    got += 1
                    // 每 50 个包写一次日志在大流量下仍是重负担（每次都要开/关
                    // 文件句柄）。降到 5 条样本 + 千分之一采样。
                    if got <= 5 || got % 1000 == 0 {
                        Diag.log("wg", "读到解密包 #\(got) \(bytes.count)B 回调=\(self.outbound != nil)")
                    }
                    self.outbound?(bytes)
                }
            }
            Diag.log("wg", "出向读循环结束 stopped=\(self.stopped) gen=\(runID) "
                    + "current=\(self.generation)")
        }
        Diag.log("wg", "started peers=\(plan.outboundTargets.count) routes=\(plan.routes.count) "
                + "mtu=\(plan.mtu) keepalive=\(plan.keepalive) amnezia=\(!plan.uapi.contains("jc=") ? "off" : "on")")
        completion(nil)
    }

    /// 把 wireguard-go 的运行时配置（UAPI）里的关键指标打进诊断日志。
    /// `last_handshake_time_sec=0` 说明握手从未成功；`rx_bytes` 一直是 0
    /// 说明对端的加密包一个都没收到（多半是 endpoint 的出向/回向被路由劫走）。
    /// 最近一次状态检查得出的健康结论。由 logStatus 更新，
    /// health() 只读——避免状态查询本身再去碰 wireguard-go。
    private var lastHealthy: Bool?
    /// 最近一次握手距今的秒数
    private var lastHandshakeAge: Double?
    private let healthLock = NSLock()

    /// fallback 用：握手仍在有效期内即视为可用。
    func health() -> Bool? {
        healthLock.lock(); defer { healthLock.unlock() }
        return lastHealthy
    }

    /// 主动测延迟：构造一个 TCP SYN 发进隧道，测回包往返。
    ///
    /// **为什么这条路能行**：任何有 IP 栈的主机都会回应发往关闭端口的
    /// SYN（回 RST）。因此只要隧道链路是通的，就一定能拿到回包——
    /// 不需要对端跑任何特定服务，也不需要强制重新握手。
    ///
    /// 之前试过但走不通的路：往公网发包（被 allowedIPs 丢弃）、
    /// 塞包触发握手（会话有效期内不触发）、ICMP（对端未必开）、
    /// 重放/重建 peer（wireguard-go 的内部状态机不接受外部强制）。
    func probeLatency(completion: @escaping (Double?) -> Void) {
        guard health() != false else {
            Diag.log("latency", "WG health 不可用")
            completion(nil); return
        }
        guard let (target, source) = probeAddresses() else {
            Diag.log("latency", "WG 算不出探测地址 local=\(localAddresses) routes=\(routes)")
            completion(nil); return
        }
        guard let pkt = WGProbe.shared.makeProbe(engine: name,
                                                 target: target,
                                                 source: source) else {
            Diag.log("latency", "WG 构造探测包失败 \(target) ← \(source)")
            completion(nil); return
        }
        Diag.log("latency", "WG 发出 SYN \(source) → \(target)")
        deliver(pkt, domain: nil, policy: nil)
        // 回包由读循环里的 WGProbe.handleReply 处理并写入 LatencyStore。
        // 这里不等结果——等也是空等，探测是异步的。
        completion(nil)
    }

    /// 探测用的 (目标, 源) 地址：都在本隧道的 allowedIPs 内。
    ///
    /// 源地址必须是本机在该隧道的地址，否则 wireguard-go 会丢掉这个包。
    private func probeAddresses() -> (target: String, source: String)? {
        guard let cidr = localAddresses.first(where: { !$0.contains(":") }) else {
            Diag.log("latency", "probe: 无可用 localAddress")
            return nil
        }
        let src = cidr.split(separator: "/").first.map(String.init) ?? cidr
        guard let range = routes.first else {
            Diag.log("latency", "probe: routes 为空")
            return nil
        }
        guard let prefix = IPPrefix(cidr: range) else {
            Diag.log("latency", "probe: IPPrefix 解析失败 \(range)")
            return nil
        }

        // 目标取网段内除本机外的某个地址。
        //
        // **不能对 address 直接加 1**：s_addr 的第一个八位组在最低字节，
        // 所以 10.0.0.0 存的是 0x0000000A，加 1 得到 0x0000000B —— 那是
        // 11.0.0.0，不是 10.0.0.1。必须先把「最后一个八位组」加 1 再换回来。
        let lastOctet = prefix.address >> 24          // 最后一个八位组在最高字节
        var candidate = prefix.address &+ (1 << 24)
        if lastOctet >= 254 { candidate = prefix.address }
        if IPPrefix.string(candidate) == src {
            candidate = prefix.address &+ (2 << 24)
        }
        guard prefix.contains(candidate) else {
            Diag.log("latency", "probe: 候选 \(IPPrefix.string(candidate)) 不在 \(range) 内")
            return nil
        }
        return (IPPrefix.string(candidate), src)
    }

    /// url-test 排序用：握手距今的秒数（越小越活跃）。
    func freshness() -> Double? {
        healthLock.lock(); defer { healthLock.unlock() }
        return lastHandshakeAge
    }

    func logStatus(_ reason: String) {
        let uapi = TsbridgeWgStatusOn(handle)
        guard !uapi.isEmpty else {
            Diag.log("wg", "status(\(reason)) 设备未启动")
            return
        }
        var handshake = 0
        var rx = 0, tx = 0
        var endpoint = ""
        // 按 "key=" 的实际长度切，而不是硬编码数字：
        // 之前把 last_handshake_time_sec= 的 24 个字符写成 22，取到 "c="，
        // Int("c=") ?? 0 永远是 0，于是把「握手正常」误判成「从未握手成功」。
        func value(_ line: Substring, key: String) -> String? {
            guard line.hasPrefix(key + "=") else { return nil }
            return String(line.dropFirst(key.count + 1))
        }
        for line in uapi.split(separator: "\n") {
            if let v = value(line, key: "last_handshake_time_sec") {
                handshake = max(handshake, Int(v) ?? 0)
            } else if let v = value(line, key: "rx_bytes") {
                rx += Int(v) ?? 0
            } else if let v = value(line, key: "tx_bytes") {
                tx += Int(v) ?? 0
            } else if let v = value(line, key: "endpoint") {
                if endpoint.isEmpty { endpoint = v }
            }
        }
        // 握手是否仍然有效，才是「隧道能不能用」的唯一判据。
        // tx 涨而 rx 不涨 = 对端收不到或回不来；握手不刷新 = 会话已过期。
        let age = handshake == 0 ? -1 : Int(Date().timeIntervalSince1970) - handshake
        let state: String
        if handshake == 0 {
            state = "从未握手成功"
        } else if age > 180 {
            state = "握手过期 \(age)s（会话已失效）"
        } else {
            state = "握手有效 \(age)s 前"
        }
        Diag.log("wg", "\(state) endpoint=\(endpoint) rx=\(rx) tx=\(tx)")

        // 记下健康结论供 fallback 使用。判据与上面一致：
        // 从未握手、或握手超过 180 秒，都算不可用。
        let healthy = (handshake != 0 && age <= 180)
        healthLock.lock()
        lastHealthy = healthy
        lastHandshakeAge = handshake == 0 ? nil : Double(age)
        healthLock.unlock()

        // wireguard-go 自己的日志（握手失败原因、解密错误等）原本只写 stderr，
        // 在 NE 环境里完全不可见——这正是之前「看不出隧道内部怎么处理流量」的原因。
        // 现在从桥接层取出来落到诊断文件。
        // 解密产出计数：区分「对端没回包」和「回了但没写回系统」。
        Diag.log("wg", "解密产出=\(TsbridgeWgDecryptedCount()) 队列丢弃=\(TsbridgeWgDroppedCount())")

        // per-device 数据面计数：之前只有出方向、且是全局的，多节点时
        // 「哪个节点在丢包」看不出来。入方向队列满目前是静默丢包，
        // 这组计数是唯一能在线上看到它的地方。
        let stats = Self.parseKV(TsbridgeWgStatsOn(handle))
        if !stats.isEmpty {
            Diag.log("wg", "数据面 in_enq=\(stats["in_enqueued"] ?? "?")"
                    + " in_drop=\(stats["in_dropped"] ?? "?")"
                    + " in_q=\(stats["in_queue"] ?? "?")"
                    + " out_enq=\(stats["out_enqueued"] ?? "?")"
                    + " out_drop=\(stats["out_dropped"] ?? "?")"
                    + " out_q=\(stats["out_queue"] ?? "?")")
        }

        let drained = TsbridgeWgDrainLog()
        guard !drained.isEmpty else { return }
        for line in drained.split(separator: "\n") {
            Diag.log("wg-go", String(line))
        }
    }

    func stop() {
        stopped = true
        var err: NSError?
        if !TsbridgeWgStopOn(handle, &err) {
            Diag.log("wg", "stop 失败: \(err?.localizedDescription ?? "unknown")")
        }
    }

    /// 批量投递入向包（帧格式：4 字节大端长度 + 包体，Go 侧解析）。
    ///
    /// 单包 `TsbridgeWgDeliverInboundPacketOn` 一次 cgo 调用约 1–2µs
    /// （`scripts/run-wg-bench.sh` 的 deliver 指标），批量化把这次调用摊到
    /// 每个包几十 ns。只在分类器能一次攒多包时使用；队列满时 Go 侧返回
    /// 已入队数量，剩余包计入 in_dropped，这里按采样打日志。
    func deliverBatchPackets(_ packets: [Data]) -> Int {
        guard !packets.isEmpty else { return 0 }
        var blob = Data()
        blob.reserveCapacity(packets.reduce(0) { $0 + $1.count + 4 })
        for packet in packets {
            var len = UInt32(packet.count).bigEndian
            withUnsafeBytes(of: &len) { blob.append(contentsOf: $0) }
            blob.append(packet)
        }
        var err: NSError?
        var queued: Int = 0
        _ = TsbridgeWgDeliverInboundPacketsOn(handle, blob, &queued, &err)
        deliverBatchSeq &+= 1
        if queued < packets.count,
           deliverBatchSeq <= 5 || deliverBatchSeq % 200 == 0 {
            Diag.log("wg", "deliverBatch 只入队 \(queued)/\(packets.count): "
                    + "\(err?.localizedDescription ?? "unknown")")
        }
        return Int(queued)
    }
    private var deliverBatchSeq = 0

    /// 批量取已解密包；设备关闭返回空数组。
    ///
    /// 阻塞语义与单包版一致：Go 侧等到第一个包才返回，之后非阻塞尽量多取。
    /// 上限由调用方给，避免一次读太多把后续包的处理推迟。
    func readOutboundBatch(max: Int) -> [Data] {
        guard max > 0 else { return [] }
        guard let blob = TsbridgeWgReadOutboundPacketsOn(handle, Int32(max)) as Data?,
              !blob.isEmpty else { return [] }
        return Self.splitFrames(blob)
    }

    /// 拆分批量帧（4 字节大端长度 + 包体）。长度非法时停止并丢弃剩余数据。
    static func splitFrames(_ blob: Data) -> [Data] {
        var out: [Data] = []
        var off = blob.startIndex
        while off + 4 <= blob.endIndex {
            var len: UInt32 = 0
            withUnsafeMutableBytes(of: &len) { dst in
                _ = blob.copyBytes(to: dst, from: off..<(off + 4))
            }
            let size = Int(UInt32(bigEndian: len))
            off += 4
            guard size > 0, off + size <= blob.endIndex else { break }
            out.append(blob.subdata(in: off..<(off + size)))
            off += size
        }
        return out
    }

    // MARK: - 批量投递（TunnelEngine）

    /// WG 的内存 TUN 支持一次 cgo 送多包；包序由 Go 侧队列保证。
    var supportsBatchedDeliver: Bool { true }

    func deliverBatch(_ packets: [Data]) {
        _ = deliverBatchPackets(packets)
    }

    func deliver(_ packet: Data, domain: String?, policy: String?) {
        var err: NSError?
        let ok = TsbridgeWgDeliverInboundPacketOn(handle, packet, &err)
        // 计数器只在需要打日志时才递增并取锁。
        // 原来每个包都要 lock/unlock 一次，纯粹为了算一个日志序号——
        // 大流量下这是白白付出的同步开销。
        deliverSeq &+= 1
        if deliverSeq <= 12 || deliverSeq % 2000 == 0 {
            Diag.log("wg", "deliver #\(deliverSeq) \(packet.count)B \(ok ? "ok" : "FAIL \(err?.localizedDescription ?? "")")")
        }
    }

    /// 单写者（flow 读循环）访问，无需加锁
    private var deliverSeq = 0

    func onOutbound(_ handler: @escaping (Data) -> Void) { outbound = handler }

    func handleMessage(_ message: Data, completion: @escaping (Data?) -> Void) {
        // App 侧解析 last_handshake_time_sec / rx_bytes / tx_bytes 的格式不变
        completion(TsbridgeWgStatusOn(handle).data(using: .utf8))
    }

    /// 把 `key=value` 行（UAPI / WgStatsOn 风格）解析成字典。
    static func parseKV(_ text: String) -> [String: String] {
        guard !text.isEmpty else { return [:] }
        var out: [String: String] = [:]
        for line in text.split(separator: "\n") {
            guard let eq = line.firstIndex(of: "=") else { continue }
            out[String(line[line.startIndex..<eq])] = String(line[line.index(after: eq)...])
        }
        return out
    }

    enum WGEngineError: LocalizedError {
        case invalidConfig
        var errorDescription: String? { "WireGuard 配置缺私钥或对端公钥" }
    }
}
