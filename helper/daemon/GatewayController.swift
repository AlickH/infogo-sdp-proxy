import Foundation
import Darwin
import SystemConfiguration
import FlameShared

/// 纯函数校验与 `pf` Anchor 规则生成器（无 root 依赖，可供属性测试直接调用）。
public enum GatewayRuleBuilder {
    private static let blockedPrefixes = [
        "lo", "utun", "awdl", "llw", "anpi", "ap", "gif", "stf",
        "iptap", "pktap", "feth", "vmenet", "bridge",
    ]

    /// 严格校验网卡名字符集与前缀，杜绝 shell/pf 注入与虚拟接口误选。
    public static func isValidPhysicalInterfaceName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count < Int(IFNAMSIZ) else { return false }
        let lower = name.lowercased()
        for prefix in blockedPrefixes where lower.hasPrefix(prefix) {
            return false
        }
        // 仅允许 ASCII 字母开头，后跟数字（如 en0, en12）
        var seenDigit = false
        for (idx, scalar) in name.unicodeScalars.enumerated() {
            if idx == 0 {
                guard scalar.value >= 0x61 && scalar.value <= 0x7A else { return false }
            } else if scalar.value >= 0x30 && scalar.value <= 0x39 {
                seenDigit = true
            } else if !seenDigit && scalar.value >= 0x61 && scalar.value <= 0x7A {
                continue
            } else {
                return false
            }
        }
        return seenDigit
    }

    /// 点分十进制 IPv4 → 网络字节序 `in_addr`。
    public static func parseIPv4(_ text: String) -> in_addr? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var addr = in_addr()
        guard trimmed.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else {
            return nil
        }
        return addr
    }

    /// 网络字节序 `in_addr` → 点分十进制字符串。
    public static func formatIPv4(_ addr: in_addr) -> String {
        var copy = addr
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &copy, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
            return ""
        }
        return String(cString: buf)
    }

    /// 校验子网掩码是否为连续前导 1，并返回前缀长度（1...32）。
    public static func subnetMaskToPrefixLength(_ mask: in_addr) -> Int? {
        let hostOrder = UInt32(bigEndian: mask.s_addr)
        guard hostOrder != 0 else { return nil }
        let inv = ~hostOrder
        // 连续前导 1 的充要条件：按位取反后为 2^k - 1（即 inv & (inv + 1) == 0）
        guard (inv & (inv &+ 1)) == 0 else { return nil }
        let prefix = hostOrder.nonzeroBitCount
        guard (1...32).contains(prefix) else { return nil }
        return prefix
    }

    /// 由本机 IP 与掩码计算标准网络地址 CIDR（如 192.168.1.0/24）。
    public static func networkCIDR(ip: String, mask: String) -> (network: in_addr, prefixLength: Int, cidr: String)? {
        guard let ipAddr = parseIPv4(ip),
              let maskAddr = parseIPv4(mask),
              let prefix = subnetMaskToPrefixLength(maskAddr) else {
            return nil
        }
        let netAddr = in_addr(s_addr: ipAddr.s_addr & maskAddr.s_addr)
        let netStr = formatIPv4(netAddr)
        guard !netStr.isEmpty else { return nil }
        return (netAddr, prefix, "\(netStr)/\(prefix)")
    }

    /// 仅从强类型 `in_addr` + 掩码长度 + 校验后网卡名生成独立 Anchor 规则文本（零用户字符串拼接）。
    public static func generatePFAnchorRules(
        interfaceName: String,
        subnetNetwork: in_addr,
        prefixLength: Int
    ) -> String? {
        guard isValidPhysicalInterfaceName(interfaceName),
              (1...30).contains(prefixLength) else {
            return nil
        }
        // 将网络地址主机位清零，防止传入非对齐地址
        let hostMask: UInt32 = UInt32.max << (32 - prefixLength)
        let alignedNet = in_addr(s_addr: subnetNetwork.s_addr & hostMask.bigEndian)
        let netStr = formatIPv4(alignedNet)
        guard !netStr.isEmpty else { return nil }
        let cidr = "\(netStr)/\(prefixLength)"

        return """
# Managed by FlameHelper anchor \(FlameHelperConstants.pfAnchorName)
scrub in on \(interfaceName) inet from \(cidr) to any max-mss 1240
no nat on \(interfaceName) inet from \(cidr) to 198.18.0.0/16
no nat on \(interfaceName) inet from \(cidr) to \(cidr)
nat on \(interfaceName) inet from \(cidr) to any -> (\(interfaceName))
pass in quick on \(interfaceName) inet from \(cidr) to any keep state
pass out quick on \(interfaceName) inet from \(cidr) to any keep state
"""
    }
}

#if !HELPER_ATTRIBUTION_STANDALONE_TEST
final class GatewayController: @unchecked Sendable {
    struct ActiveNetwork: Equatable, Sendable {
        let interfaceName: String
        let lanIP: String
        let subnetMask: String
        let subnetCIDR: String
        let networkAddr: in_addr
        let prefixLength: Int
        let macAddress: String

        static func == (lhs: ActiveNetwork, rhs: ActiveNetwork) -> Bool {
            lhs.interfaceName == rhs.interfaceName
                && lhs.lanIP == rhs.lanIP
                && lhs.subnetMask == rhs.subnetMask
                && lhs.subnetCIDR == rhs.subnetCIDR
                && lhs.prefixLength == rhs.prefixLength
                && lhs.macAddress == rhs.macAddress
        }
    }

    private let lock = NSLock()
    private let scQueue = DispatchQueue(label: "com.alick.flame.helper.gateway.sc", qos: .utility)
    private var scStore: SCDynamicStore?

    private var config = GatewayConfigPayload(enabled: false)
    private var isActive = false
    private var activeNetwork: ActiveNetwork?
    private var lastError: String?

    // Sysctl 原始值快照（仅在启用前记录一次，停用或 SIGTERM 时精确还原）
    private var savedForwarding: Int32?
    private var savedRedirect: Int32?
    // pfctl -E 返回的 reference token（退出时 pfctl -X <token> 释放）
    private var pfEnableToken: String?

    var onNetworkChanged: (@Sendable (ActiveNetwork?) -> Void)?

    init() {
        startNetworkMonitor()
    }

    deinit {
        stopNetworkMonitor()
    }

    var isGatewayActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return isActive
    }

    func currentActiveNetwork() -> ActiveNetwork? {
        lock.lock()
        defer { lock.unlock() }
        return activeNetwork
    }

    func currentConfig() -> GatewayConfigPayload {
        lock.lock()
        defer { lock.unlock() }
        return config
    }

    func statusPayload(dnsActive: Bool, neHealthy: Bool, degradedToDirect: Bool) -> GatewayStatusPayload {
        let interfaces = Self.listPhysicalInterfaces()
        lock.lock()
        let active = isActive
        let net = activeNetwork
        let err = lastError
        lock.unlock()
        let upstreams = Self.readPhysicalUpstreamDNS(forInterface: net?.interfaceName ?? config.interfaceName)

        let effective: ActiveNetwork? = net ?? interfaces.first(where: \.isPrimary).map { primary in
            let cidrInfo = GatewayRuleBuilder.networkCIDR(ip: primary.ipAddress, mask: primary.subnetMask)
            return ActiveNetwork(
                interfaceName: primary.name,
                lanIP: primary.ipAddress,
                subnetMask: primary.subnetMask,
                subnetCIDR: primary.subnetCIDR,
                networkAddr: cidrInfo?.network ?? GatewayRuleBuilder.parseIPv4(primary.ipAddress) ?? in_addr(),
                prefixLength: cidrInfo?.prefixLength ?? 24,
                macAddress: primary.macAddress
            )
        }

        return GatewayStatusPayload(
            interfaceName: effective?.interfaceName ?? "",
            lanIP: effective?.lanIP ?? "",
            subnetMask: effective?.subnetMask ?? "",
            subnetCIDR: effective?.subnetCIDR ?? "",
            gatewayActive: active,
            dnsActive: dnsActive,
            neHealthy: neHealthy,
            degradedToDirect: degradedToDirect,
            upstreamDNS: upstreams,
            lastError: err,
            availableInterfaces: interfaces
        )
    }

    func applyConfig(_ newConfig: GatewayConfigPayload) -> (Bool, String?) {
        lock.lock()
        config = newConfig
        lock.unlock()

        if !newConfig.enabled {
            return stop()
        }
        return startOrRefresh(requestedInterface: newConfig.interfaceName)
    }

    func stop() -> (Bool, String?) {
        lock.lock()
        let wasActive = isActive
        let token = pfEnableToken
        let origFwd = savedForwarding
        let origRedir = savedRedirect
        isActive = false
        pfEnableToken = nil
        savedForwarding = nil
        savedRedirect = nil
        activeNetwork = nil
        lastError = nil
        config.enabled = false
        lock.unlock()

        if wasActive || token != nil {
            flushPFAnchor()
            if let token {
                releasePFToken(token)
            }
        }
        if let origFwd {
            _ = flame_sysctl_set_int("net.inet.ip.forwarding", origFwd)
        }
        if let origRedir {
            _ = flame_sysctl_set_int("net.inet.ip.redirect", origRedir)
        }
        onNetworkChanged?(nil)
        return (true, nil)
    }

    private func startOrRefresh(requestedInterface: String) -> (Bool, String?) {
        let interfaces = Self.listPhysicalInterfaces()
        let chosen: GatewayInterfaceInfo?
        if !requestedInterface.isEmpty {
            guard GatewayRuleBuilder.isValidPhysicalInterfaceName(requestedInterface),
                  flame_if_is_physical_eligible(requestedInterface) else {
                let msg = "指定的网卡 \(requestedInterface) 不是可用的物理以太网/Wi-Fi 接口"
                setError(msg)
                return (false, msg)
            }
            chosen = interfaces.first(where: { $0.name == requestedInterface })
        } else {
            chosen = interfaces.first(where: \.isPrimary) ?? interfaces.first
        }

        guard let iface = chosen else {
            let msg = "未检测到可用的物理局域网 IPv4 接口"
            setError(msg)
            return (false, msg)
        }
        guard let netInfo = GatewayRuleBuilder.networkCIDR(ip: iface.ipAddress, mask: iface.subnetMask) else {
            let msg = "无法解析网卡 \(iface.name) 的 IP/子网掩码"
            setError(msg)
            return (false, msg)
        }
        guard let rulesText = GatewayRuleBuilder.generatePFAnchorRules(
            interfaceName: iface.name,
            subnetNetwork: netInfo.network,
            prefixLength: netInfo.prefixLength
        ) else {
            let msg = "生成 pf 规则失败"
            setError(msg)
            return (false, msg)
        }

        // 1. 快照并设置 sysctl（forwarding=1, redirect=0 防 ICMP Redirect 踢回主路由）
        lock.lock()
        let wasActiveBefore = isActive
        let needSnapshot = (savedForwarding == nil && savedRedirect == nil)
        lock.unlock()

        if needSnapshot {
            var curFwd: Int32 = 0
            var curRedir: Int32 = 1
            if flame_sysctl_get_int("net.inet.ip.forwarding", &curFwd) != 0 {
                let msg = "读取 net.inet.ip.forwarding 失败"
                setError(msg)
                return (false, msg)
            }
            if flame_sysctl_get_int("net.inet.ip.redirect", &curRedir) != 0 {
                let msg = "读取 net.inet.ip.redirect 失败"
                setError(msg)
                return (false, msg)
            }
            lock.lock()
            savedForwarding = curFwd
            savedRedirect = curRedir
            lock.unlock()
        }

        let fwdRC = flame_sysctl_set_int("net.inet.ip.forwarding", 1)
        let redirRC = flame_sysctl_set_int("net.inet.ip.redirect", 0)
        if fwdRC != 0 || redirRC != 0 {
            if !wasActiveBefore { rollbackPartialStart() }
            let msg = "设置内核转发参数失败 (forwarding=\(fwdRC), redirect=\(redirRC))"
            setError(msg)
            return (false, msg)
        }

        // 2. 启用 pf（带引用计数 token）并加载独立 Anchor（绝不改 /etc/pf.conf）
        lock.lock()
        let hasToken = (pfEnableToken != nil)
        lock.unlock()
        if !hasToken {
            guard let token = enablePFWithToken() else {
                if !wasActiveBefore { rollbackPartialStart() }
                let msg = "启用 pfctl -E 失败"
                setError(msg)
                return (false, msg)
            }
            lock.lock()
            pfEnableToken = token
            lock.unlock()
        }

        if let loadErr = loadPFAnchor(rulesText: rulesText) {
            if !wasActiveBefore { rollbackPartialStart() }
            let msg = "加载 pf Anchor \(FlameHelperConstants.pfAnchorName) 失败: \(loadErr)"
            setError(msg)
            return (false, msg)
        }

        let nextNet = ActiveNetwork(
            interfaceName: iface.name,
            lanIP: iface.ipAddress,
            subnetMask: iface.subnetMask,
            subnetCIDR: netInfo.cidr,
            networkAddr: netInfo.network,
            prefixLength: netInfo.prefixLength,
            macAddress: iface.macAddress
        )

        lock.lock()
        let changed = (activeNetwork != nextNet) || !isActive
        isActive = true
        activeNetwork = nextNet
        lastError = nil
        lock.unlock()

        if changed {
            onNetworkChanged?(nextNet)
        }
        return (true, nil)
    }

    private func rollbackPartialStart() {
        lock.lock()
        let token = pfEnableToken
        let origFwd = savedForwarding
        let origRedir = savedRedirect
        pfEnableToken = nil
        savedForwarding = nil
        savedRedirect = nil
        lock.unlock()

        flushPFAnchor()
        if let token {
            releasePFToken(token)
        }
        if let origFwd {
            _ = flame_sysctl_set_int("net.inet.ip.forwarding", origFwd)
        }
        if let origRedir {
            _ = flame_sysctl_set_int("net.inet.ip.redirect", origRedir)
        }
    }

    private func setError(_ msg: String) {
        lock.lock()
        lastError = msg
        lock.unlock()
    }

    // MARK: - pfctl (posix_spawn, zero shell)

    private func enablePFWithToken() -> String? {
        let (exitCode, output) = Self.runCommand("/sbin/pfctl", args: ["-E"], stdinData: nil)
        guard exitCode == 0 else { return nil }
        for line in output.components(separatedBy: .newlines) {
            if let range = line.range(of: "Token :") {
                let token = line[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
                if !token.isEmpty { return token }
            }
        }
        return nil
    }

    private func releasePFToken(_ token: String) {
        guard token.allSatisfy({ $0.isNumber }) else { return }
        _ = Self.runCommand("/sbin/pfctl", args: ["-X", token], stdinData: nil)
    }

    private func loadPFAnchor(rulesText: String) -> String? {
        let (exitCode, output) = Self.runCommand(
            "/sbin/pfctl",
            args: ["-a", FlameHelperConstants.pfAnchorName, "-f", "-"],
            stdinData: Data((rulesText + "\n").utf8)
        )
        if exitCode == 0 { return nil }
        let trimmed = output
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("pfctl: Use of -f") && !$0.hasPrefix("present in") && !$0.hasPrefix("See /etc/pf.conf") }
            .joined(separator: "; ")
        HelperLog.log(.error, "gateway", "pfctl load anchor failed (rc=\(exitCode)): \(trimmed)")
        return trimmed.isEmpty ? "exit \(exitCode)" : trimmed
    }

    private func flushPFAnchor() {
        _ = Self.runCommand(
            "/sbin/pfctl",
            args: ["-a", FlameHelperConstants.pfAnchorName, "-F", "all"],
            stdinData: nil
        )
    }

    private static func runCommand(_ path: String, args: [String], stdinData: Data?) -> (Int32, String) {
        var inPipe: [Int32] = [-1, -1]
        var outPipe: [Int32] = [-1, -1]
        if stdinData != nil {
            guard pipe(&inPipe) == 0 else { return (-1, "") }
            _ = fcntl(inPipe[0], F_SETFD, FD_CLOEXEC)
            _ = fcntl(inPipe[1], F_SETFD, FD_CLOEXEC)
        }
        guard pipe(&outPipe) == 0 else {
            if inPipe[0] >= 0 { close(inPipe[0]); close(inPipe[1]) }
            return (-1, "")
        }
        _ = fcntl(outPipe[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(outPipe[1], F_SETFD, FD_CLOEXEC)

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        if stdinData != nil {
            posix_spawn_file_actions_adddup2(&actions, inPipe[0], STDIN_FILENO)
            posix_spawn_file_actions_addclose(&actions, inPipe[0])
            posix_spawn_file_actions_addclose(&actions, inPipe[1])
        }
        posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDERR_FILENO)
        posix_spawn_file_actions_addclose(&actions, outPipe[0])
        posix_spawn_file_actions_addclose(&actions, outPipe[1])

        let cArgs = ([path] + args).map { strdup($0) }
        var argv: [UnsafeMutablePointer<CChar>?] = cArgs + [nil]
        defer {
            posix_spawn_file_actions_destroy(&actions)
            for ptr in cArgs { free(ptr) }
        }

        var child: pid_t = -1
        let rc = posix_spawn(&child, path, &actions, nil, &argv, environ)
        if inPipe[0] >= 0 { close(inPipe[0]) }
        close(outPipe[1])

        guard rc == 0, child > 0 else {
            if inPipe[1] >= 0 { close(inPipe[1]) }
            close(outPipe[0])
            return (-1, "")
        }

        if let stdinData, inPipe[1] >= 0 {
            stdinData.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    var sent = 0
                    while sent < raw.count {
                        let w = write(inPipe[1], base.advanced(by: sent), raw.count - sent)
                        if w <= 0 { break }
                        sent += w
                    }
                }
            }
            close(inPipe[1])
        }

        var outputData = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(outPipe[0], &buf, buf.count)
            if n < 0 {
                if errno == EINTR { continue }
                break
            }
            if n == 0 { break }
            outputData.append(contentsOf: buf[0..<n])
        }
        close(outPipe[0])

        var status: Int32 = 0
        while waitpid(child, &status, 0) < 0 && errno == EINTR {}
        let exitCode: Int32 = ((status & 0x7f) == 0) ? ((status >> 8) & 0xff) : -1
        return (exitCode, String(decoding: outputData, as: UTF8.self))
    }

    // MARK: - SCDynamicStore 监听与物理接口枚举

    private func startNetworkMonitor() {
        var ctx = SCDynamicStoreContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil,
            release: nil,
            copyDescription: nil
        )
        let callback: SCDynamicStoreCallBack = { _, _, info in
            guard let info else { return }
            let controller = Unmanaged<GatewayController>.fromOpaque(info).takeUnretainedValue()
            controller.handleSystemNetworkChange()
        }
        guard let store = SCDynamicStoreCreate(nil, "com.alick.flame.helper.gateway" as CFString, callback, &ctx) else {
            return
        }
        let keys = ["State:/Network/Global/IPv4"] as CFArray
        let patterns = ["State:/Network/Interface/.*/IPv4"] as CFArray
        SCDynamicStoreSetNotificationKeys(store, keys, patterns)
        SCDynamicStoreSetDispatchQueue(store, scQueue)
        scStore = store
    }

    private func stopNetworkMonitor() {
        if let store = scStore {
            SCDynamicStoreSetDispatchQueue(store, nil)
            scStore = nil
        }
    }

    private func handleSystemNetworkChange() {
        lock.lock()
        let active = isActive
        let iface = config.interfaceName
        lock.unlock()
        guard active else { return }
        _ = startOrRefresh(requestedInterface: iface)
    }

    static func primaryPhysicalInterfaceName() -> String? {
        guard let store = SCDynamicStoreCreate(nil, "com.alick.flame.helper.query" as CFString, nil, nil) else {
            return nil
        }
        if let dict = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
           let primary = dict["PrimaryInterface"] as? String,
           GatewayRuleBuilder.isValidPhysicalInterfaceName(primary),
           flame_if_is_physical_eligible(primary) {
            return primary
        }
        // VPN（utun*）接管默认路由时，Global/IPv4 PrimaryInterface 会指向 utun；
        // 此时按系统服务顺序查找第一个在线的物理网卡。
        if let setup = SCDynamicStoreCopyValue(store, "Setup:/Network/Global/IPv4" as CFString) as? [String: Any],
           let order = setup["ServiceOrder"] as? [String] {
            for sid in order {
                if let ipDict = SCDynamicStoreCopyValue(store, "State:/Network/Service/\(sid)/IPv4" as CFString) as? [String: Any],
                   let ifName = ipDict["InterfaceName"] as? String,
                   GatewayRuleBuilder.isValidPhysicalInterfaceName(ifName),
                   flame_if_is_physical_eligible(ifName) {
                    return ifName
                }
            }
        }
        if let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/.*/IPv4" as CFString) as? [String] {
            for key in keys {
                if let ipDict = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                   let ifName = ipDict["InterfaceName"] as? String,
                   GatewayRuleBuilder.isValidPhysicalInterfaceName(ifName),
                   flame_if_is_physical_eligible(ifName) {
                    return ifName
                }
            }
        }
        return nil
    }

    private static func activeUtunIPv4Addresses() -> Set<String> {
        var result = Set<String>()
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return result }
        defer { freeifaddrs(first) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let name = String(cString: cur.pointee.ifa_name)
            if name.hasPrefix("utun"),
               let addr = cur.pointee.ifa_addr,
               Int32(addr.pointee.sa_family) == AF_INET {
                let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let ip = GatewayRuleBuilder.formatIPv4(sin.sin_addr)
                if !ip.isEmpty { result.insert(ip) }
            }
            ptr = cur.pointee.ifa_next
        }
        return result
    }

    static func readPhysicalUpstreamDNS(forInterface targetIface: String? = nil) -> [String] {
        guard let store = SCDynamicStoreCreate(nil, "com.alick.flame.helper.dnsquery" as CFString, nil, nil) else {
            return ["223.5.5.5", "8.8.8.8"]
        }
        let wantedIface: String? = {
            if let targetIface, !targetIface.isEmpty,
               GatewayRuleBuilder.isValidPhysicalInterfaceName(targetIface) {
                return targetIface
            }
            return primaryPhysicalInterfaceName()
        }()

        let utunIPs = activeUtunIPv4Addresses()
        var candidates: [String] = []

        if let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/.*/IPv4" as CFString) as? [String] {
            for key in keys {
                guard let ipDict = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                      let ifName = ipDict["InterfaceName"] as? String,
                      GatewayRuleBuilder.isValidPhysicalInterfaceName(ifName),
                      flame_if_is_physical_eligible(ifName) else {
                    continue
                }
                if let wantedIface, ifName != wantedIface { continue }

                // key 形如 State:/Network/Service/<sid>/IPv4
                let comps = key.split(separator: "/")
                guard comps.count >= 5 else { continue }
                let sid = String(comps[3])
                let dnsKey = "State:/Network/Service/\(sid)/DNS" as CFString
                if let dnsDict = SCDynamicStoreCopyValue(store, dnsKey) as? [String: Any],
                   let servers = dnsDict["ServerAddresses"] as? [String] {
                    candidates.append(contentsOf: servers)
                }
                if let router = ipDict["Router"] as? String {
                    candidates.append(router)
                }
            }
        }

        var filtered: [String] = []
        for ip in candidates {
            guard GatewayRuleBuilder.parseIPv4(ip) != nil else { continue }
            if ip.hasPrefix("198.18.") || ip.hasPrefix("198.19.") || ip.hasPrefix("127.") || utunIPs.contains(ip) {
                continue
            }
            if !filtered.contains(ip) { filtered.append(ip) }
        }
        if filtered.isEmpty {
            return ["223.5.5.5", "8.8.8.8"]
        }
        return filtered
    }

    static func readPhysicalRouterIP(forInterface targetIface: String? = nil) -> String? {
        guard let store = SCDynamicStoreCreate(nil, "com.alick.flame.helper.routerquery" as CFString, nil, nil) else {
            return nil
        }
        let wantedIface: String? = {
            if let targetIface, !targetIface.isEmpty,
               GatewayRuleBuilder.isValidPhysicalInterfaceName(targetIface) {
                return targetIface
            }
            return primaryPhysicalInterfaceName()
        }()
        let utunIPs = activeUtunIPv4Addresses()
        guard let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/.*/IPv4" as CFString) as? [String] else {
            return nil
        }
        for key in keys {
            guard let ipDict = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                  let ifName = ipDict["InterfaceName"] as? String,
                  GatewayRuleBuilder.isValidPhysicalInterfaceName(ifName),
                  flame_if_is_physical_eligible(ifName) else {
                continue
            }
            if let wantedIface, ifName != wantedIface { continue }
            if let router = ipDict["Router"] as? String,
               GatewayRuleBuilder.parseIPv4(router) != nil,
               !router.hasPrefix("198.18."),
               !router.hasPrefix("198.19."),
               !router.hasPrefix("127."),
               !utunIPs.contains(router) {
                return router
            }
        }
        return nil
    }

    static func listPhysicalInterfaces() -> [GatewayInterfaceInfo] {
        let primaryName = primaryPhysicalInterfaceName()
        var displayNames: [String: String] = [:]
        if let scInterfaces = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] {
            for scIf in scInterfaces {
                if let bsd = SCNetworkInterfaceGetBSDName(scIf) as String?,
                   let disp = SCNetworkInterfaceGetLocalizedDisplayName(scIf) as String? {
                    displayNames[bsd] = disp
                }
            }
        }

        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let firstAddr = ifap else { return [] }
        defer { freeifaddrs(firstAddr) }

        var ipv4Map: [String: (ip: String, mask: String)] = [:]
        var macMap: [String: String] = [:]

        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = ptr {
            let name = String(cString: current.pointee.ifa_name)
            if GatewayRuleBuilder.isValidPhysicalInterfaceName(name),
               flame_if_is_physical_eligible(name),
               let addr = current.pointee.ifa_addr {
                let family = Int32(addr.pointee.sa_family)
                if family == AF_INET, let netmask = current.pointee.ifa_netmask {
                    let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    let msin = netmask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    let ipStr = GatewayRuleBuilder.formatIPv4(sin.sin_addr)
                    let maskStr = GatewayRuleBuilder.formatIPv4(msin.sin_addr)
                    if !ipStr.isEmpty && !maskStr.isEmpty && !ipStr.hasPrefix("169.254.") {
                        if ipv4Map[name] == nil {
                            ipv4Map[name] = (ipStr, maskStr)
                        }
                    }
                } else if family == AF_LINK {
                    let sdl = addr.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { $0.pointee }
                    let alen = Int(sdl.sdl_alen)
                    if alen == 6 {
                        let nlen = Int(sdl.sdl_nlen)
                        let base = UnsafeRawPointer(addr).advanced(by: MemoryLayout<sockaddr_dl>.offset(of: \.sdl_data)! + nlen)
                        let bytes = base.assumingMemoryBound(to: UInt8.self)
                        let mac = String(
                            format: "%02x:%02x:%02x:%02x:%02x:%02x",
                            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
                        )
                        macMap[name] = mac
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }

        var result: [GatewayInterfaceInfo] = []
        for (name, v4) in ipv4Map {
            guard let netInfo = GatewayRuleBuilder.networkCIDR(ip: v4.ip, mask: v4.mask) else { continue }
            let disp = displayNames[name].map { "\($0) (\(name))" } ?? name
            result.append(GatewayInterfaceInfo(
                name: name,
                displayName: disp,
                ipAddress: v4.ip,
                subnetMask: v4.mask,
                subnetCIDR: netInfo.cidr,
                macAddress: macMap[name] ?? "",
                isPrimary: name == primaryName
            ))
        }
        return result.sorted {
            if $0.isPrimary != $1.isPrimary { return $0.isPrimary }
            return $0.name < $1.name
        }
    }
}
#endif
