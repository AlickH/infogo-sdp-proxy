import Foundation
import Darwin
import CryptoKit
import FlameShared

enum HelperLog {
    enum Level: String, Sendable {
        case verbose = "V"
        case info = "I"
        case notice = "N"
        case warning = "W"
        case error = "E"
    }

    static let logPath = "/tmp/flame-helper.log"
    static let backupPath = "/tmp/flame-helper.log.1"
    private static let maxFileBytes: off_t = 1 * 1024 * 1024
    private static let queue = DispatchQueue(label: "com.alick.flame.helper.log", qos: .utility)
    private static let pid = getpid()

    static func log(_ level: Level, _ tag: String, _ message: String) {
        let ts = formatTimestampUTC()
        let cleanTag = tag.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanMsg = message
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
        let line = "\(ts) [\(level.rawValue)] [pid=\(pid)] [\(cleanTag)] \(cleanMsg)\n"
        queue.async {
            writeLineLocked(line)
        }
    }

    static func flush() {
        queue.sync {}
    }

    static func readCombinedLogs(maxBytes: Int = 512 * 1024) -> Data {
        guard maxBytes > 0 else { return Data() }
        return queue.sync {
            let current = readTailLocked(path: logPath, maxBytes: maxBytes)
            let remaining = maxBytes - current.count
            guard remaining > 0 else { return current }
            let backup = readTailLocked(path: backupPath, maxBytes: remaining)
            if backup.isEmpty { return current }
            var combined = Data(capacity: backup.count + current.count)
            combined.append(backup)
            combined.append(current)
            return combined
        }
    }

    private static func formatTimestampUTC() -> String {
        var tv = timeval()
        gettimeofday(&tv, nil)
        var t = tv.tv_sec
        var cal = tm()
        gmtime_r(&t, &cal)
        let ms = Int(tv.tv_usec / 1000)
        return String(
            format: "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
            cal.tm_year + 1900, cal.tm_mon + 1, cal.tm_mday,
            cal.tm_hour, cal.tm_min, cal.tm_sec, ms
        )
    }

    private static func writeLineLocked(_ line: String) {
        fputs(line, stderr)
        var st = stat()
        if stat(logPath, &st) == 0 && st.st_size >= maxFileBytes {
            _ = Darwin.rename(logPath, backupPath)
        }
        let fd = open(logPath, O_WRONLY | O_CREAT | O_APPEND, 0o644)
        guard fd >= 0 else { return }
        defer { close(fd) }
        _ = fchmod(fd, 0o644)
        let bytes = Array(line.utf8)
        bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let w = write(fd, base.advanced(by: written), raw.count - written)
                if w < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if w == 0 { break }
                written += w
            }
        }
    }

    private static func readTailLocked(path: String, maxBytes: Int) -> Data {
        let fd = open(path, O_RDONLY)
        guard fd >= 0 else { return Data() }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_size > 0 else { return Data() }
        let fileSize = st.st_size
        let truncated = fileSize > Int64(maxBytes)
        let toRead = truncated ? maxBytes : Int(fileSize)
        if truncated {
            lseek(fd, fileSize - Int64(toRead), SEEK_SET)
        }
        var buf = [UInt8](repeating: 0, count: toRead)
        var total = 0
        while total < toRead {
            let r = buf.withUnsafeMutableBytes { raw in
                read(fd, raw.baseAddress!.advanced(by: total), toRead - total)
            }
            if r < 0 {
                if errno == EINTR { continue }
                break
            }
            if r == 0 { break }
            total += r
        }
        guard total > 0 else { return Data() }
        var slice = buf[0..<total]
        if truncated, let nl = slice.firstIndex(of: 0x0A) {
            slice = slice[slice.index(after: nl)...]
        }
        return Data(slice)
    }
}

final class HelperDaemon: HelperControlHandler, @unchecked Sendable {
    private let attribution = ProcessAttributionService()
    private let gateway = GatewayController()
    private let lanDNS = LANDnsForwarder()
    private let discovery = LANDeviceDiscoveryService()
    private lazy var dhcp = DHCPServer(discovery: discovery)
    private let socksProxy = SystemSocksProxyController()
    private let webProxy = SystemWebProxyController()
    private let watchdog = GatewayWatchdog()
    private var httpServer: LocalHTTPServer?
    private var xpcServer: XPCServer?
    private let sigQueue = DispatchQueue(label: "com.alick.flame.helper.signals")
    private var signalSources: [DispatchSourceSignal] = []
    private let shutdownLock = NSLock()
    private var hasShutDown = false
    private let selfBinaryHash: String? = {
        guard let path = Bundle.main.executablePath ?? ProcessInfo.processInfo.arguments.first,
              let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) else {
            return nil
        }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }()

    func start() {
        signal(SIGPIPE, SIG_IGN)
        HelperLog.log(.notice, "helper", "starting FlameHelper version=\(FlameHelperConstants.helperBuildVersion) pid=\(getpid())")
        attribution.start()
        discovery.start()

        gateway.onNetworkChanged = { [weak self] activeNet in
            guard let self else { return }
            if let activeNet {
                HelperLog.log(.info, "gateway", "network changed iface=\(activeNet.interfaceName) ip=\(activeNet.lanIP) cidr=\(activeNet.subnetCIDR)")
            } else {
                HelperLog.log(.info, "gateway", "network cleared")
            }
            self.syncDNSWithGateway(activeNet: activeNet)
            self.dhcp.refreshForNetworkChange(gatewayNet: activeNet)
        }

        watchdog.onStateChanged = { [weak self] wdState in
            guard let self else { return }
            let iface = self.gateway.currentActiveNetwork()?.interfaceName
            let upstreams = GatewayController.readPhysicalUpstreamDNS(forInterface: iface)
            HelperLog.log(
                wdState.shouldDegrade ? .warning : .notice,
                "watchdog",
                "degraded=\(wdState.shouldDegrade) neHealthy=\(wdState.neHealthy) sleeping=\(wdState.systemSleeping) upstreams=\(upstreams.joined(separator: ","))"
            )
            self.lanDNS.setDegraded(wdState.shouldDegrade, directUpstreams: upstreams)
            self.dhcp.setPaused(wdState.shouldDegrade)
            self.socksProxy.setDegraded(wdState.shouldDegrade)
            self.webProxy.setDegraded(wdState.shouldDegrade)
            if wdState.neHealthy && !wdState.systemSleeping {
                // NE 重启会新建 utun* 接口，延迟 400ms 刷新 pktap 句柄以确保新接口被内核 tap 覆盖
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(400)) { [weak self] in
                    self?.attribution.restartPktapMonitor(reason: "ne_healthy")
                }
            }
        }
        watchdog.start()

        let http = LocalHTTPServer(handlers: .init(
            mappingJSON: { [weak self] in
                self?.attribution.mappingJSON() ?? Data("{}".utf8)
            },
            mappingJSONForPort: { [weak self] port, proto in
                self?.attribution.portJSON(port: port, proto: PortAttributionProto(queryValue: proto)) ?? Data("{}".utf8)
            },
            statusJSON: { [weak self] in
                self?.buildStatusJSON() ?? Data("{}".utf8)
            },
            gatewayStatusJSON: { [weak self] in
                self?.buildGatewayStatusJSON() ?? Data("{}".utf8)
            },
            dhcpLeasesJSON: { [weak self] in
                self?.buildDHCPLeasesJSON() ?? Data("{}".utf8)
            },
            logsData: {
                HelperLog.readCombinedLogs()
            }
        ))
        guard http.start() else {
            HelperLog.log(.error, "helper", "failed to start HTTP server on 127.0.0.1:\(FlameHelperConstants.httpPort)")
            HelperLog.flush()
            exit(1)
        }
        self.httpServer = http
        HelperLog.log(.info, "http", "listening on 127.0.0.1:\(FlameHelperConstants.httpPort)")

        let xpc = XPCServer(handler: self)
        xpc.start()
        self.xpcServer = xpc
        HelperLog.log(.info, "xpc", "mach service started: \(FlameHelperConstants.machServiceName)")

        restorePersistedServicesAsync()
    }

    /// 在 nonisolated 类方法内注册信号处理器，避免 Swift 6 顶层代码的隐式 @MainActor 隔离
    /// 导致后台 `sigQueue` 收到 SIGTERM/SIGINT 时触发 `_swift_task_checkIsolatedSwift` (SIGTRAP)。
    func installSignalHandlers() {
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        var sources: [DispatchSourceSignal] = []
        for sig in [SIGTERM, SIGINT] {
            let source = DispatchSource.makeSignalSource(signal: sig, queue: sigQueue)
            source.setEventHandler { [weak self] in
                self?.shutdown()
                exit(0)
            }
            source.resume()
            sources.append(source)
        }
        signalSources = sources
    }

    func shutdown() {
        shutdownLock.lock()
        if hasShutDown {
            shutdownLock.unlock()
            return
        }
        hasShutDown = true
        shutdownLock.unlock()
        HelperLog.log(.notice, "helper", "shutting down FlameHelper")
        // 严格按顺序清理：先停入口（XPC/HTTP）→ 停看门狗 → 同步落盘并停 DHCP → 停 :53 DNS → 清空 pf Anchor + 释放 pfctl token → 恢复 sysctl 原始值 → 停归属扫描
        xpcServer?.stop()
        httpServer?.stop()
        watchdog.stop()
        socksProxy.clearAll()
        webProxy.clearAll()
        dhcp.stop(syncPersist: true)
        lanDNS.stop()
        _ = gateway.stop()
        discovery.stop()
        attribution.stop()
        HelperLog.flush()
    }

    private func syncDNSWithGateway(activeNet: GatewayController.ActiveNetwork?) {
        let cfg = gateway.currentConfig()
        guard let activeNet, cfg.enabled, cfg.dnsEnabled else {
            lanDNS.stop()
            return
        }
        let wd = watchdog.currentState()
        let upstreams = GatewayController.readPhysicalUpstreamDNS(forInterface: activeNet.interfaceName)
        _ = lanDNS.start(bindIP: activeNet.lanIP, directUpstreams: upstreams, degraded: wd.shouldDegrade)
    }

    private func buildStatusJSON() -> Data {
        var features = ["attribution", "gateway", "dhcp", "socks-proxy", "web-proxy"]
        if attribution.isPktapActive {
            features.append("pktap")
        }
        let payload = HelperStatusPayload(
            version: FlameHelperConstants.helperBuildVersion,
            pid: getpid(),
            features: features,
            gatewayRunning: gateway.isGatewayActive,
            dhcpRunning: dhcp.running,
            binaryHash: selfBinaryHash
        )
        return (try? JSONEncoder().encode(payload)) ?? Data("{}".utf8)
    }

    private func buildGatewayStatusJSON() -> Data {
        let wd = watchdog.currentState()
        let payload = gateway.statusPayload(
            dnsActive: lanDNS.isRunning,
            neHealthy: wd.neHealthy,
            degradedToDirect: lanDNS.isDegraded
        )
        return (try? JSONEncoder().encode(payload)) ?? Data("{}".utf8)
    }

    private func buildDHCPLeasesJSON() -> Data {
        let payload = dhcp.leasesPayload()
        return (try? JSONEncoder().encode(payload)) ?? Data("{}".utf8)
    }

    private let configLock = NSLock()
    private static let runtimeConfigPath = "/Library/Application Support/Flame/gateway-config.json"

    private struct PersistedRuntimeConfig: Codable, Equatable {
        var gateway: GatewayConfigPayload?
        var dhcp: DHCPConfigPayload?
    }

    private func loadPersistedRuntimeConfig() -> PersistedRuntimeConfig {
        let url = URL(fileURLWithPath: Self.runtimeConfigPath)
        guard let data = try? Data(contentsOf: url),
              let cfg = try? JSONDecoder().decode(PersistedRuntimeConfig.self, from: data) else {
            return PersistedRuntimeConfig()
        }
        return cfg
    }

    private func mutatePersistedRuntimeConfig(_ mutate: (inout PersistedRuntimeConfig) -> Void) {
        configLock.lock()
        defer { configLock.unlock() }
        var state = loadPersistedRuntimeConfig()
        mutate(&state)
        let url = URL(fileURLWithPath: Self.runtimeConfigPath)
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(state) {
            try? data.write(to: url, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: Self.runtimeConfigPath)
        }
    }

    private func restorePersistedServicesAsync() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            self.configLock.lock()
            let saved = self.loadPersistedRuntimeConfig()
            self.configLock.unlock()

            if let gwCfg = saved.gateway, gwCfg.enabled {
                let (ok, err) = self.gateway.applyConfig(gwCfg)
                if ok {
                    HelperLog.log(.info, "gateway", "restored persisted gateway config iface=\(gwCfg.interfaceName)")
                    self.syncDNSWithGateway(activeNet: self.gateway.currentActiveNetwork())
                } else {
                    HelperLog.log(.error, "helper", "restore gateway failed: \(err ?? "unknown")")
                }
            }
            if let dhcpCfg = saved.dhcp, dhcpCfg.enabled, self.gateway.isGatewayActive {
                let (ok, err) = self.dhcp.applyConfig(dhcpCfg, gatewayNet: self.gateway.currentActiveNetwork())
                if ok {
                    HelperLog.log(.info, "dhcp", "restored persisted DHCP config mode=\(dhcpCfg.mode.rawValue)")
                } else {
                    HelperLog.log(.error, "helper", "restore DHCP failed: \(err ?? "unknown")")
                }
            }
        }
    }

    // MARK: - HelperControlHandler

    func wakeUp() -> (Bool, String?) {
        (true, nil)
    }

    func shutdownDaemon() -> (Bool, String?) {
        // 先返回 XPC 应答，再异步有序清理（保留持久化开关配置）并以 exit(0) 正常退出，
        // 配合 plist 中 KeepAlive.SuccessfulExit = false，launchd 不会自动重启它。
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.1) { [weak self] in
            self?.shutdown()
            exit(0)
        }
        return (true, nil)
    }

    func restartDaemon() -> (Bool, String?) {
        // 先返回 XPC 应答，再异步有序清理并以非零退出码退出（EX_TEMPFAIL = 75），
        // 配合 plist 中 KeepAlive.SuccessfulExit = false，launchd 会立刻拉起新进程。
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.1) { [weak self] in
            self?.shutdown()
            exit(75)
        }
        return (true, nil)
    }

    func uninstallDaemon() -> (Bool, String?) {
        // 先返回 XPC 应答，再清理网络规则、删除 LaunchDaemon plist 与二进制，并调用 launchctl bootout 自卸载。
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.1) { [weak self] in
            self?.shutdown()
            let fm = FileManager.default
            let plistPath = "/Library/LaunchDaemons/\(FlameHelperConstants.launchDaemonLabel).plist"
            let binPath = "/Library/Application Support/Flame/FlameHelper"
            try? fm.removeItem(atPath: plistPath)
            try? fm.removeItem(atPath: binPath)
            try? fm.removeItem(atPath: Self.runtimeConfigPath)

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            proc.arguments = ["bootout", "system/\(FlameHelperConstants.launchDaemonLabel)"]
            try? proc.run()
            exit(0)
        }
        return (true, nil)
    }

    func applyGatewayConfig(_ configData: Data) -> (Bool, String?) {
        guard let cfg = try? JSONDecoder().decode(GatewayConfigPayload.self, from: configData) else {
            return (false, "网关配置格式无效")
        }
        if !cfg.enabled {
            return stopGateway()
        }
        let (ok, err) = gateway.applyConfig(cfg)
        if ok {
            syncDNSWithGateway(activeNet: gateway.currentActiveNetwork())
            mutatePersistedRuntimeConfig { $0.gateway = cfg }
        } else {
            lanDNS.stop()
        }
        return (ok, err)
    }

    func stopGateway() -> (Bool, String?) {
        dhcp.stop(syncPersist: true)
        lanDNS.stop()
        let res = gateway.stop()
        mutatePersistedRuntimeConfig {
            if var gw = $0.gateway { gw.enabled = false; $0.gateway = gw }
            if var d = $0.dhcp { d.enabled = false; $0.dhcp = d }
        }
        return res
    }

    func applyDHCPConfig(_ configData: Data) -> (Bool, String?) {
        guard let cfg = try? JSONDecoder().decode(DHCPConfigPayload.self, from: configData) else {
            return (false, "DHCP 配置格式无效")
        }
        let res = dhcp.applyConfig(cfg, gatewayNet: gateway.currentActiveNetwork())
        if res.0 {
            mutatePersistedRuntimeConfig { $0.dhcp = cfg }
        }
        return res
    }

    func stopDHCP() -> (Bool, String?) {
        dhcp.stop(syncPersist: true)
        mutatePersistedRuntimeConfig {
            if var d = $0.dhcp { d.enabled = false; $0.dhcp = d }
        }
        return (true, nil)
    }

    func setDevicePolicy(mac: String, allowed: Bool, staticIP: String?) -> (Bool, String?) {
        dhcp.setDevicePolicy(mac: mac, allowed: allowed, staticIP: staticIP)
    }

    func rescanDevices() -> (Bool, String?) {
        dhcp.triggerRescan(gatewayNet: gateway.currentActiveNetwork())
        return (true, nil)
    }

    func setSystemSocksProxy(enabled: Bool, host: String, port: Int) -> (Bool, String?) {
        socksProxy.setProxy(enabled: enabled, host: host, port: port)
    }

    func setSystemWebProxy(enabled: Bool, host: String, port: Int, bypassDomains: [String]) -> (Bool, String?) {
        webProxy.setProxy(enabled: enabled, host: host, port: port, bypassDomains: bypassDomains)
    }
}

/// 通过 `/usr/sbin/networksetup` 管理系统级 SOCKS 代理（绕过 Apple `NEProxySettings` 无 SOCKS 字段的限制）。
/// 当 NE 看门狗检测到隧道异常/休眠或守护进程退出时自动关闭，避免残留无效系统代理。
final class SystemSocksProxyController: @unchecked Sendable {
    private let lock = NSLock()
    private var desiredEnabled = false
    private var desiredHost = "127.0.0.1"
    private var desiredPort = 0
    private var isApplied = false
    private var isDegraded = false
    private var appliedServices: [String] = []

    func setProxy(enabled: Bool, host: String, port: Int) -> (Bool, String?) {
        lock.lock()
        defer { lock.unlock() }
        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if enabled {
            guard !cleanHost.isEmpty, (1...65535).contains(port) else {
                return (false, "无效的 SOCKS 代理地址或端口")
            }
            desiredEnabled = true
            desiredHost = cleanHost
            desiredPort = port
            if isDegraded {
                return (true, nil)
            }
            return applyLocked(host: cleanHost, port: port)
        } else {
            desiredEnabled = false
            clearLocked()
            return (true, nil)
        }
    }

    func setDegraded(_ degraded: Bool) {
        lock.lock()
        defer { lock.unlock() }
        guard degraded != isDegraded else { return }
        isDegraded = degraded
        if degraded {
            if isApplied {
                clearLocked()
            }
        } else if desiredEnabled, !isApplied, (1...65535).contains(desiredPort) {
            _ = applyLocked(host: desiredHost, port: desiredPort)
        }
    }

    func clearAll() {
        lock.lock()
        defer { lock.unlock() }
        desiredEnabled = false
        if isApplied || !appliedServices.isEmpty {
            clearLocked()
        }
    }

    private func applyLocked(host: String, port: Int) -> (Bool, String?) {
        let services = activeNetworkServices()
        guard !services.isEmpty else {
            return (false, "未找到可用的网络服务接口")
        }
        var succeeded: [String] = []
        for svc in services {
            if runNetworkSetup(["-setsocksfirewallproxy", svc, host, "\(port)"]) == 0,
               runNetworkSetup(["-setsocksfirewallproxystate", svc, "on"]) == 0 {
                succeeded.append(svc)
            }
        }
        if succeeded.isEmpty {
            return (false, "设置系统 SOCKS 代理失败")
        }
        appliedServices = succeeded
        isApplied = true
        return (true, nil)
    }

    private func clearLocked() {
        let targets = appliedServices.isEmpty ? activeNetworkServices() : appliedServices
        for svc in targets {
            _ = runNetworkSetup(["-setsocksfirewallproxystate", svc, "off"])
        }
        appliedServices = []
        isApplied = false
    }

    private func activeNetworkServices() -> [String] {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        proc.arguments = ["-listallnetworkservices"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            return []
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else { return [] }
        let lines = text.components(separatedBy: .newlines)
        var result: [String] = []
        for (idx, raw) in lines.enumerated() {
            if idx == 0 && raw.contains("*") { continue }
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("*") { continue }
            result.append(line)
        }
        return result
    }

    @discardableResult
    private func runNetworkSetup(_ args: [String]) -> Int32 {
        Self.execNetworkSetup(args)
    }

    static func listActiveNetworkServices() -> [String] {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        proc.arguments = ["-listallnetworkservices"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            return []
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else { return [] }
        let lines = text.components(separatedBy: .newlines)
        var result: [String] = []
        for (idx, raw) in lines.enumerated() {
            if idx == 0 && raw.contains("*") { continue }
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("*") { continue }
            result.append(line)
        }
        return result
    }

    @discardableResult
    static func execNetworkSetup(_ args: [String]) -> Int32 {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        proc.arguments = args
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus
        } catch {
            return -1
        }
    }
}

/// 通过 `/usr/sbin/networksetup` 直接管理系统级 HTTP/HTTPS 代理，与 NE 隧道解耦。
/// 在「全局接管」与「系统代理优先」之间切换时不再需要重启 NE 隧道；
/// 当 NE 看门狗检测到隧道异常/休眠或守护进程退出时自动关闭，避免残留无效系统代理。
final class SystemWebProxyController: @unchecked Sendable {
    private let lock = NSLock()
    private var desiredEnabled = false
    private var desiredHost = "127.0.0.1"
    private var desiredPort = 0
    private var desiredBypass: [String] = []
    private var isApplied = false
    private var isDegraded = false
    private var appliedServices: [String] = []

    func setProxy(enabled: Bool, host: String, port: Int, bypassDomains: [String]) -> (Bool, String?) {
        lock.lock()
        defer { lock.unlock() }
        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if enabled {
            guard !cleanHost.isEmpty, (1...65535).contains(port) else {
                return (false, "无效的 HTTP/HTTPS 代理地址或端口")
            }
            desiredEnabled = true
            desiredHost = cleanHost
            desiredPort = port
            desiredBypass = bypassDomains
            if isDegraded {
                return (true, nil)
            }
            return applyLocked(host: cleanHost, port: port, bypassDomains: bypassDomains)
        } else {
            desiredEnabled = false
            clearLocked()
            return (true, nil)
        }
    }

    func setDegraded(_ degraded: Bool) {
        lock.lock()
        defer { lock.unlock() }
        guard degraded != isDegraded else { return }
        isDegraded = degraded
        if degraded {
            if isApplied {
                clearLocked()
            }
        } else if desiredEnabled, !isApplied, (1...65535).contains(desiredPort) {
            _ = applyLocked(host: desiredHost, port: desiredPort, bypassDomains: desiredBypass)
        }
    }

    func clearAll() {
        lock.lock()
        defer { lock.unlock() }
        desiredEnabled = false
        if isApplied || !appliedServices.isEmpty {
            clearLocked()
        }
    }

    private func applyLocked(host: String, port: Int, bypassDomains: [String]) -> (Bool, String?) {
        let services = SystemSocksProxyController.listActiveNetworkServices()
        guard !services.isEmpty else {
            return (false, "未找到可用的网络服务接口")
        }
        var succeeded: [String] = []
        let cleanBypass = bypassDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        for svc in services {
            let webOK = SystemSocksProxyController.execNetworkSetup(["-setwebproxy", svc, host, "\(port)"]) == 0
                && SystemSocksProxyController.execNetworkSetup(["-setwebproxystate", svc, "on"]) == 0
            let secOK = SystemSocksProxyController.execNetworkSetup(["-setsecurewebproxy", svc, host, "\(port)"]) == 0
                && SystemSocksProxyController.execNetworkSetup(["-setsecurewebproxystate", svc, "on"]) == 0
            if webOK && secOK {
                if !cleanBypass.isEmpty {
                    _ = SystemSocksProxyController.execNetworkSetup(["-setproxybypassdomains", svc] + cleanBypass)
                }
                succeeded.append(svc)
            }
        }
        if succeeded.isEmpty {
            return (false, "设置系统 HTTP/HTTPS 代理失败")
        }
        appliedServices = succeeded
        isApplied = true
        return (true, nil)
    }

    private func clearLocked() {
        let targets = appliedServices.isEmpty
            ? SystemSocksProxyController.listActiveNetworkServices()
            : appliedServices
        for svc in targets {
            _ = SystemSocksProxyController.execNetworkSetup(["-setwebproxystate", svc, "off"])
            _ = SystemSocksProxyController.execNetworkSetup(["-setsecurewebproxystate", svc, "off"])
        }
        appliedServices = []
        isApplied = false
    }
}

let daemon = HelperDaemon()
daemon.start()
daemon.installSignalHandlers()

dispatchMain()
