import Foundation
import FlameShared
import AppKit
import NetworkExtension
import Combine

// MARK: - 配置模型

/// Tailscale 节点配置。
///
/// `authKey` 留空时走交互式登录：扩展启动后通过 `status` 消息返回 `authURL`，
/// 用户在浏览器完成 SSO 后节点自动上线。填入 `tskey-...` 则为预授权（无人值守）登录。
/// `controlURL` 可指向自建 Headscale，默认使用 Tailscale 官方控制面。
struct TSConfig: Codable, Equatable, Identifiable {
    var id = UUID()
    var name = ""
    var controlURL = "https://controlplane.tailscale.com"
    var authKey = ""
    var hostname = ""
    /// 隧道捕获的网段（Tailscale 默认 CGNAT 段，与 SDP 的 10.240.0.0/12、WG 的 10.0.0.0/24 不冲突）
    var routes = "100.64.0.0/10"
    var acceptDNS = true
    var mtu = "1280"
    /// 这条配置归属的节点 id。空表示未绑定（旧数据），按 kind 处理。
    var nodeID = ""

    init() {}

    enum CodingKeys: String, CodingKey {
        case id, name, controlURL, authKey, hostname, routes, acceptDNS, mtu, nodeID
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        controlURL = try c.decodeIfPresent(String.self, forKey: .controlURL) ?? "https://controlplane.tailscale.com"
        authKey = try c.decodeIfPresent(String.self, forKey: .authKey) ?? ""
        hostname = try c.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        routes = try c.decodeIfPresent(String.self, forKey: .routes) ?? "100.64.0.0/10"
        acceptDNS = try c.decodeIfPresent(Bool.self, forKey: .acceptDNS) ?? true
        mtu = try c.decodeIfPresent(String.self, forKey: .mtu) ?? "1280"
        nodeID = try c.decodeIfPresent(String.self, forKey: .nodeID) ?? ""
    }

    var displayName: String {
        if !name.isEmpty { return name }
        if !hostname.isEmpty { return hostname }
        if let host = URL(string: controlURL)?.host { return host }
        return "未命名配置"
    }

    var valid: Bool {
        guard let host = URL(string: controlURL)?.host, !host.isEmpty else { return false }
        return true
    }

    var loginMode: String { authKey.isEmpty ? "交互式登录" : "Auth Key" }
}

struct TSStore: Codable {
    var configs: [TSConfig] = []
    var activeID: UUID?
}

/// 扩展上报的一个对端节点
struct TSPeer: Decodable, Equatable, Identifiable {
    var id: String { ip.isEmpty ? name : ip }
    var name = ""
    var ip = ""
    var online = false
    var direct = false
    var os = ""
    var relay = ""
    /// 这个对端可以作为出口节点被选用。官方客户端的「Exit Nodes」菜单
    /// 就是按这个标志筛可选项的。
    var exitNodeOption = false
    /// 握手协议标识（如 "wg-v1-ts-pqh-v1" / "wg-v1"）。
    var wgProtocol = ""
    /// 是否正在使用 ML-KEM-768 混合后量子握手会话。
    var hybridPQ = false

    init() {}

    enum CodingKeys: String, CodingKey {
        case name, ip, online, direct, os, relay, exitNodeOption
        case wgProtocol = "protocol"
        case hybridPQ
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        ip = try c.decodeIfPresent(String.self, forKey: .ip) ?? ""
        online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? false
        direct = try c.decodeIfPresent(Bool.self, forKey: .direct) ?? false
        os = try c.decodeIfPresent(String.self, forKey: .os) ?? ""
        relay = try c.decodeIfPresent(String.self, forKey: .relay) ?? ""
        exitNodeOption = try c.decodeIfPresent(Bool.self, forKey: .exitNodeOption) ?? false
        wgProtocol = try c.decodeIfPresent(String.self, forKey: .wgProtocol) ?? ""
        hybridPQ = try c.decodeIfPresent(Bool.self, forKey: .hybridPQ) ?? false
    }
}

/// 合并后的系统扩展通过 `status` 消息返回的运行时快照（JSON）
struct TSRuntimeStatus: Decodable {
    var backendState = ""
    var selfIPs: [String] = []
    var authURL = ""
    var tailnet = ""
    var peers: [TSPeer] = []
    var rxBytes: Int64 = 0
    var txBytes: Int64 = 0

    init() {}

    enum CodingKeys: String, CodingKey {
        case backendState, selfIPs, authURL, tailnet, peers, rxBytes, txBytes
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        backendState = try c.decodeIfPresent(String.self, forKey: .backendState) ?? ""
        selfIPs = try c.decodeIfPresent([String].self, forKey: .selfIPs) ?? []
        authURL = try c.decodeIfPresent(String.self, forKey: .authURL) ?? ""
        tailnet = try c.decodeIfPresent(String.self, forKey: .tailnet) ?? ""
        peers = try c.decodeIfPresent([TSPeer].self, forKey: .peers) ?? []
        rxBytes = try c.decodeIfPresent(Int64.self, forKey: .rxBytes) ?? 0
        txBytes = try c.decodeIfPresent(Int64.self, forKey: .txBytes) ?? 0
    }
}

/// Tailscale 系统扩展管理（Packet Tunnel），支持多配置
/// `@unchecked Sendable`：NE 的 @Sendable 回调需要捕获 self；状态仅在主队列读写。
final class TSManager: NSObject, ObservableObject, @unchecked Sendable {
    static let extensionID = MergedTunnel.extensionID
    static var configPath: String { SharedStore.tsConfigPath }
    static var logPath: String { SharedStore.tsLogPath }

    @Published var statusText = "未启用"
    @Published var error = ""
    @Published var configs: [TSConfig] = []
    @Published var activeID: UUID?
    @Published var logs: [String] = []

    @Published var backendState = ""
    @Published var selfIPs: [String] = []
    @Published var tailnet = ""
    @Published var loginURL = ""
    @Published var peers: [TSPeer] = []
    @Published var trafficText = ""
    /// App 不在 /Applications 时置位：系统扩展无法激活，UI 需要给出「搬到应用程序」入口
    @Published var needsRelocation = false

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?
    private var refreshScheduled = false
    private var logFileBytes = -1
    private var pollTimer: Timer?
    private var lastConnected = false
    private var lastRuntimeLine = ""
    /// 上一次记录的在线节点 IP，用于只在集合变化时打日志
    private var lastOnlinePeerIPs: [String] = []
    /// 用户主动发起交互式登录时置位：authURL 一到就自动拉起浏览器（只拉一次）
    private var autoOpenLogin = false
    /// 扩展里 TS 引擎的名字（节点名）。广播命令时 WireGuard 会无视命令
    /// 直接回自己的状态，App 会拿到 WG 的 JSON、误判 TS 没运行；知道名字
    /// 之后就点对点发命令。
    private var tsEngineName = ""
    /// 是否已经从系统读到过 NE 状态。App 刚启动时 manager 还是 nil，
    /// 分不清「没有 VPN 配置」和「状态还没载入」。
    private var managerLoaded = false
    /// 等 NE 状态稳定时的重试计数
    private var loginWaitAttempts = 0
    /// 用户在隧道未启动时点击了「立即启动」，连上后自动续接登录流程
    private var pendingLoginAfterConnect = false
    /// 从 ProxyEditSheet 传入的临时表单配置（未写旧版 tailscale.json 时使用）
    private var pendingLoginConfig: TSConfig?

    /// 本地是否已经有 Tailscale 身份。
    ///
    /// 不能只看 `tailscaled.state` 是否非空：tsnet 一启动就会写入
    /// `_machinekey`，授权尚未完成时文件也已经有内容。按文件大小判断会让
    /// 界面显示「已登录」、只给退出按钮，用户永远点不到登录。完成授权后
    /// 才会出现 `_current-profile`，那才是真正的身份标记。
    var loggedIn: Bool {
        if backendState == "Running" { return true }
        if !selfIPs.isEmpty || !tailnet.isEmpty { return true }
        guard let dir = Self.tsnetStateDir else { return false }
        let path = (dir as NSString).appendingPathComponent("tailscaled.state")
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return false }
        return obj["_current-profile"] != nil
    }

    /// App 与扩展共用的 tsnet 状态目录（App Group 容器下 `tsnet/`）。
    /// NE 侧 `TSBridgeRuntime.stateDir()` 用的是同一位置，登录态因此可以直接复用。
    static var tsnetStateDir: String? {
        guard let container = SharedStore.directory else { return nil }
        let dir = container.appendingPathComponent("tsnet", isDirectory: true)
        do {
            try FileManager.default.createDirectory(
                at: dir, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
            return dir.path
        } catch {
            return nil
        }
    }

    override init() {
        super.init()
        loadStore()
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            guard let self = self,
                  let conn = note.object as? NEVPNConnection,
                  conn === self.manager?.connection else { return }
            self.scheduleRefresh()
        }
    }

    deinit {
        if let o = observer { NotificationCenter.default.removeObserver(o) }
        stopPolling()
    }

    var activeConfig: TSConfig? {
        configs.first { $0.id == activeID } ?? configs.first
    }

    /// 优先展示 Tailscale IPv4（100.x.y.z）
    var selfIP: String {
        selfIPs.first(where: { !$0.contains(":") }) ?? selfIPs.first ?? "-"
    }

    var needsLogin: Bool { !loginURL.isEmpty }

    /// 系统扩展只能由「位于 /Applications 的 App」激活，这是 macOS 的硬性要求。
    /// 直接跑 dist/ 或任意目录下的 .app 都会得到
    /// "App containing System Extension to be activated must be in /Applications folder"。
    static var isInApplicationsFolder: Bool {
        Bundle.main.bundleURL.resolvingSymlinksInPath().path.hasPrefix("/Applications/")
    }

    static var currentLocationHint: String {
        Bundle.main.bundleURL.deletingLastPathComponent().path
    }

    // MARK: - 日志

    private func log(_ msg: String) {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        let line = "\(f.string(from: Date())) \(msg)"
        logs.append(line)
        if logs.count > 300 { logs.removeFirst(logs.count - 300) }
        if let data = (line + "\n").data(using: .utf8) {
            let fm = FileManager.default
            if logFileBytes < 0 {
                logFileBytes = (try? fm.attributesOfItem(atPath: Self.logPath))?[.size] as? Int ?? 0
            }
            let limit = 2 * 1024 * 1024
            if logFileBytes > limit {
                let backup = Self.logPath + ".1"
                try? fm.removeItem(atPath: backup)
                if logFileBytes > limit * 2 {
                    try? fm.removeItem(atPath: Self.logPath)
                } else {
                    try? fm.moveItem(atPath: Self.logPath, toPath: backup)
                }
                logFileBytes = 0
            }
            if let h = FileHandle(forWritingAtPath: Self.logPath) {
                h.seekToEndOfFile(); h.write(data); h.closeFile()
            } else {
                try? data.write(to: URL(fileURLWithPath: Self.logPath))
            }
            logFileBytes += data.count
        }
    }

    // MARK: - 配置存储

    func loadStore() {
        // 没有这个文件是正常状态（从未手动添加过该类型的配置），不是错误。
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: Self.configPath)) else {
            return
        }
        let dec = JSONDecoder()
        if let store = try? dec.decode(TSStore.self, from: data) {
            configs = store.configs
            activeID = store.activeID
            log("已加载 \(configs.count) 条配置")
        } else if let old = try? dec.decode(TSConfig.self, from: data) {
            // 兼容旧的单配置格式
            configs = [old]
            activeID = old.id
            persist()
        }
        if activeConfig == nil { activeID = configs.first?.id }
    }

    private func persist() {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted]
        let store = TSStore(configs: configs, activeID: activeID)
        try? enc.encode(store).write(to: URL(fileURLWithPath: Self.configPath), options: .atomic)
    }

    func select(_ id: UUID) {
        log("选择配置: \(configs.first(where: { $0.id == id })?.displayName ?? "-")")
        activeID = id
        persist()
    }

    func upsert(_ cfg: TSConfig) {
        log("保存配置: \(cfg.displayName) control=\(cfg.controlURL) \(cfg.loginMode)")
        var c = cfg
        if c.name.isEmpty { c.name = c.displayName }
        if let idx = configs.firstIndex(where: { $0.id == c.id }) {
            configs[idx] = c
        } else {
            configs.append(c)
        }
        activeID = c.id
        persist()
    }

    func removeActive() {
        guard let id = activeID else { return }
        remove(id)
    }

    /// 按 id 删除配置。
    /// 删掉的正是当前在用的那条时，要把它的配置从隧道里摘掉并下发，
    /// 否则扩展还在用一份已经从界面消失的配置。
    func remove(_ id: UUID) {
        guard let doomed = configs.first(where: { $0.id == id }) else { return }
        log("删除配置: \(doomed.displayName)")
        let wasActive = (activeID == id)
        configs.removeAll { $0.id == id }
        // 配置即节点：删配置时把档案里对应的节点一起摘掉
        MergedTunnel.shared.removeNodeConfig(doomed.displayName)
        if wasActive {
            activeID = configs.first?.id
            persist()
            if let c = activeConfig, c.valid {
                configureAndStart()
            } else {
                MergedVPN.shared.applyConfigLive()
                statusText = "未启用"
                clearRuntime()
            }
        } else {
            persist()
        }
    }

    // MARK: - 连接

    /// 把自身拷进 /Applications 再重启——系统扩展激活的前置条件
    func relocateToApplications() {
        let src = Bundle.main.bundleURL.resolvingSymlinksInPath()
        let dst = URL(fileURLWithPath: "/Applications").appendingPathComponent(src.lastPathComponent)
        guard src.standardizedFileURL.path != dst.standardizedFileURL.path else {
            needsRelocation = false
            return
        }
        statusText = "正在安装到「应用程序」…"
        log("拷贝 \(src.path) → \(dst.path)")
        nonisolated(unsafe) let srcURL = src
        nonisolated(unsafe) let dstURL = dst
        DispatchQueue.global(qos: .userInitiated).async {
            let ditto = Process()
            ditto.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
            ditto.arguments = [srcURL.path, dstURL.path]
            var ok = false
            do {
                try ditto.run()
                ditto.waitUntilExit()
                ok = ditto.terminationStatus == 0
            } catch {
                ok = false
            }
            DispatchQueue.main.async {
                guard ok else {
                    self.statusText = "安装失败"
                    self.error = "无法写入 /Applications，请手动把 SDP.app 拖进「应用程序」文件夹"
                    return
                }
                self.log("已安装到 /Applications，正在重启…")
                let open = Process()
                open.executableURL = URL(fileURLWithPath: "/usr/bin/open")
                open.arguments = [dstURL.path]
                try? open.run()
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
                    NSApp.terminate(nil)
                }
            }
        }
    }

    /// 打开扩展返回的交互式登录链接（SSO）
    func openLoginPage() {
        guard let url = URL(string: loginURL),
              let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            error = "当前没有可用的登录链接"
            return
        }
        log("打开登录链接")
        NSWorkspace.shared.open(url)
    }

    /// 登录后改设备名：通过扩展的 `prefs` 命令走 EditPrefs，即时生效。
    ///
    /// 设备名是注册到控制面的节点属性，但 tailscaled 支持运行期改
    /// （`ipn.MaskedPrefs.HostnameSet`），官方客户端改设备名也不用重新登录。
    /// 只有引擎没跑起来时才做不到——那种情况下次登录会用新名字。
    func applyHostnameLive(_ hostname: String) {
        let trimmed = hostname.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return }
        let targetName = !tsEngineName.isEmpty
            ? tsEngineName
            : (MergedTunnel.shared.proxyNames(ofType: "tailscale").first ?? "")
        guard let session = manager?.connection as? NETunnelProviderSession,
              manager?.connection.status == .connected,
              !targetName.isEmpty,
              let jsonData = try? JSONSerialization.data(withJSONObject: ["hostname": trimmed]),
              let payload = String(data: jsonData, encoding: .utf8) else { return }
        let cmd = MergedTunnel.command(targetName, "prefs \(payload)")
        try? session.sendProviderMessage(cmd) { [weak self] data in
            guard let reply = data.flatMap({ String(data: $0, encoding: .utf8) }) else { return }
            DispatchQueue.main.async {
                if reply.hasPrefix("error:") {
                    self?.log("运行期改设备名失败: \(reply)")
                } else {
                    self?.log("设备名已更新为「\(trimmed)」")
                }
            }
        }
    }

    /// 退出当前 tailnet 登录态：通知扩展（如果在跑），并清掉本地身份文件。
    /// 按钮显示「登录授权」还是「退出登录」只看本地有没有身份，所以这里
    /// 必须真的把 `tailscaled.state` 清掉，不能只依赖运行时状态回传。
    func logout() {
        if let session = manager?.connection as? NETunnelProviderSession,
           manager?.connection.status == .connected {
            log("请求退出登录")
            let cmd = tsEngineName.isEmpty
                ? MergedTunnel.broadcast("logout")
                : MergedTunnel.command(tsEngineName, "logout")
            try? session.sendProviderMessage(cmd) { _ in }
            // 只清身份，**不停引擎**。
            //
            // 停掉引擎后重新登录没有重建路径：`writeNodeConfig` 只更新配置，
            // 不会把已经 stop 的引擎再拉起来，登录会卡在「引擎没运行」。
            // 登出后 tsnet 的 backendState 会变成 NeedsLogin，`loggedIn`
            // 自然为 false，不需要靠停进程来让界面回到未登录态。
            // （登出看起来没生效的真正原因是没有停轮询，已在上面处理。）
        }
        if let dir = Self.tsnetStateDir {
            let state = (dir as NSString).appendingPathComponent("tailscaled.state")
            try? FileManager.default.removeItem(atPath: state)
        }
        // 先把轮询停掉再清状态。
        //
        // 不停的话，下一次 `handleRuntime` 会把扩展仍在跑的 `backendState`
        // 原样写回来，`loggedIn` 又变 true、按钮回到「退出登录」——用户以为
        // 第一次没生效，再点一次才真的登出。这是「要点两次」的另一处来源。
        stopPolling()
        backendState = ""
        loginURL = ""
        selfIPs = []
        tailnet = ""
        peers = []
        statusText = "未启用"
        log("已清除本地 Tailscale 身份")
    }

    /// 一键登录：统一由运行中的 NE 扩展里的 Tailscale 引擎发起交互式 SSO。
    /// 主 App 不再静态链接 `Tsbridge`：
    /// - 隧道未启动时弹窗提示先启动（与 Surge 一致；如使用 Auth Key 则直接保存配置即可，无需先启动）。
    /// - 隧道已连接时，通过 NE 扩展里的 TS 引擎生成 authURL 并自动打开浏览器。
    func login(configOverride: TSConfig? = nil) {
        autoOpenLogin = false
        error = ""
        if let configOverride {
            pendingLoginConfig = configOverride
        }
        // ① 已经拿到授权链接：直接开浏览器。
        //
        // 但**不能**在这里丢掉 `pendingLoginConfig`：用户可能刚改了设备名
        // 就点了登录，这条旧链接是按旧配置申请的。等这次登录真正走完再清
        // （见 loginThroughEngine / ensureNodeAndLoginThroughExtension）。
        if !loginURL.isEmpty, configOverride == nil {
            pendingLoginAfterConnect = false
            pendingLoginConfig = nil
            openLoginPage()
            return
        }

        // ② 状态还没载入 / 正在切换：稍等状态稳定
        let connStatus = manager?.connection.status
        if !managerLoaded
            || connStatus == .connecting || connStatus == .reasserting
            || connStatus == .disconnecting {
            guard loginWaitAttempts < 20 else {
                loginWaitAttempts = 0
                pendingLoginAfterConnect = false
                statusText = "登录失败"
                error = "等待隧道状态超时，请稍后再试"
                return
            }
            loginWaitAttempts += 1
            statusText = "正在确认隧道状态…"
            log("隧道状态未稳定（\(Self.describe(connStatus))），等待后再登录")
            refresh()
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
                self?.login()
            }
            return
        }
        loginWaitAttempts = 0

        // ③ 隧道未启动：弹窗提示先启动（也可在弹窗中一键启动）
        guard connStatus == .connected else {
            presentStartTunnelRequiredAlert()
            return
        }

        // ④ 隧道已连接：查询扩展内是否已有 TS 引擎
        probeExtensionEngines { [weak self] names in
            guard let self else { return }
            guard self.manager?.connection.status == .connected else {
                self.statusText = "登录失败"
                self.error = "隧道已断开，请重新连接后再登录"
                return
            }
            // 已经跑起来了：不必再申请链接，直接打开已有的（如果有）。
            //
            // 这里原本是静默 `return`：既不开浏览器、也不报错，界面就停在
            // 「正在申请授权链接…」上不动。用户看到的就是卡死。
            guard self.backendState != "Running" else {
                if !self.loginURL.isEmpty {
                    self.openLoginPage()
                } else {
                    self.statusText = "已登录"
                    self.error = ""
                }
                return
            }
            if let tsName = names.first {
                self.tsEngineName = tsName
                self.loginThroughEngine(tsName: tsName)
            } else {
                self.ensureNodeAndLoginThroughExtension()
            }
        }
    }

    /// 组装登录所需的 Tailscale 配置：优先表单传入 -> 旧版 activeConfig -> Profile 已有节点 -> 官方默认配置。
    private func effectiveLoginConfig() -> TSConfig {
        // 表单传进来的值优先：用户刚改的设备名/路由要能生效，不能因为
        // 之前登录过一次就被旧配置盖掉。
        if let override = pendingLoginConfig {
            return override
        }
        if let active = activeConfig, active.valid {
            return active
        }
        if let existing = ProfileStore.shared.profile.proxies.first(where: { $0.type.lowercased() == "tailscale" }) {
            var cfg = TSConfig()
            cfg.name = existing.name
            if let c = existing.fields["controlURL"] ?? existing.fields["control-url"], !c.isEmpty {
                cfg.controlURL = c
            }
            if let h = existing.fields["hostname"], !h.isEmpty { cfg.hostname = h }
            if let r = existing.fields["routes"], !r.isEmpty { cfg.routes = r }
            if let m = existing.fields["mtu"], !m.isEmpty { cfg.mtu = m }
            if cfg.valid { return cfg }
        }
        var fallback = TSConfig()
        fallback.name = "Tailscale"
        return fallback
    }

    /// 隧道未启动时弹窗提示用户先启动隧道（并提供一键启动按钮）。
    private func presentStartTunnelRequiredAlert() {
        statusText = "请先启动隧道"
        error = "请先启动隧道后再登录 Tailscale"
        log("隧道未启动，提示用户先启动后再进行 Tailscale 交互式登录")
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = "请先启动隧道"
        alert.informativeText = "交互式登录 Tailscale 需要先启动隧道扩展；如使用 Auth Key，可直接填入配置并保存，无需提前启动。"
        alert.addButton(withTitle: "立即启动")
        alert.addButton(withTitle: "取消")
        NSApp.activate(ignoringOtherApps: true)
        let response = alert.runModal()
        if response == .alertFirstButtonReturn {
            error = ""
            pendingLoginAfterConnect = true
            autoOpenLogin = true
            statusText = "正在启动隧道…"
            log("用户在提示弹窗中选择立即启动隧道，连接后将自动发起登录")
            MergedVPN.shared.setWanted(true)
            startPolling()
            refresh()
        } else {
            pendingLoginAfterConnect = false
        }
    }

    /// 隧道已连接但尚未建立 Tailscale 引擎时，补建节点并热下发给扩展后发起登录。
    private func ensureNodeAndLoginThroughExtension() {
        let cfg = effectiveLoginConfig()
        guard cfg.valid else {
            error = "请先填写合法的 Control URL"
            statusText = "登录失败"
            return
        }
        guard manager?.connection is NETunnelProviderSession else {
            presentStartTunnelRequiredAlert()
            return
        }
        error = ""
        autoOpenLogin = true
        statusText = "正在启动 Tailscale 引擎…"
        log("扩展内暂无 Tailscale 引擎，写入节点配置并热下发")
        if let nodeName = writeNodeConfig(cfg, createIfMissing: true) {
            tsEngineName = nodeName
        }
        pendingLoginConfig = nil
        MergedVPN.shared.applyConfigLive { [weak self] in
            guard let self else { return }
            self.startPolling()
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                guard let self else { return }
                if self.backendState == "Running" { self.statusText = "已登录"; return }
                guard let session = self.manager?.connection as? NETunnelProviderSession else { return }
                self.requestLogin(session)
            }
        }
    }

    /// 问扩展当前跑着哪些 TS 引擎（返回引擎名）。`tunnel-status` 里的
    /// `kind` 是引擎类型，不是用户配置——判断完全基于扩展运行时。
    private func probeExtensionEngines(completion: @escaping ([String]) -> Void) {
        // Swift 6：sendProviderMessage 的回调是 @Sendable，非 Sendable 的
        // completion 不能直接捕获。这里显式放行——回调里只做一次 JSON 解析
        // 并切回主队列，不跨线程共享可变状态。
        nonisolated(unsafe) let reply = completion
        guard let session = manager?.connection as? NETunnelProviderSession else {
            reply([])
            return
        }
        let command = Data("tunnel-status".utf8)
        do {
            try session.sendProviderMessage(command) { data in
                var names: [String] = []
                if let data,
                   let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   let engines = obj["engines"] as? [[String: Any]] {
                    for e in engines where (e["kind"] as? String) == "ts" {
                        if let name = e["name"] as? String { names.append(name) }
                    }
                }
                DispatchQueue.main.async { reply(names) }
            }
        } catch {
            log("询问扩展引擎失败: \(error.localizedDescription)")
            reply([])
        }
    }

    /// 交给扩展里的 TS 引擎登录（它已经在用 stateDir）。
    private func loginThroughEngine(tsName: String) {
        guard manager?.connection is NETunnelProviderSession else {
            presentStartTunnelRequiredAlert()
            return
        }
        tsEngineName = tsName
        autoOpenLogin = true
        let overrideConfig = pendingLoginConfig
        pendingLoginConfig = nil
        if let overrideConfig, !overrideConfig.hostname.isEmpty {
            applyHostnameLive(overrideConfig.hostname)
        }
        let needsStart = backendState.isEmpty
            || backendState == "NoState" || backendState == "Stopped"
        if needsStart, (overrideConfig?.valid ?? activeConfig?.valid) == true {
            configureAndStart()
        } else {
            MergedVPN.shared.applyConfigLive()
        }
        log("扩展里有 Tailscale 引擎「\(tsName)」，通过它发起登录")
        startPolling()
        DispatchQueue.main.asyncAfter(deadline: .now() + (needsStart ? 1.5 : 0.2)) { [weak self] in
            guard let self else { return }
            if self.backendState == "Running" { self.statusText = "已登录"; return }
            guard let session = self.manager?.connection as? NETunnelProviderSession else { return }
            self.requestLogin(session)
        }
    }

    private static func describe(_ status: NEVPNStatus?) -> String {
        guard let status else { return "unknown" }
        switch status {
        case .invalid: return "invalid"
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .connected: return "connected"
        case .reasserting: return "reasserting"
        case .disconnecting: return "disconnecting"
        @unknown default: return "unknown(\(status.rawValue))"
        }
    }

    /// 向扩展发登录命令并补一次即时轮询。
    private func requestLogin(_ session: NETunnelProviderSession) {
        statusText = "正在获取授权链接…"
        log("请求交互式登录")
        let cmd = tsEngineName.isEmpty
            ? MergedTunnel.broadcast("login")
            : MergedTunnel.command(tsEngineName, "login")
        try? session.sendProviderMessage(cmd) { _ in }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in
            self?.pollRuntime()
        }
    }

    /// 退出登录后重新授权（换账号 / 链接过期时用）
    func relogin() {
        logout()
        autoOpenLogin = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in
            self?.login()
        }
    }

    private func clearRuntime() {
        backendState = ""
        selfIPs = []
        tailnet = ""
        loginURL = ""
        peers = []
        trafficText = ""
        lastRuntimeLine = ""
    }

    // MARK: - 运行时状态轮询

    // 供 AppModel 在启动同步时调用：让状态文字能跟上真实连接状态
    func startPolling() {
        if pollTimer != nil { return }
        pollTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            guard let self else { return }
            // 隧道连/断由系统决定，只有定时重读才能跟上
            self.refresh()
            self.pollRuntime()
        }
        pollRuntime()
    }

    private func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
    }

    private func pollRuntime() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        if tsEngineName.isEmpty, let name = MergedTunnel.shared.proxyNames(ofType: "tailscale").first {
            tsEngineName = name
        }
        let cmd = tsEngineName.isEmpty
            ? MergedTunnel.broadcast("status")
            : MergedTunnel.command(tsEngineName, "status")
        try? session.sendProviderMessage(cmd) { [weak self] data in
            DispatchQueue.main.async { self?.handleRuntime(data) }
        }
    }

    private func handleRuntime(_ data: Data?) {
        guard let data = data,
              let st = try? JSONDecoder().decode(TSRuntimeStatus.self, from: data) else { return }
        if backendState != st.backendState { backendState = st.backendState }
        if selfIPs != st.selfIPs { selfIPs = st.selfIPs }
        if tailnet != st.tailnet { tailnet = st.tailnet }
        if loginURL != st.authURL { loginURL = st.authURL }
        // NE 的状态 JSON 里 peers 来自 Go map 遍历，顺序每次轮询都不同；
        // 不排序的话列表每 2 秒重排一次。在线节点优先，其余按名字/IP。
        let sortedPeers = st.peers.sorted { lhs, rhs in
            if lhs.online != rhs.online { return lhs.online }
            let a = lhs.name.isEmpty ? lhs.ip : lhs.name
            let b = rhs.name.isEmpty ? rhs.ip : rhs.name
            let order = a.localizedCaseInsensitiveCompare(b)
            if order != .orderedSame { return order == .orderedAscending }
            return lhs.ip < rhs.ip
        }
        if peers != sortedPeers { peers = sortedPeers }

        let online = st.peers.filter { $0.online }.count
        let direct = st.peers.filter { $0.direct }.count
        let nextTraffic = "RX \(Self.bytes(st.rxBytes)) / TX \(Self.bytes(st.txBytes))"
        if trafficText != nextTraffic { trafficText = nextTraffic }

        let line = "[NET] backend=\(st.backendState) ip=\(selfIP) peers=\(st.peers.count) online=\(online) direct=\(direct) tailnet=\(st.tailnet)"
        // 在线节点的 IP 一并记下来，方便直接 ping 验证数据面是否通
        let onlineIPs = st.peers.filter { $0.online }.map { $0.ip }.filter { !$0.isEmpty }.sorted()
        if !onlineIPs.isEmpty, onlineIPs != lastOnlinePeerIPs {
            lastOnlinePeerIPs = onlineIPs
            log("在线节点: \(onlineIPs.prefix(6).joined(separator: ", "))")
        }
        if line != lastRuntimeLine {
            lastRuntimeLine = line
            log(line)
        }
        if !st.authURL.isEmpty, !(logs.last ?? "").hasSuffix("等待浏览器完成登录") {
            // 只在首次出现时提示，避免每 2s 刷屏
            log("需要登录: \(st.authURL) — 等待浏览器完成登录")
        }
        // 交互式登录：authURL 一出现就自动拉起浏览器（每个登录流程只自动打开一次）
        if autoOpenLogin, !st.authURL.isEmpty {
            autoOpenLogin = false
            log("自动打开授权页面")
            openLoginPage()
        }
    }

    private static func bytes(_ n: Int64) -> String {
        if n < 1024 { return "\(n)B" }
        if n < 1024 * 1024 { return String(format: "%.1fKB", Double(n) / 1024) }
        return String(format: "%.1fMB", Double(n) / 1024 / 1024)
    }

    private func scheduleRefresh() {
        if refreshScheduled { return }
        refreshScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            self?.refreshScheduled = false
            self?.refresh()
        }
    }

    func refresh() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, err in
            guard let self = self else { return }
            self.managerLoaded = true
            if let err = err { self.error = err.localizedDescription; return }
            guard let mgr = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.extensionID
            }) else {
                self.statusText = "未启用"
                self.clearRuntime()
                return
            }
            self.manager = mgr
            switch mgr.connection.status {
            case .connected:
                if !self.lastConnected {
                    self.log("隧道已连接")
                    self.lastRuntimeLine = ""
                }
                self.lastConnected = true
                self.statusText = "已连接"
                self.startPolling()
                if self.pendingLoginAfterConnect {
                    self.pendingLoginAfterConnect = false
                    self.login()
                }
            case .connecting, .reasserting:
                self.statusText = "正在连接…"
            case .disconnecting:
                self.statusText = "正在断开…"
            default:
                if self.lastConnected { self.log("隧道已断开") }
                self.lastConnected = false
                self.statusText = "已关闭"
                self.stopPolling()
                self.clearRuntime()
            }
        }
    }

    // MARK: - VPN 配置下发

    func configureAndStart() {
        guard let cfg = activeConfig, cfg.valid else {
            log("配置无效：需要合法的 Control URL")
            statusText = "扩展已安装，请填写配置"
            return
        }
        log("启动配置: \(cfg.displayName) control=\(cfg.controlURL) mtu=\(cfg.mtu)")

        // authKey 留空 = 交互式登录：连上后拿到 authURL 就自动拉起浏览器
        autoOpenLogin = cfg.authKey.trimmingCharacters(in: .whitespaces).isEmpty

        writeNodeConfig(cfg)

        // 热更新：只把新配置发给运行中的扩展，不改 VPN 配置（后者会重建会话）
        MergedVPN.shared.applyConfigLive { [weak self] in
            guard let self else { return }
            self.startPolling()
            self.refresh()
        }
    }

    /// 把当前配置写成扩展能读的节点配置（只写入 `profile.yaml` 节点，不在
    /// `ne-config.json` 留存静态覆盖，避免后续表单保存被旧值盖掉）。
    ///
    /// 档案里还没有 Tailscale 节点时补建一个：扩展只从 `profile.proxies`
    /// 建引擎，没有节点就没有 TS 引擎。
    /// - Parameter createIfMissing: 只有用户主动登录/保存时才补建节点。
    ///   普通配置下发不能建：用户删掉节点后再配一次又冒出来，会看起来
    ///   「删不掉」。
    @discardableResult
    private func writeNodeConfig(_ cfg: TSConfig, createIfMissing: Bool = false) -> String? {
        var providerConfig: [String: Any] = [
            "controlURL": cfg.controlURL,
            "authKey": cfg.authKey,
            "hostname": cfg.hostname,
            "routes": splitList(cfg.routes),
            "accept-dns": cfg.acceptDNS ? "true" : "false",
        ]
        if let mtu = Int(cfg.mtu), mtu >= 576 { providerConfig["mtu"] = mtu }

        // 键必须与配置文件里该代理的名字一致（扩展按 proxy.name 查）
        let name: String
        if let existing = MergedTunnel.shared.proxyNames(ofType: "tailscale").first {
            name = existing
        } else if createIfMissing {
            name = MergedTunnel.shared.ensureNode(
                kind: "ts", type: "tailscale", name: cfg.displayName, config: providerConfig)
            log("档案里没有 Tailscale 节点，已创建「\(name)」")
        } else {
            log("档案里没有 Tailscale 节点，跳过配置下发")
            return nil
        }
        MergedTunnel.shared.clearRuntimeConfig(name)
        return name
    }

    private func splitList(_ s: String) -> [String] {
        s.split(whereSeparator: { $0 == "," || $0 == "\n" })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }
}

/// tsnet 的 backendState 是引擎原始枚举值（Running / NeedsLogin / ...），
/// 直接显示会出现「Running」这种英文。统一在这里映射成中文，
/// 避免各视图各写一份、漏掉一处就冒出英文。
enum TSBackendState {
    static func localized(_ state: String) -> String {
        switch state {
        case "Running": return "已连接"
        case "NeedsLogin": return "需要登录"
        case "Starting": return "正在启动"
        case "Stopped": return "已停止"
        case "NoState": return "未就绪"
        default: return state
        }
    }
}
