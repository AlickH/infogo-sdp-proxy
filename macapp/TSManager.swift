import Foundation
import AppKit
import NetworkExtension
import Combine
import Tsbridge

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

    init() {}

    enum CodingKeys: String, CodingKey { case name, ip, online, direct, os, relay }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        ip = try c.decodeIfPresent(String.self, forKey: .ip) ?? ""
        online = try c.decodeIfPresent(Bool.self, forKey: .online) ?? false
        direct = try c.decodeIfPresent(Bool.self, forKey: .direct) ?? false
        os = try c.decodeIfPresent(String.self, forKey: .os) ?? ""
        relay = try c.decodeIfPresent(String.self, forKey: .relay) ?? ""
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
    /// App 进程内的临时 tsnet 登录会话是否还开着。
    /// 登录完成后必须关掉它，NE 才能用同一个 stateDir 启动。
    private var appLoginActive = false
    /// 登录流程代号：取消 / 重开时自增，用来丢弃上一轮迟到的完成回调。
    private var appLoginGeneration = 0
    /// 是否已经从系统读到过 NE 状态。App 刚启动时 manager 还是 nil，
    /// 分不清「没有 VPN 配置」和「状态还没载入」，不能冒然动 tsnet 状态目录。
    private var managerLoaded = false
    /// 等 NE 状态稳定时的重试计数
    private var loginWaitAttempts = 0

    /// App 内临时 tsnet 登录会话是否还开着。
    /// VPN 启动会让 NE 打开同一个 tsnet 状态目录，这段窗口内必须挡住。
    var loginInProgress: Bool { appLoginActive }

    /// 本地是否已经有 Tailscale 身份。只读磁盘上的 tsnet 状态文件，
    /// 不向扩展查询运行时状态：按钮显示什么由「有没有身份」决定。
    var loggedIn: Bool {
        if backendState == "Running" { return true }
        guard let dir = Self.tsnetStateDir else { return false }
        let state = (dir as NSString).appendingPathComponent("tailscaled.state")
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: state),
              let size = attrs[.size] as? NSNumber else { return false }
        return size.intValue > 0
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
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: Self.configPath)) else {
            log("未找到配置文件: \(Self.configPath)")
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

    /// 退出当前 tailnet 登录态：通知扩展（如果在跑），并清掉本地身份文件。
    /// 按钮显示「登录授权」还是「退出登录」只看本地有没有身份，所以这里
    /// 必须真的把 `tailscaled.state` 清掉，不能只依赖运行时状态回传。
    func logout() {
        cancelAppLogin()
        if let session = manager?.connection as? NETunnelProviderSession,
           manager?.connection.status == .connected {
            log("请求退出登录")
            let cmd = tsEngineName.isEmpty
                ? MergedTunnel.broadcast("logout")
                : MergedTunnel.command(tsEngineName, "logout")
            try? session.sendProviderMessage(cmd) { _ in }
        }
        if let dir = Self.tsnetStateDir {
            let state = (dir as NSString).appendingPathComponent("tailscaled.state")
            try? FileManager.default.removeItem(atPath: state)
        }
        backendState = ""
        loginURL = ""
        selfIPs = []
        tailnet = ""
        peers = []
        statusText = "未启用"
        log("已清除本地 Tailscale 身份")
    }

    /// 一键登录。走哪条路只看**扩展此刻实际有没有 Tailscale 引擎**，
    /// 与用户配置档案里写了什么无关：
    /// - 没有引擎（VPN 没连，或扩展里本来就没建 TS 引擎）：在 App 进程内
    ///   起一个临时 userspace tsnet 拿授权链接，不启 VPN；登录完把
    ///   App Group 的 `tsnet/` 留给扩展复用。
    /// - 扩展里确实有 TS 引擎：它正占用同一个 stateDir，不能在 App 里再开
    ///   一个 tsnet，把 login 命令交给它（链接由它生成，VPN 也不重建）。
    func login() {
        autoOpenLogin = false
        // ① 已经拿到授权链接：直接开浏览器
        if !loginURL.isEmpty {
            openLoginPage()
            return
        }
        // ② 不再查运行时状态：UI 只在「没有身份」时显示登录按钮，
        //    能点进来就说明要登录/重新授权。
        if appLoginActive {
            log("登录流程已在执行，等待浏览器完成授权")
            return
        }

        // ③ 状态还没载入 / 正在切换：等稳定，避免把「正在启动」误判成
        //    「没有引擎」而在 App 里重复打开 stateDir。
        let connStatus = manager?.connection.status
        if !managerLoaded
            || connStatus == .connecting || connStatus == .reasserting
            || connStatus == .disconnecting {
            guard loginWaitAttempts < 20 else {
                loginWaitAttempts = 0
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

        // ④ 隧道没连：扩展根本没在跑，直接 App 内登录。
        guard connStatus == .connected else {
            startAppLogin()
            return
        }
        // ⑤ 隧道连着：问扩展现在有哪些引擎。只有它真的有一个 TS 引擎时
        //    才走命令通道；否则照样在 App 内登录。
        probeExtensionEngines { [weak self] names in
            guard let self else { return }
            guard self.manager?.connection.status == .connected,
                  !self.appLoginActive, self.loginURL.isEmpty,
                  self.backendState != "Running" else { return }
            if let tsName = names.first {
                self.tsEngineName = tsName
                self.loginThroughEngine(tsName: tsName)
            } else {
                self.log("扩展里没有 Tailscale 引擎，改在 App 进程内登录")
                self.startAppLogin()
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
        guard let session = manager?.connection as? NETunnelProviderSession else {
            startAppLogin()
            return
        }
        autoOpenLogin = true
        let needsStart = backendState.isEmpty
            || backendState == "NoState" || backendState == "Stopped"
        if needsStart {
            configureAndStart()
        } else {
            MergedVPN.shared.applyConfigLive()
        }
        log("扩展里有 Tailscale 引擎「\(tsName)」，通过它发起登录")
        startPolling()
        DispatchQueue.main.asyncAfter(deadline: .now() + (needsStart ? 1.5 : 0.2)) { [weak self] in
            guard let self else { return }
            if self.backendState == "Running" { self.statusText = "已登录"; return }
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

    /// App 进程内的登录主路径：启动临时 tsnet，拿到授权链接立即开浏览器。
    private func startAppLogin() {
        guard let cfg = activeConfig, cfg.valid else {
            error = "请先填写合法的 Control URL"
            statusText = "登录失败"
            return
        }
        guard let stateDir = Self.tsnetStateDir else {
            error = "无法访问 App Group 容器，登录状态没有存放位置"
            statusText = "登录失败"
            return
        }
        // 登录只用到 App 自身，不依赖系统扩展，因此不再要求搬到 /Applications。
        needsRelocation = false
        error = ""
        appLoginGeneration += 1
        let generation = appLoginGeneration
        appLoginActive = true
        statusText = "正在获取授权链接…"
        log("App 内启动临时 tsnet（不启 VPN）control=\(cfg.controlURL)")

        let control = cfg.controlURL
        let hostname = cfg.hostname
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var err: NSError?
            let url = TsbridgeLoginStart(stateDir, control, hostname, &err)
            DispatchQueue.main.async {
                guard let self, generation == self.appLoginGeneration else { return }
                if let err {
                    self.finishAppLoginFailure(err.localizedDescription)
                    return
                }
                if url.isEmpty {
                    // state 里已有有效登录，Up 会直接 Running。
                    self.statusText = "正在复用已有登录状态…"
                } else {
                    self.loginURL = url
                    self.backendState = "NeedsLogin"
                    self.statusText = "等待浏览器完成登录"
                    self.log("已获取授权链接，打开浏览器")
                    self.openLoginPage()
                }
                self.waitAppLogin(generation: generation)
            }
        }
    }

    /// 等用户在浏览器完成 SSO。成功后先关临时 server（释放 stateDir），
    /// 再把最终状态带回主线程。
    private func waitAppLogin(generation: Int) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var waitErr: NSError?
            let ip = TsbridgeLoginWait(600_000, &waitErr)   // 10 分钟够一次 SSO
            // 关闭前取一次最终状态：Running 后 authURL 为空、IP/tailnet 已就绪。
            let statusJSON = TsbridgeLoginStatus()
            var stopErr: NSError?
            if !TsbridgeLoginStop(&stopErr) {
                NSLog("[TS] 关闭 App 内登录 server 失败: %@",
                      stopErr?.localizedDescription ?? "unknown")
            }
            DispatchQueue.main.async {
                self?.finishAppLogin(generation: generation, ip: ip,
                                     error: waitErr, statusJSON: statusJSON)
            }
        }
    }

    private func finishAppLogin(generation: Int, ip: String,
                                error waitErr: NSError?, statusJSON: String) {
        guard generation == appLoginGeneration else { return }   // 已被取消/重开
        appLoginActive = false
        if let waitErr {
            statusText = "登录失败"
            error = waitErr.localizedDescription
            loginURL = ""
            log("App 内登录失败: \(waitErr.localizedDescription)")
            return
        }
        if let data = statusJSON.data(using: .utf8),
           let st = try? JSONDecoder().decode(TSRuntimeStatus.self, from: data) {
            backendState = st.backendState.isEmpty ? "Running" : st.backendState
            selfIPs = st.selfIPs
            tailnet = st.tailnet
            peers = st.peers
        } else {
            backendState = "Running"
        }
        loginURL = ""
        if selfIPs.isEmpty, !ip.isEmpty { selfIPs = [ip] }
        statusText = "已登录"
        error = ""
        log("App 内登录完成 backend=\(backendState) ip=\(ip)；state 已留给扩展复用")
        // 登录态已落盘：启用 Tailscale 功能并写入节点配置，只写共享配置、
        // 不启停隧道。之后（或正在跑的）扩展用自己的引擎读同一 stateDir，
        // 直接 Running，不会再走一次授权。
        if let cfg = activeConfig, cfg.valid { writeNodeConfig(cfg, createIfMissing: true) }
        MergedVPN.shared.applyConfigLive { [weak self] in
            guard let self else { return }
            self.startPolling()
            self.refresh()
        }
    }

    private func finishAppLoginFailure(_ message: String) {
        appLoginActive = false
        var stopErr: NSError?
        if !TsbridgeLoginStop(&stopErr) {
            NSLog("[TS] 关闭 App 内登录 server 失败: %@",
                  stopErr?.localizedDescription ?? "unknown")
        }
        statusText = "登录失败"
        error = message
        loginURL = ""
        log("获取授权链接失败: \(message)")
    }

    /// 取消 App 内登录（关闭临时 server）。
    private func cancelAppLogin() {
        guard appLoginActive else { return }
        appLoginActive = false
        appLoginGeneration += 1
        log("取消 App 内登录")
        DispatchQueue.global(qos: .userInitiated).async {
            var err: NSError?
            if !TsbridgeLoginStop(&err) {
                NSLog("[TS] 关闭 App 内登录 server 失败: %@",
                      err?.localizedDescription ?? "unknown")
            }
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
        backendState = st.backendState
        selfIPs = st.selfIPs
        tailnet = st.tailnet
        loginURL = st.authURL
        peers = st.peers

        let online = st.peers.filter { $0.online }.count
        let direct = st.peers.filter { $0.direct }.count
        trafficText = "RX \(Self.bytes(st.rxBytes)) / TX \(Self.bytes(st.txBytes))"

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

    /// 把当前配置写成扩展能读的节点配置。
    ///
    /// 档案里还没有 Tailscale 节点时补建一个：扩展只从 `profile.proxies`
    /// 建引擎，没有节点就没有 TS 引擎。
    /// - Parameter createIfMissing: 只有用户主动登录/保存时才补建节点。
    ///   普通配置下发不能建：用户删掉节点后再配一次又冒出来，会看起来
    ///   「删不掉」。
    private func writeNodeConfig(_ cfg: TSConfig, createIfMissing: Bool = false) {
        // 只传扩展真正会读的键（tsnet 引擎只支持这些）
        var providerConfig: [String: Any] = [
            "controlURL": cfg.controlURL,
            "authKey": cfg.authKey,
            "hostname": cfg.hostname,
            "routes": splitList(cfg.routes),
            "acceptDNS": cfg.acceptDNS,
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
            return
        }
        MergedTunnel.shared.setNodeConfig(name, config: providerConfig)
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
