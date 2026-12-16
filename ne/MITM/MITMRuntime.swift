import Foundation
import Security

/// MITM 子系统的运行时：把配置、CA、TLS 服务端、抓包存储组装成数据面可用的对象。
///
/// ## 谁是唯一的写者
///
/// 主 App 把 `ne-config.json` 里的 `mitm` / `capture` / `rewrite` 段写好，
/// NE 只读。CA 由 NE 在首次启用时自举：证书（公开材料）落共享容器供用户
/// 安装信任，私钥进 Keychain、不落盘。NE 不弹窗、不改系统信任。
///
/// ## 为什么运行时失败要“降级成关闭”而不是报错中断
///
/// CA 没装、信任没生效、配置写了一半——这些都不该让隧道起不来。任何一步
/// 失败都记日志并让 `isActive == false`，流量按原路径走（等价于没开 MITM）。
/// 但**用户必须能看到原因**：`issues` 由上层写进 state.json。
final class MITMRuntime: @unchecked Sendable {
    /// 解析后的配置。
    let mitm: MITMConfig
    /// 预编译的解密名单缓存，避免数据面每条连接重复解析 `mitm.hostname`。
    let hostList: MITMHostList
    let capture: CaptureConfig
    let rewrite: RewriteConfig
    let breakpoints: BreakpointConfig
    /// 编译后的 HTTP 规则（UA / URL-REGEX）。
    let httpRules: HTTPRuleEngine.Compiled?
    /// 编译后的改写规则。
    private let rewriteRules: RewriteRuleSet?
    private let breakpointRules: BreakpointRuleSet?
    /// 最近事务。没有启用抓包也保留，用于「最近请求」列表。
    let transactions = TransactionStore()

    /// TLS 服务端句柄；nil 表示 MITM 不可用（配置错误/CA 缺失）。
    private let tlsServer: UnsafeMutableRawPointer?
    /// 抓包落盘根目录（会话目录在它下面）。nil 表示不抓 body/头。
    private let sessionsRoot: URL?
    /// 进行中的磁盘抓包会话。`capture.enabled` 时在初始化里自动开一个；
    /// 运行中也可以由 App 的「开始/停止抓包」显式开关。
    private var captureRecorder: CaptureRecorder?
    /// 当前会话目录（`<sessionsRoot>/<name>`），供自检与 UI 展示。
    private(set) var captureSessionDirectory: URL?
    /// 当前会话名。限额到点后 recorder 会自己收尾，这里在下一次查询时清空。
    private var activeCaptureName: String?
    /// 会话启停与 `intercept` 的快照读取共用一把锁。
    private let captureLock = NSLock()
    /// 客户端证书固定熔断状态（按目标 (host, port)）：短窗内连续握手
    /// 中断达阈值后，该目标进入会话级临时透传名单，TTL 到期自动恢复。
    private struct PinningKey: Hashable {
        let host: String
        let port: UInt16
    }
    private struct PinningState {
        var failureDates: [Date] = []
        var bypassUntil: Date?
    }
    private static let pinningFailureThreshold = 2
    private static let pinningFailureWindow: TimeInterval = 300
    private static let pinningBypassTTL: TimeInterval = 30 * 60
    private let pinningLock = NSLock()
    private var pinningStates: [PinningKey: PinningState] = [:]
    /// SNI 与目标域名不一致时的记账别名（SNI 键 → 目标域名键）：握手中断按
    /// 目标域名记账，裁决按 SNI 查询时经别名命中同一状态。只在
    /// decideInterception 读到合法 SNI 时登记，上限与状态表同量级。
    private var pinningAliases: [PinningKey: PinningKey] = [:]
    /// 自检/自签源站才允许跳过上游证书校验。生产路径必须是 false。
    private let skipUpstreamVerify: Bool
    /// 上游信任根（DER）；nil 用系统信任库。
    private let upstreamRootCA: Data?
    /// 配置了上游信任根但加载失败。失败必须让 MITM 不激活，而不是悄悄
    /// 改回系统信任——那会让本应限制在内网 CA 的解密范围外泄到公网信任库。
    private let upstreamCALoadFailed: Bool
    /// NE 实际使用的 CA 证书 PEM 路径（App 读它来引导安装）。
    let caCertificatePath: String?
    private var bodyStore: BodyStore?
    private var headerStore: HeaderStore?
    /// QuickJS 脚本；两段都空时为 nil。
    private let script: MITMScriptEngine?
    private let log: @Sendable (String) -> Void

    /// 配置问题，原样交给主 App 展示。
    let issues: [ConfigIssue]

    /// MITM 是否真的能工作。任一条件不满足都走原路径：
    /// TLS 服务端没建起来、总开关关、CA 未被信任、解密名单里有非法条目
    /// （排除项可能失效，宁可不解密）、或配置过上游信任根但加载失败。
    var isActive: Bool {
        tlsServer != nil && mitm.enabled && mitm.caTrusted
            && hostList.invalid.isEmpty && !upstreamCALoadFailed
    }

    /// 内存正文预览是否开启：抓包会话活动且 bodies 启用。
    var isBodyPreviewEnabled: Bool {
        activeCaptureSession != nil && capture.isBodyCaptureEnabled
    }

    /// QuickJS 请求/响应脚本是否处于启用状态。
    var isScriptActive: Bool {
        script?.isActive == true
    }

    // MARK: - 构造

    /// - Parameters:
    ///   - cfg: `ne-config.json` 的完整字典。
    ///   - ruleLines: profile 的规则原文（用于提取 `USER-AGENT` / `URL-REGEX`）。
    ///   - sessionsRoot: 抓包会话根目录；nil 表示不落盘（只留内存最近事务）。
    /// - Parameter caDirectory: CA 的默认存放目录。配置里显式给了路径就用配置的，
    ///   否则用这里的 `ca-cert.pem` / `ca-key.pem`，缺失时自动生成。传 nil 表示
    ///   不允许自动生成（自检里需要显式控制）。
    init(cfg: [String: Any],
         ruleLines: [String],
         sessionsRoot: URL?,
         caDirectory: URL? = nil,
         skipUpstreamVerify: Bool = false,
         log: @escaping @Sendable (String) -> Void) {
        self.log = log
        var issues: [ConfigIssue] = []

        let (mitm, mitmIssues) = MITMConfig.parse(cfg["mitm"] as? [String: Any])
        let (capture, captureIssues) = CaptureConfig.parse(cfg["capture"] as? [String: Any])
        let (rewrite, rewriteIssues) = RewriteConfig.parse(cfg["rewrite"])
        let (breakpoints, breakpointIssues) = BreakpointConfig.parse(cfg["breakpoints"])
        issues.append(contentsOf: mitmIssues)
        issues.append(contentsOf: captureIssues)
        issues.append(contentsOf: rewriteIssues)
        issues.append(contentsOf: breakpointIssues)

        self.mitm = mitm
        self.hostList = mitm.hostList
        self.capture = capture
        self.rewrite = rewrite
        self.breakpoints = breakpoints
        self.sessionsRoot = sessionsRoot

        let (compiled, ruleErrors) = HTTPRuleEngine.compile(lines: ruleLines)
        self.httpRules = compiled.isEmpty ? nil : compiled
        let compiledRewrites = rewrite.compiled()
        self.rewriteRules = compiledRewrites.isEmpty ? nil : compiledRewrites
        let compiledBreakpoints = breakpoints.compiled()
        self.breakpointRules = compiledBreakpoints.isEmpty ? nil : compiledBreakpoints
        for error in ruleErrors {
            issues.append(.error("rules.http", error.description))
        }
        // 改写规则配了但 host 不在解密名单：明确告诉用户“这条不会生效”。
        for rule in rewrite.unreachable(mitm: mitm) {
            issues.append(.warning("rewrite.\(rule.id)",
                                   "host 不在 MITM 解密名单里，这条改写不会生效"))
        }

        // CA 来源：配置自带 ca-p12（导入共享容器 + Keychain）→ 配置显式路径 → 默认目录自举生成。
        //
        // 为什么 NE 自己生成/导入：CA 只是本地工具，不需要用户交互；放在 NE 里处理
        // 可以保证「配置一开就有证书」，App 只负责引导信任，不必在两个进程里
        // 各写一套证书逻辑。
        var importedCAPair: (certPEM: Data, keyPEM: Data)?
        if !mitm.caP12.isEmpty, let caDirectory {
            let certURL = caDirectory.appendingPathComponent("ca-cert.pem")
            let legacyKeyURL = caDirectory.appendingPathComponent("ca-key.pem")
            switch Self.importCAPKCS12(p12Base64: mitm.caP12,
                                       passphrase: mitm.caPassphrase,
                                       certURL: certURL,
                                       legacyKeyURL: legacyKeyURL,
                                       log: log) {
            case .success(let pair):
                importedCAPair = pair
            case .failure(let error):
                issues.append(.error("mitm.ca-p12",
                                     "配置中的 ca-p12 导入失败：\(error.localizedDescription)"))
            }
        }

        var server: UnsafeMutableRawPointer?
        var caPathUsed: String?
        if mitm.enabled {
            if let imported = importedCAPair, let caDirectory {
                let certURL = caDirectory.appendingPathComponent("ca-cert.pem")
                server = Self.loadServer(certPEM: imported.certPEM, keyPEM: imported.keyPEM,
                                         label: "profile ca-p12",
                                         issues: &issues)
                caPathUsed = certURL.path
            } else if let certPath = mitm.caCertificatePath, let keyPath = mitm.caKeyPath {
                server = Self.loadServer(certPath: certPath, keyPath: keyPath,
                                         issues: &issues)
                caPathUsed = certPath
            } else if let caDirectory {
                let certURL = caDirectory.appendingPathComponent("ca-cert.pem")
                let legacyKeyURL = caDirectory.appendingPathComponent("ca-key.pem")
                if let keyPEM = Self.ensureCA(certURL: certURL,
                                              legacyKeyURL: legacyKeyURL,
                                              issues: &issues, log: log),
                   let certPEM = try? Data(contentsOf: certURL) {
                    server = Self.loadServer(certPEM: certPEM, keyPEM: keyPEM,
                                             label: certURL.path,
                                             issues: &issues)
                    caPathUsed = certURL.path
                }
            } else {
                issues.append(.error("mitm.ca-cert-path",
                                     "MITM 已启用但既没有 CA 路径也没有可用目录；MITM 不会生效"))
            }
        } else if importedCAPair != nil, let caDirectory {
            caPathUsed = caDirectory.appendingPathComponent("ca-cert.pem").path
        }
        if let server {
            MITMTLSSetEnableH2(server, mitm.h2)
            for (index, custom) in mitm.serverCertificates.enumerated() {
                var certError: NSError?
                let ok = MITMTLSAddCustomCertificatePEM(
                    server,
                    custom.hostname,
                    Data(custom.certPEM.utf8),
                    Data(custom.keyPEM.utf8),
                    &certError)
                if !ok {
                    issues.append(.error("mitm.server-certs[\(index)]",
                                         "自定义服务器证书（\(custom.hostname)）加载失败：\(certError?.localizedDescription ?? "unknown")"))
                }
            }
        }
        self.tlsServer = server
        self.caCertificatePath = caPathUsed

        // 抓包：显式开启才在启动时自动开会话。顺序很重要——先开会话拿到
        // 目录，body/头 store 再建在该会话目录下，这样「按会话浏览/删除」
        // 是一个整体。运行中的手动启停见 startCaptureSession/stopCaptureSession。
        self.captureRecorder = nil
        self.captureSessionDirectory = nil
        self.activeCaptureName = nil
        self.bodyStore = nil
        self.headerStore = nil
        self.skipUpstreamVerify = skipUpstreamVerify || mitm.skipServerCertVerify
        // 上游信任根：显式信任指定 CA，而不是 skip-verify。优先使用直接下发的 PEM（密钥库），兼容旧文件路径。
        var rootCA: Data?
        var upstreamCALoadFailed = false
        let upstreamPEM = mitm.upstreamCAPEM.trimmingCharacters(in: .whitespacesAndNewlines)
        if !upstreamPEM.isEmpty {
            var error: NSError?
            rootCA = MITMTLSCertificateDERFromPEM(Data(upstreamPEM.utf8), &error)
            if rootCA == nil {
                upstreamCALoadFailed = true
                issues.append(.error("mitm.upstream-ca-pem",
                                     "上游信任根加载失败：\(error?.localizedDescription ?? "unknown")"))
            }
        } else if let path = mitm.upstreamCAPath {
            if let pem = try? Data(contentsOf: URL(fileURLWithPath: path)) {
                var error: NSError?
                rootCA = MITMTLSCertificateDERFromPEM(pem, &error)
                if rootCA == nil {
                    upstreamCALoadFailed = true
                    issues.append(.error("mitm.upstream-ca-path",
                                         "上游信任根加载失败：\(error?.localizedDescription ?? "unknown")"))
                }
            } else {
                upstreamCALoadFailed = true
                issues.append(.error("mitm.upstream-ca-path",
                                     "读取上游信任根失败：\(path)"))
            }
        }
        self.upstreamRootCA = rootCA
        self.upstreamCALoadFailed = upstreamCALoadFailed

        if mitm.enabled, !mitm.caTrusted {
            issues.append(.warning("mitm.ca-trusted", "CA 未被信任，MITM 不生效"))
        }

        self.script = MITMScriptEngine(requestSource: mitm.scriptRequest,
                                       responseSource: mitm.scriptResponse,
                                       log: { [log] message in log(message) })
        if script?.isActive == true {
            log("MITM QuickJS 脚本已启用")
        }
        self.issues = issues
        if !issues.isEmpty {
            log("MITM 配置问题 \(issues.count) 条："
                + issues.map(\.description).joined(separator: "；"))
        }
        log(isActive ? "MITM 已启用（\(mitm.hostname.count) 条解密规则）"
                     : "MITM 未启用")
        // 此时还没有活动抓包会话，先同步为关闭；自动开会话时再置真。
        syncPreviewBodyEnabledLocked()
        if capture.enabled {
            _ = startCaptureSession()
        }
    }

    deinit {
        // 会话在隧道停止时收尾：写最终 meta.json（结束原因 stopped）。
        _ = captureRecorder?.stop()
        if let tlsServer { MITMTLSFreeServer(tlsServer) }
    }

    // MARK: - 抓包会话

    /// 当前活动会话名；nil 表示没有在抓包。
    var activeCaptureSession: String? {
        captureLock.lock(); defer { captureLock.unlock() }
        clearCaptureIfEndedLocked()
        return activeCaptureName
    }

    /// 显式开始一个落盘会话。已经在抓包时返回当前会话名（幂等）。
    ///
    /// 与初始化时的自动开始共用同一套目录/存储创建逻辑；限额、过滤器仍
    /// 来自 `ne-config.json` 的 `capture` 段（设置页的抓包开关只决定
    /// 启动时是否自动开，以及在开关里下发哪些 body/header 限额）。
    @discardableResult
    func startCaptureSession(limits: CaptureLimits? = nil) -> String? {
        captureLock.lock(); defer { captureLock.unlock() }
        clearCaptureIfEndedLocked()
        if let activeCaptureName {
            syncPreviewBodyEnabledLocked()
            return activeCaptureName
        }
        guard let created = makeCaptureSession(limits: limits ?? capture.limits) else {
            syncPreviewBodyEnabledLocked()
            log("抓包会话目录创建失败；本次只保留内存记录")
            return nil
        }
        captureRecorder = created.recorder
        captureSessionDirectory = created.directory
        bodyStore = created.bodyStore
        headerStore = created.headerStore
        activeCaptureName = created.name
        syncPreviewBodyEnabledLocked()
        log("抓包会话已开始：\(created.name)")
        return created.name
    }

    /// 结束当前会话并返回会话摘要（会话名、请求数、字节数）。没有活动会话时返回 nil。
    @discardableResult
    func stopCaptureSessionSummary(reason: CaptureEndReason = .stopped)
        -> (name: String, requestCount: Int, bytes: UInt64)?
    {
        captureLock.lock(); defer { captureLock.unlock() }
        guard let name = activeCaptureName else {
            syncPreviewBodyEnabledLocked()
            return nil
        }
        let meta = captureRecorder?.stop(reason: reason)
        captureRecorder = nil
        captureSessionDirectory = nil
        bodyStore = nil
        headerStore = nil
        activeCaptureName = nil
        syncPreviewBodyEnabledLocked()
        log("抓包会话已结束：\(name)")
        return (name, meta?.requestCount ?? 0, meta?.bytes ?? 0)
    }

    /// 结束当前会话并写最终 meta.json。没有活动会话时是幂等的。
    @discardableResult
    func stopCaptureSession(reason: CaptureEndReason = .stopped) -> String? {
        stopCaptureSessionSummary(reason: reason)?.name
    }

    /// 限额到点后 recorder 会自己收尾；把 runtime 侧的引用一起清掉，
    /// 否则界面会一直显示「正在抓包」，下一次 start 也会被旧名字挡住。
    private func clearCaptureIfEndedLocked() {
        guard activeCaptureName != nil, captureRecorder?.current == nil else { return }
        captureRecorder = nil
        captureSessionDirectory = nil
        bodyStore = nil
        headerStore = nil
        activeCaptureName = nil
        syncPreviewBodyEnabledLocked()
    }

    /// 把正文预览开关同步到两处事务存储：本运行时的内存事务列表（MITM
    /// 解密路径写入）与明文 Tap 共用的 `TransactionStore.shared`。
    /// 调用方必须已持有 `captureLock`（初始化时对象尚未发布，同样安全）。
    private func syncPreviewBodyEnabledLocked() {
        let enabled = activeCaptureName != nil && capture.isBodyCaptureEnabled
        transactions.previewBodyEnabled = enabled
        TransactionStore.shared.previewBodyEnabled = enabled
    }

    private func makeCaptureSession(limits: CaptureLimits)
        -> (recorder: CaptureRecorder, directory: URL,
            bodyStore: BodyStore?, headerStore: HeaderStore?, name: String)? {
        guard let sessionsRoot else { return nil }
        // 先清过期会话（按会话名里的时间判断，不依赖目录 mtime）。
        _ = CaptureRecorder.purgeOldSessions(root: sessionsRoot,
                                             keepingDays: capture.retentionDays)
        let recorder = CaptureRecorder(root: sessionsRoot, filter: capture.filter)
        guard let meta = try? recorder.start(limits: limits) else { return nil }
        let dir = sessionsRoot.appendingPathComponent(meta.name)
        let bodies = capture.isBodyCaptureEnabled
            ? BodyStore(root: dir.appendingPathComponent("bodies"),
                        limits: capture.bodyLimits) : nil
        let headers = capture.isHeaderCaptureEnabled
            ? HeaderStore(root: dir.appendingPathComponent("headers"),
                          policy: capture.headerPolicy) : nil
        return (recorder, dir, bodies, headers, meta.name)
    }

    /// 数据面在连接开始时取一次快照：会话中途被停止/重开时，已经在跑的
    /// 连接继续写完旧会话，不会把记录混到新目录。
    private func captureSnapshot() -> (CaptureRecorder?, BodyStore?, HeaderStore?) {
        captureLock.lock(); defer { captureLock.unlock() }
        return (captureRecorder, bodyStore, headerStore)
    }

    // MARK: - 数据面

    /// 这条连接是否要 MITM。
    ///
    /// 只按 host list 判断，不依赖 SNI：目标域名来自 fake-IP 反查（或 SOCKS
    /// 请求里的域名），客户端随后发的 SNI 一般与它一致。真正的 SNI 在握手时
    /// 由证书签发回调使用。
    func shouldIntercept(host: String, port: UInt16) -> Bool {
        guard isActive else { return false }
        if isPinningBypassed(host: host, port: port) { return false }
        return hostList.shouldIntercept(host: host, port: port)
    }

    private func pinningKey(host: String, port: UInt16) -> PinningKey {
        PinningKey(host: MITMHostList.normalize(host), port: port)
    }

    /// 该目标是否在证书固定熔断的临时透传名单内（TTL 内）。
    /// 读取时顺带清理过期条目，避免名单无限增长。
    private func isPinningBypassed(host: String, port: UInt16) -> Bool {
        let rawKey = pinningKey(host: host, port: port)
        let now = Date()
        pinningLock.lock(); defer { pinningLock.unlock() }
        let key = pinningAliases[rawKey] ?? rawKey
        guard var state = pinningStates[key] else { return false }
        if let until = state.bypassUntil {
            if now < until { return true }
            pinningStates.removeValue(forKey: key)
            return false
        }
        state.failureDates.removeAll { now.timeIntervalSince($0) > Self.pinningFailureWindow }
        if state.failureDates.isEmpty {
            pinningStates.removeValue(forKey: key)
        } else {
            pinningStates[key] = state
        }
        return false
    }

    /// 一次客户端侧 TLS 握手中断（服务端证书发出后对端断连/发告警）。
    /// 短窗内连续达阈值即把目标加入会话级临时透传名单。
    ///
    /// 归因口径：底层错误文本带 TLS alert、connection closed 或
    /// certificate 时按「疑似客户端启用证书固定（SSL Pinning）」记录；
    /// 其余握手中断同样计数（熔断方向是透传，不会打断连接），仅归因
    /// 文案不同。日志走注入的 `log` 闭包，构造点恒为显式
    /// `Diag.log(.info, "mitm", ...)`（MergedProvider 各构造点），
    /// 不经 inferredLevel，文案中的诊断信息不会被升格。
    private func recordPinningHandshakeFailure(host: String, port: UInt16, error: NSError?) {
        let now = Date()
        let key = pinningKey(host: host, port: port)
        let desc = error?.localizedDescription ?? "unknown"
        let descLower = desc.lowercased()
        let suspect = descLower.contains("alert") || descLower.contains("connection closed")
            || descLower.contains("certificate")
        pinningLock.lock()
        var state = pinningStates[key] ?? PinningState()
        if let until = state.bypassUntil, now < until {
            pinningLock.unlock()
            return
        }
        state.bypassUntil = nil
        state.failureDates.removeAll { now.timeIntervalSince($0) > Self.pinningFailureWindow }
        state.failureDates.append(now)
        let count = state.failureDates.count
        let tripped = count >= Self.pinningFailureThreshold
        if tripped {
            state.bypassUntil = now.addingTimeInterval(Self.pinningBypassTTL)
            state.failureDates.removeAll()
        }
        pinningStates[key] = state
        prunePinningStatesLocked(now: now)
        pinningLock.unlock()

        let target = "\(key.host):\(key.port)"
        if tripped {
            log(suspect
                ? "疑似客户端启用证书固定（SSL Pinning）：\(target) 连续握手中断，后续连接在会话级名单内临时透传（30分钟）"
                : "\(target) 客户端 TLS 握手连续中断，后续连接在会话级名单内临时透传（30分钟）")
        } else {
            log(suspect
                ? "疑似客户端启用证书固定（SSL Pinning）的握手中断（第\(count)次，\(target)）：\(desc)"
                : "客户端 TLS 握手中断（第\(count)次，\(target)）：\(desc)")
        }
    }

    /// 登记 SNI→目标域名的记账别名（须在按 SNI 查询熔断状态前调用）。
    private func registerPinningAlias(host: String, sni: String, port: UInt16) {
        let hostKey = pinningKey(host: host, port: port)
        let sniKey = pinningKey(host: sni, port: port)
        guard sniKey != hostKey else { return }
        pinningLock.lock(); defer { pinningLock.unlock() }
        if pinningAliases.count > 256 { pinningAliases.removeAll() }
        pinningAliases[sniKey] = hostKey
    }

    /// 握手成功即清零该目标的中断计数：客户端已证明可与 MITM 协商。
    private func recordPinningHandshakeSuccess(host: String, port: UInt16) {
        pinningLock.lock(); defer { pinningLock.unlock() }
        let key = pinningKey(host: host, port: port)
        pinningStates.removeValue(forKey: key)
        pinningAliases = pinningAliases.filter { $0.value != key }
    }

    /// 调用方须持有 pinningLock。条目数超限时清理已过期/无窗内记录者。
    private func prunePinningStatesLocked(now: Date) {
        guard pinningStates.count > 256 else { return }
        pinningStates = pinningStates.filter { _, state in
            if let until = state.bypassUntil { return now < until }
            return state.failureDates.contains { now.timeIntervalSince($0) <= Self.pinningFailureWindow }
        }
    }

    /// 接管前的最终裁决。
    ///
    /// `shouldIntercept` 只看目标域名（来自 fake-IP 反查）。真正的 TLS 能力
    /// 要看客户端自己的 ClientHello：它可能只支持 h2、可能开了 ECH、可能根本
    /// 不是 TLS。**用 `MSG_PEEK` 读，不消费字节**——裁决为透传时那些字节
    /// 必须原样留给后续 relay，否则连接直接被削掉一段。
    enum Decision: Equatable {
        case intercept
        case passthrough(String)

        var isIntercept: Bool { self == .intercept }
    }

    /// 读一眼 ClientHello 再决定。超时/不完整一律按透传处理——宁可不解密，
    /// 也不能让用户打不开网站。
    ///
    /// - Parameter timeout: 等首包的时间。取值要小（默认 0.5s）：这是在
    ///   连接建立路径上，等太久会拖慢所有 HTTPS 连接的首字节。
    func decideInterception(clientFD: Int32, host: String, port: UInt16,
                            timeout: TimeInterval = 0.5) -> Decision {
        guard isActive else { return .passthrough("MITM 未启用") }
        // 熔断命中（目标域名口径）：peek 前直接放行，零字节消费、零等待。
        guard !isPinningBypassed(host: host, port: port) else {
            return .passthrough("会话级临时透传（疑似客户端启用证书固定）")
        }
        guard let parsed = Self.peekClientHello(clientFD: clientFD, timeout: timeout) else {
            return .passthrough("未收到 ClientHello")
        }
        switch parsed {
        case .hello(let hello):
            if hello.hasECH {
                // ECH 隐藏真实 SNI，无法为未知域名签证书。
                return .passthrough("ClientHello 带 ECH，看不到真实 SNI")
            }
            guard let sni = swiftTLSServerNormalizeSNI(hello.serverName) else {
                // SNI 不合法（含缺失）：必须在消费字节前透传，绝不接管后在服务端拒连。
                return .passthrough("ClientHello SNI 缺失或不合法")
            }
            // 目标域名与 SNI 不一致时登记记账别名，后续按 SNI 查询熔断状态
            // 与按目标域名记账的中断计数命中同一状态。
            registerPinningAlias(host: host, sni: sni, port: port)
            // 按 SNI 再确认一次：目标域名来自 fake-IP，SNI 才是客户端真正要
            // 访问的主机。两者不一致时以 SNI 为准，避免解密不该解密的站点。
            guard hostList.shouldIntercept(host: sni, port: port) else {
                return .passthrough("SNI \(sni) 不在解密名单")
            }
            // 熔断命中（SNI 口径）：目标域名与 SNI 不一致时以此为准，
            // 仍在消费字节前透传。
            guard !isPinningBypassed(host: sni, port: port) else {
                return .passthrough("会话级临时透传（疑似客户端启用证书固定）")
            }
            // 按 mitm.h2 开关决定是否接受 h2（开启时支持 h2 + http/1.1，关闭时仅支持 http/1.1）。
            let supported = hello.alpn.isEmpty
                || (mitm.h2 && hello.alpn.contains("h2"))
                || hello.alpn.contains("http/1.1")
            guard supported else {
                let alpn = hello.alpn.joined(separator: ",")
                return .passthrough("客户端的 ALPN 都不支持（ALPN=\(alpn)）")
            }
            return .intercept
        case .needMore:
            return .passthrough("ClientHello 未收全")
        case .notClientHello:
            return .passthrough("不是 TLS 连接")
        case .malformed(let reason):
            return .passthrough("ClientHello 无法解析：\(reason)")
        }
    }

    /// 用 `MSG_PEEK` 读连接开头的字节并直接返回解析结果，读完不消费。
    ///
    /// 复用单个与解析器上限对齐（`ClientHelloParser.maxBuffer`）的缓冲，
    /// 避免 EAGAIN / 分片重试时重复分配清零，也消除缓冲比解析器上限还小
    /// 时永远等不齐一条大 ClientHello 的死角。
    private static func peekClientHello(clientFD: Int32,
                                        timeout: TimeInterval) -> ClientHelloParser.Result? {
        let deadline = Date().addingTimeInterval(timeout)
        let bufferSize = ClientHelloParser.maxBuffer
        var buffer = [UInt8](repeating: 0, count: bufferSize)
        var lastResult: ClientHelloParser.Result?
        while true {
            let count = recv(clientFD, &buffer, bufferSize, MSG_PEEK | MSG_DONTWAIT)
            if count > 0 {
                let parsed = buffer.withUnsafeBufferPointer { buf in
                    let view = Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: buf.baseAddress!),
                                    count: count, deallocator: .none)
                    return ClientHelloParser.parse(view)
                }
                switch parsed {
                case .needMore:
                    lastResult = parsed
                    if count >= bufferSize { return parsed }
                default:
                    return parsed
                }
            } else if count == 0 {
                return nil       // 对端已关闭
            } else if errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
                return nil       // 连接已重置或 fd 无效，立即退出避免忙等至超时
            }
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                return lastResult
            }
            var descriptor = pollfd(fd: clientFD, events: Int16(POLLIN), revents: 0)
            let ready = poll(&descriptor, 1, max(1, Int32(remaining * 1000)))
            if ready < 0, errno != EINTR { return nil }
            if ready > 0, (descriptor.revents & Int16(POLLERR | POLLNVAL)) != 0 { return nil }
        }
    }

    /// 跑完整 MITM 数据路径。返回 false 表示不应再走原路径（握手已消费字节）。
    ///
    /// - Parameter dialUpstream: 到目标 host:port 的**明文**字节流（DIRECT 或代理）。
    func intercept(clientFD: Int32,
                   host: String,
                   port: UInt16,
                   localAddress: String? = nil,
                   remoteAddress: String? = nil,
                   country: String? = nil,
                   connectionRule: String? = nil,
                   connectionGroup: String? = nil,
                   connectionPolicy: String? = nil,
                   poolEgressID: String? = nil,
                   sourcePort: UInt16? = nil,
                   dialUpstream: @escaping @Sendable (String, UInt16,
                                                       String?) async throws -> ProxyStream) async -> Bool {
        guard isActive, let tlsServer else { return false }
        var processInfo: HelperProcessLookup.ProcessInfo? = nil
        if let sourcePort, sourcePort > 0 {
            processInfo = await HelperProcessLookup.lookupAsync(sourcePort: sourcePort, proto: 6)
            if processInfo == nil {
                // 突发时首次查询可能仅因在 lookupQueue 排队而超时；再等一轮，
                // 期间原查询若已完成会写入缓存，这次直接命中。
                processInfo = await HelperProcessLookup.lookupAsync(
                    sourcePort: sourcePort, proto: 6, timeoutMilliseconds: 600)
            }
        }
        let capture = captureSnapshot()
        var previewPolicy = self.capture.headerPolicy
        previewPolicy.enabled = true
        let context = MITMInterceptor.Context(
            host: host,
            port: port,
            tlsServer: tlsServer,
            tlsServerOwner: self,
            store: transactions,
            bodyStore: capture.1,
            headerStore: capture.2,
            previewHeaderPolicy: previewPolicy,
            capture: capture.0,
            rewrites: rewriteRules,
            breakpoints: breakpointRules,
            script: script,
            upstreamRootCA: upstreamRootCA,
            rules: httpRules,
            dialUpstream: dialUpstream,
            skipUpstreamVerify: skipUpstreamVerify,
            enableH2: mitm.h2,
            localAddress: localAddress,
            remoteAddress: remoteAddress,
            country: country,
            connectionRule: connectionRule,
            connectionGroup: connectionGroup,
            connectionPolicy: connectionPolicy,
            processName: processInfo?.name,
            processPath: processInfo?.path,
            processPID: processInfo.map { $0.pid },
            poolEgressID: poolEgressID,
            // 记账口径为目标域名 (host, port)；SNI 口径的熔断查询在
            // decideInterception 登记别名后命中同一状态（见 registerPinningAlias）。
            onClientHandshakeSuccess: { [weak self] in
                self?.recordPinningHandshakeSuccess(host: host, port: port)
            },
            onClientHandshakeFailure: { [weak self] error in
                self?.recordPinningHandshakeFailure(host: host, port: port, error: error)
            },
            log: { [log] message in log(message) })
        return await MITMInterceptor.run(clientFD: clientFD, context: context)
    }

    /// 导出当前 CA 为 PKCS#12（.p12）字节；优先使用显式配置路径，否则从共享容器证书 + Keychain 私钥打包。
    func exportPKCS12(password: String) -> Result<Data, Error> {
        if let certPath = mitm.caCertificatePath, let keyPath = mitm.caKeyPath {
            return Self.exportCAPKCS12(certURL: URL(fileURLWithPath: certPath),
                                       keyURL: URL(fileURLWithPath: keyPath),
                                       password: password)
        }
        guard let certPath = caCertificatePath else {
            return .failure(NSError(
                domain: MITMTLSErrorDomain, code: 1,
                userInfo: [NSLocalizedDescriptionKey: "尚未生成 MITM CA 证书"]))
        }
        return Self.exportCAPKCS12(certURL: URL(fileURLWithPath: certPath),
                                   keyURL: nil,
                                   password: password)
    }

    /// 从指定证书路径（+ 可选私钥文件路径或 Keychain）打包 .p12。
    static func exportCAPKCS12(certURL: URL,
                               keyURL: URL? = nil,
                               password: String) -> Result<Data, Error> {
        guard let certPEM = try? Data(contentsOf: certURL), !certPEM.isEmpty else {
            return .failure(NSError(
                domain: MITMTLSErrorDomain, code: 1,
                userInfo: [NSLocalizedDescriptionKey: "尚未生成 MITM CA 证书"]))
        }
        let keyPEM: Data
        if let keyURL, let fileKey = try? Data(contentsOf: keyURL), !fileKey.isEmpty {
            keyPEM = fileKey
        } else {
            let account = MITMRuntimeCAKeychain.account(forCertificate: certURL)
            switch MITMRuntimeCAKeychain.load(account: account) {
            case .success(let data?): keyPEM = data
            case .success(nil):
                return .failure(NSError(
                    domain: MITMTLSErrorDomain, code: 2,
                    userInfo: [NSLocalizedDescriptionKey: "未在 Keychain 找到 CA 私钥"]))
            case .failure(let error):
                return .failure(error)
            }
        }
        var error: NSError?
        guard let p12 = MITMTLSExportPKCS12(certPEM, keyPEM, password, "Flame MITM CA", &error) else {
            return .failure(error ?? NSError(
                domain: MITMTLSErrorDomain, code: 2,
                userInfo: [NSLocalizedDescriptionKey: "生成 .p12 失败"]))
        }
        return .success(p12)
    }

    /// 复用当前 MITM CA 为本机服务（如 HTTP API HTTPS）签发叶子证书并返回 `SecIdentity`。
    func makeServerTLSIdentity(hosts: [String]) -> SecIdentity? {
        let certURL: URL
        let keyURL: URL?
        if let certPath = mitm.caCertificatePath, let keyPath = mitm.caKeyPath {
            certURL = URL(fileURLWithPath: certPath)
            keyURL = URL(fileURLWithPath: keyPath)
        } else if let certPath = caCertificatePath {
            certURL = URL(fileURLWithPath: certPath)
            keyURL = nil
        } else {
            return nil
        }
        guard let certPEM = try? Data(contentsOf: certURL), !certPEM.isEmpty else {
            return nil
        }
        let keyPEM: Data
        if let keyURL, let fileKey = try? Data(contentsOf: keyURL), !fileKey.isEmpty {
            keyPEM = fileKey
        } else {
            let account = MITMRuntimeCAKeychain.account(forCertificate: certURL)
            guard case .success(let data?) = MITMRuntimeCAKeychain.load(account: account) else {
                return nil
            }
            keyPEM = data
        }
        let pass = UUID().uuidString
        var error: NSError?
        guard let p12 = MITMTLSExportLeafPKCS12(certPEM, keyPEM, hosts, pass, "Flame HTTP API", &error) else {
            return nil
        }
        var items: CFArray?
        let status = SecPKCS12Import(
            p12 as CFData,
            [kSecImportExportPassphrase as String: pass] as CFDictionary,
            &items
        )
        guard status == errSecSuccess,
              let list = items as? [[String: Any]],
              let first = list.first,
              let rawIdentity = first[kSecImportItemIdentity as String] else {
            return nil
        }
        return (rawIdentity as! SecIdentity)
    }

    // MARK: - CA 加载

    /// 确保证书与私钥都存在；返回私钥 PEM（自动生成时私钥进 Keychain）。
    ///
    /// 只补缺失的那一半会得到不匹配的 CA（证书和私钥来自两次生成），所以
    /// 任一侧缺失都必须整对重新生成；外层用 `X509_check_private_key` 校验，
    /// 错配会明确报错而不是等握手失败。
    ///
    /// 自动路径的私钥**不落盘**：证书是公开材料，留在文件里供用户安装信任；
    /// 私钥放 Keychain。旧版本写在共享容器里的 `ca-key.pem` 会在首次启动时
    /// 迁进 Keychain 并删除文件，保证已安装的信任不失效。显式配置
    /// `ca-key-path` 时仍按文件读取（由用户自己管理）。
    /// 从配置 `[MITM]` 的 `ca-p12`（Base64）+ `ca-passphrase` 导入 CA 证书与私钥，
    /// 写入共享容器 `ca-cert.pem` 与 Keychain；若内容与当前一致则跳过重复落盘。
    static func importCAPKCS12(p12Base64: String,
                               passphrase: String,
                               certURL: URL,
                               legacyKeyURL: URL,
                               log: @Sendable (String) -> Void) -> Result<(certPEM: Data, keyPEM: Data), Error> {
        let cleaned = p12Base64.filter { !$0.isWhitespace && !$0.isNewline }
        guard let p12Data = Data(base64Encoded: cleaned), !p12Data.isEmpty else {
            return .failure(NSError(
                domain: MITMTLSErrorDomain, code: 1,
                userInfo: [NSLocalizedDescriptionKey: "ca-p12 不是有效的 Base64 编码"]))
        }
        var error: NSError?
        guard let parsed = MITMTLSImportPKCS12(p12Data, passphrase, &error) as? [String: Data],
              let certPEM = parsed["certPEM"], !certPEM.isEmpty,
              let keyPEM = parsed["keyPEM"], !keyPEM.isEmpty else {
            return .failure(error ?? NSError(
                domain: MITMTLSErrorDomain, code: 2,
                userInfo: [NSLocalizedDescriptionKey: "解析 ca-p12 失败"]))
        }
        let fm = FileManager.default
        let account = MITMRuntimeCAKeychain.account(forCertificate: certURL)
        if let existingCert = try? Data(contentsOf: certURL),
           existingCert == certPEM,
           case .success(let existingKey?) = MITMRuntimeCAKeychain.load(account: account),
           existingKey == keyPEM {
            return .success((certPEM, keyPEM))
        }
        do {
            try fm.createDirectory(at: certURL.deletingLastPathComponent(),
                                   withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            try certPEM.write(to: certURL, options: .atomic)
            try MITMRuntimeCAKeychain.save(keyPEM, account: account)
            try? fm.removeItem(at: legacyKeyURL)
            log("已从配置 ca-p12 导入 MITM CA（私钥已存入 Keychain）：\(certURL.path)")
            return .success((certPEM, keyPEM))
        } catch {
            return .failure(error)
        }
    }

    /// 强制重新生成一对 MITM CA 证书（覆盖旧证书与 Keychain 私钥）。
    static func regenerateCA(certURL: URL,
                             legacyKeyURL: URL,
                             log: @Sendable (String) -> Void) -> Result<Void, Error> {
        let fm = FileManager.default
        let account = MITMRuntimeCAKeychain.account(forCertificate: certURL)
        MITMRuntimeCAKeychain.delete(account: account)
        try? fm.removeItem(at: certURL)
        try? fm.removeItem(at: legacyKeyURL)

        var error: NSError?
        guard let generated = MITMTLSGenerateCA(&error) as? [String: Data],
              let certPEM = generated["certPEM"],
              let keyDER = generated["keyDER"] else {
            return .failure(error ?? NSError(
                domain: MITMTLSErrorDomain, code: 1,
                userInfo: [NSLocalizedDescriptionKey: "生成 CA 证书失败"]))
        }
        let base64 = keyDER.base64EncodedString(options: [.lineLength64Characters,
                                                          .endLineWithLineFeed])
        let keyPEM = Data("-----BEGIN EC PRIVATE KEY-----\n\(base64)\n-----END EC PRIVATE KEY-----\n".utf8)
        do {
            try fm.createDirectory(at: certURL.deletingLastPathComponent(),
                                   withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            try certPEM.write(to: certURL, options: .atomic)
            try MITMRuntimeCAKeychain.save(keyPEM, account: account)
            log("已手动重新生成 MITM CA（私钥在 Keychain）：\(certURL.path)")
            return .success(())
        } catch {
            try? fm.removeItem(at: certURL)
            MITMRuntimeCAKeychain.delete(account: account)
            return .failure(error)
        }
    }

    private static func ensureCA(certURL: URL, legacyKeyURL: URL,
                                 issues: inout [ConfigIssue],
                                 log: @Sendable (String) -> Void) -> Data? {
        let fm = FileManager.default
        let account = MITMRuntimeCAKeychain.account(forCertificate: certURL)
        let hasCert = fm.fileExists(atPath: certURL.path)

        let storedKey: Data?
        switch MITMRuntimeCAKeychain.load(account: account) {
        case .success(let data):
            storedKey = data
        case .failure(let error):
            issues.append(.error("mitm.ca-keychain",
                                 "读取 CA 私钥失败（Keychain）：\(error.localizedDescription)"))
            return nil
        }

        if hasCert, let storedKey { return storedKey }

        // 旧版本把私钥写在共享容器：迁进 Keychain 后删文件，不改变 CA。
        if hasCert, storedKey == nil, fm.fileExists(atPath: legacyKeyURL.path) {
            if let data = try? Data(contentsOf: legacyKeyURL), !data.isEmpty {
                do {
                    try MITMRuntimeCAKeychain.save(data, account: account)
                    try? fm.removeItem(at: legacyKeyURL)
                    log("CA 私钥已从文件迁入 Keychain")
                    return data
                } catch {
                    issues.append(.error("mitm.ca-keychain",
                                         "CA 私钥迁入 Keychain 失败：\(error.localizedDescription)"))
                    return nil
                }
            }
        }

        if hasCert || storedKey != nil {
            log("CA 不完整（证书 \(hasCert) / Keychain 私钥 \(storedKey != nil)），重新生成一对")
        }
        MITMRuntimeCAKeychain.delete(account: account)
        try? fm.removeItem(at: certURL)
        try? fm.removeItem(at: legacyKeyURL)

        var error: NSError?
        guard let generated = MITMTLSGenerateCA(&error) as? [String: Data],
              let certPEM = generated["certPEM"],
              let keyDER = generated["keyDER"] else {
            issues.append(.error("mitm.ca-cert-path",
                                 "CA 生成失败：\(error?.localizedDescription ?? "unknown")"))
            return nil
        }
        // i2d_PrivateKey 对 EC 私钥输出 SEC1。
        let base64 = keyDER.base64EncodedString(options: [.lineLength64Characters,
                                                          .endLineWithLineFeed])
        let keyPEM = Data("-----BEGIN EC PRIVATE KEY-----\n\(base64)\n-----END EC PRIVATE KEY-----\n".utf8)
        do {
            try fm.createDirectory(at: certURL.deletingLastPathComponent(),
                                   withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            try certPEM.write(to: certURL, options: .atomic)
            try MITMRuntimeCAKeychain.save(keyPEM, account: account)
            log("已生成 MITM CA（私钥在 Keychain）：\(certURL.path)")
            return keyPEM
        } catch {
            issues.append(.error("mitm.ca-cert-path", "CA 保存失败：\(error.localizedDescription)"))
            // 不留半个 CA：证书和刚写入的 Keychain 项一起撤销。
            try? fm.removeItem(at: certURL)
            MITMRuntimeCAKeychain.delete(account: account)
            return nil
        }
    }

    private static func loadServer(certPath: String, keyPath: String,
                                   issues: inout [ConfigIssue]) -> UnsafeMutableRawPointer? {
        let url = URL(fileURLWithPath: certPath)
        guard url.isFileURL else {
            issues.append(.error("mitm.ca-cert-path", "不是文件路径：\(certPath)"))
            return nil
        }
        guard let certPEM = try? Data(contentsOf: url),
              let keyPEM = try? Data(contentsOf: URL(fileURLWithPath: keyPath)) else {
            issues.append(.error("mitm.ca-cert-path",
                                 "读取 CA 失败（证书：\(certPath)，私钥：\(keyPath)）"))
            return nil
        }
        return loadServer(certPEM: certPEM, keyPEM: keyPEM,
                          label: "\(certPath) + \(keyPath)", issues: &issues)
    }

    private static func loadServer(certPEM: Data, keyPEM: Data, label: String,
                                   issues: inout [ConfigIssue]) -> UnsafeMutableRawPointer? {
        var error: NSError?
        let server = MITMTLSCreateServerFromPEM(certPEM, keyPEM, &error)
        if server == nil {
            issues.append(.error("mitm.ca-cert-path",
                                 "CA 无法用于 MITM（\(label)）：\(error?.localizedDescription ?? "unknown")"))
        }
        return server
    }
}

/// 自动生成的 MITM CA 私钥在 Keychain 里的存取。
///
/// 为什么放 Keychain 而不是文件：私钥泄露可以伪造任意站点证书；共享容器
/// 里的 0600 文件只做到「同用户可读」，没有 Keychain 的访问控制。证书本身
/// 是公开材料，仍以 PEM 文件留在共享容器里供用户安装信任。
///
/// account 用证书文件路径：同一份 CA 目录对应同一把钥匙；自检用临时目录
/// 时也不会碰到用户真实的 CA。
enum MITMRuntimeCAKeychain {
    static let service = "com.alick.flame.mitm.ca"

    static func account(forCertificate certURL: URL) -> String {
        certURL.standardizedFileURL.path
    }

    static func load(account: String) -> Result<Data?, Error> {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return .success(nil) }
        guard status == errSecSuccess else {
            return .failure(error(status))
        }
        guard let data = item as? Data, !data.isEmpty else {
            return .failure(NSError(
                domain: NSOSStatusErrorDomain, code: Int(errSecDecode),
                userInfo: [NSLocalizedDescriptionKey: "Keychain 返回的私钥为空"]))
        }
        return .success(data)
    }

    static func save(_ keyPEM: Data, account: String) throws {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = keyPEM
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw error(status) }
    }

    static func delete(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }

    private static func error(_ status: OSStatus) -> NSError {
        let text = SecCopyErrorMessageString(status, nil) as String?
            ?? "OSStatus \(status)"
        return NSError(domain: NSOSStatusErrorDomain, code: Int(status),
                       userInfo: [NSLocalizedDescriptionKey: text])
    }
}
