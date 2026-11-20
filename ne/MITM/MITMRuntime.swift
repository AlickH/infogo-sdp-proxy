import Foundation

/// MITM 子系统的运行时：把配置、CA、TLS 服务端、抓包存储组装成数据面可用的对象。
///
/// ## 谁是唯一的写者
///
/// 主 App 负责生成 CA 并写进共享容器（PEM 文件，权限 0600），同时也把
/// `ne-config.json` 里的 `mitm` / `capture` / `rewrite` 段写好。NE 只读：
/// 这里不生成证书、不弹窗、不改系统信任。
///
/// ## 为什么运行时失败要“降级成关闭”而不是报错中断
///
/// CA 没装、信任没生效、配置写了一半——这些都不该让隧道起不来。任何一步
/// 失败都记日志并让 `isActive == false`，流量按原路径走（等价于没开 MITM）。
/// 但**用户必须能看到原因**：`issues` 由上层写进 state.json。
final class MITMRuntime: @unchecked Sendable {
    /// 解析后的配置。
    let mitm: MITMConfig
    let capture: CaptureConfig
    let rewrite: RewriteConfig
    /// 编译后的 HTTP 规则（UA / URL-REGEX）。
    let httpRules: HTTPRuleEngine.Compiled?
    /// 最近事务。没有启用抓包也保留，用于「最近请求」列表。
    let transactions = TransactionStore()

    /// TLS 服务端句柄；nil 表示 MITM 不可用（配置错误/CA 缺失）。
    private let tlsServer: UnsafeMutableRawPointer?
    /// 抓包落盘根目录（会话目录在它下面）。nil 表示不抓 body/头。
    private let sessionsRoot: URL?
    private let bodyStore: BodyStore?
    private let headerStore: HeaderStore?
    private let log: @Sendable (String) -> Void

    /// 配置问题，原样交给主 App 展示。
    let issues: [ConfigIssue]

    /// MITM 是否真的能工作。false 时调用方走原路径。
    var isActive: Bool { tlsServer != nil }

    // MARK: - 构造

    /// - Parameters:
    ///   - cfg: `ne-config.json` 的完整字典。
    ///   - ruleLines: profile 的规则原文（用于提取 `USER-AGENT` / `URL-REGEX`）。
    ///   - sessionsRoot: 抓包会话根目录；nil 表示不落盘（只留内存最近事务）。
    init(cfg: [String: Any],
         ruleLines: [String],
         sessionsRoot: URL?,
         log: @escaping @Sendable (String) -> Void) {
        self.log = log
        var issues: [ConfigIssue] = []

        let (mitm, mitmIssues) = MITMConfig.parse(cfg["mitm"] as? [String: Any])
        let (capture, captureIssues) = CaptureConfig.parse(cfg["capture"] as? [String: Any])
        let (rewrite, rewriteIssues) = RewriteConfig.parse(cfg["rewrite"])
        issues.append(contentsOf: mitmIssues)
        issues.append(contentsOf: captureIssues)
        issues.append(contentsOf: rewriteIssues)

        self.mitm = mitm
        self.capture = capture
        self.rewrite = rewrite
        self.sessionsRoot = sessionsRoot

        let (compiled, ruleErrors) = HTTPRuleEngine.compile(lines: ruleLines)
        self.httpRules = compiled.isEmpty ? nil : compiled
        for error in ruleErrors {
            issues.append(.error("rules.http", error.description))
        }
        // 改写规则配了但 host 不在解密名单：明确告诉用户“这条不会生效”。
        for rule in rewrite.unreachable(mitm: mitm) {
            issues.append(.warning("rewrite.\(rule.id)",
                                   "host 不在 MITM 解密名单里，这条改写不会生效"))
        }

        // CA：由主 App 写在共享容器，路径来自配置。任一缺失就整体关闭。
        var server: UnsafeMutableRawPointer?
        if mitm.enabled {
            if let certPath = mitm.caCertificatePath, let keyPath = mitm.caKeyPath {
                server = Self.loadServer(certPath: certPath, keyPath: keyPath,
                                         issues: &issues, log: log)
            } else {
                issues.append(.error("mitm.ca-cert-path",
                                     "MITM 已启用但缺少 CA 证书/私钥路径；MITM 不会生效"))
            }
        }
        self.tlsServer = server

        // 抓包存储：只有显式开启才创建，避免默认在磁盘上留文件。
        if let sessionsRoot, capture.enabled {
            let body = capture.isBodyCaptureEnabled
                ? BodyStore(root: sessionsRoot.appendingPathComponent("bodies"),
                            limits: capture.bodyLimits)
                : nil
            let header = capture.isHeaderCaptureEnabled
                ? HeaderStore(root: sessionsRoot.appendingPathComponent("headers"),
                              policy: capture.headerPolicy)
                : nil
            self.bodyStore = body
            self.headerStore = header
        } else {
            self.bodyStore = nil
            self.headerStore = nil
        }

        self.issues = issues
        if !issues.isEmpty {
            log("MITM 配置问题 \(issues.count) 条："
                + issues.map(\.description).joined(separator: "；"))
        }
        log(server != nil ? "MITM 已启用（\(mitm.hostname.count) 条解密规则）"
                          : "MITM 未启用")
    }

    deinit {
        if let tlsServer { MITMTLSFreeServer(tlsServer) }
    }

    // MARK: - 数据面

    /// 这条连接是否要 MITM。
    ///
    /// 只按 host list 判断，不依赖 SNI：目标域名来自 fake-IP 反查（或 SOCKS
    /// 请求里的域名），客户端随后发的 SNI 一般与它一致。真正的 SNI 在握手时
    /// 由证书签发回调使用。
    func shouldIntercept(host: String, port: UInt16) -> Bool {
        guard let tlsServer else { return false }
        return mitm.shouldIntercept(host: host, port: port)
    }

    /// 跑完整 MITM 数据路径。返回 false 表示不应再走原路径（握手已消费字节）。
    ///
    /// - Parameter dialUpstream: 到目标 host:port 的**明文**字节流（DIRECT 或代理）。
    func intercept(clientFD: Int32,
                   host: String,
                   port: UInt16,
                   dialUpstream: @escaping @Sendable (String, UInt16) async throws -> ProxyStream) async -> Bool {
        guard let tlsServer else { return false }
        let context = MITMInterceptor.Context(
            host: host,
            port: port,
            tlsServer: tlsServer,
            store: transactions,
            bodyStore: bodyStore,
            headerStore: headerStore,
            rules: httpRules,
            dialUpstream: dialUpstream,
            skipUpstreamVerify: false,
            log: { [log] message in log(message) })
        return await MITMInterceptor.run(clientFD: clientFD, context: context)
    }

    // MARK: - CA 加载

    private static func loadServer(certPath: String, keyPath: String,
                                   issues: inout [ConfigIssue],
                                   log: @Sendable (String) -> Void) -> UnsafeMutableRawPointer? {
        let url = URL(fileURLWithPath: certPath)
        guard url.isFileURL else {
            issues.append(.error("mitm.ca-cert-path", "不是文件路径：\(certPath)"))
            return nil
        }
        guard let certPEM = try? Data(contentsOf: URL(fileURLWithPath: certPath)),
              let keyPEM = try? Data(contentsOf: URL(fileURLWithPath: keyPath)) else {
            issues.append(.error("mitm.ca-cert-path",
                                 "读取 CA 失败（证书：\(certPath)，私钥：\(keyPath)）"))
            return nil
        }
        var error: NSError?
        let server = MITMTLSCreateServerFromPEM(certPEM, keyPEM, &error)
        if server == nil {
            issues.append(.error("mitm.ca-cert-path",
                                 "CA 无法用于 MITM：\(error?.localizedDescription ?? "unknown")"))
        }
        return server
    }
}
