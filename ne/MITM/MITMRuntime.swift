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
    /// 编译后的改写规则。
    private let rewriteRules: RewriteRuleSet?
    /// 最近事务。没有启用抓包也保留，用于「最近请求」列表。
    let transactions = TransactionStore()

    /// TLS 服务端句柄；nil 表示 MITM 不可用（配置错误/CA 缺失）。
    private let tlsServer: UnsafeMutableRawPointer?
    /// 抓包落盘根目录（会话目录在它下面）。nil 表示不抓 body/头。
    private let sessionsRoot: URL?
    /// 进行中的磁盘抓包会话。capture.enabled 时在初始化里自动开一个。
    private let captureRecorder: CaptureRecorder?
    /// 当前会话目录（`<sessionsRoot>/<name>`），供自检与 UI 展示。
    let captureSessionDirectory: URL?
    /// 自检/自签源站才允许跳过上游证书校验。生产路径必须是 false。
    private let skipUpstreamVerify: Bool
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
         skipUpstreamVerify: Bool = false,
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
        let compiledRewrites = rewrite.compiled()
        self.rewriteRules = compiledRewrites.isEmpty ? nil : compiledRewrites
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

        // 抓包：显式开启才落盘。顺序很重要——先开会话拿到目录，body/头
        // 的 store 再建在该会话目录下，这样「按会话浏览/删除」是一个整体。
        var recorder: CaptureRecorder?
        var sessionDirectory: URL?
        var bodyStore: BodyStore?
        var headerStore: HeaderStore?
        if let sessionsRoot, capture.enabled {
            // 先清过期会话（按会话名里的时间判断，不依赖目录 mtime）。
            _ = CaptureRecorder.purgeOldSessions(root: sessionsRoot,
                                                 keepingDays: capture.retentionDays)
            let created = CaptureRecorder(root: sessionsRoot, filter: capture.filter)
            if let meta = try? created.start(limits: capture.limits) {
                recorder = created
                let dir = sessionsRoot.appendingPathComponent(meta.name)
                sessionDirectory = dir
                if capture.isBodyCaptureEnabled {
                    bodyStore = BodyStore(root: dir.appendingPathComponent("bodies"),
                                          limits: capture.bodyLimits)
                }
                if capture.isHeaderCaptureEnabled {
                    headerStore = HeaderStore(root: dir.appendingPathComponent("headers"),
                                              policy: capture.headerPolicy)
                }
                log("抓包会话已开始：\(meta.name)")
            } else {
                issues.append(.error("capture.enabled", "抓包会话目录创建失败；本次只保留内存记录"))
            }
        }
        self.captureRecorder = recorder
        self.captureSessionDirectory = sessionDirectory
        self.bodyStore = bodyStore
        self.headerStore = headerStore
        self.skipUpstreamVerify = skipUpstreamVerify

        self.issues = issues
        if !issues.isEmpty {
            log("MITM 配置问题 \(issues.count) 条："
                + issues.map(\.description).joined(separator: "；"))
        }
        log(server != nil ? "MITM 已启用（\(mitm.hostname.count) 条解密规则）"
                          : "MITM 未启用")
    }

    deinit {
        // 会话在隧道停止时收尾：写最终 meta.json（结束原因 stopped）。
        captureRecorder?.stop()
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
        guard tlsServer != nil else { return .passthrough("MITM 未启用") }
        guard let data = Self.peekPrefix(clientFD: clientFD, timeout: timeout) else {
            return .passthrough("未收到 ClientHello")
        }
        switch ClientHelloParser.parse(data) {
        case .hello(let hello):
            if hello.hasECH {
                // ECH 隐藏真实 SNI，无法为未知域名签证书。
                return .passthrough("ClientHello 带 ECH，看不到真实 SNI")
            }
            guard let sni = hello.serverName else {
                return .passthrough("ClientHello 没有 SNI")
            }
            // 按 SNI 再确认一次：目标域名来自 fake-IP，SNI 才是客户端真正要
            // 访问的主机。两者不一致时以 SNI 为准，避免解密不该解密的站点。
            guard mitm.hostList.shouldIntercept(host: sni, port: port) else {
                return .passthrough("SNI \(sni) 不在解密名单")
            }
            guard hello.supportsHTTP11 else {
                let alpn = hello.alpn.isEmpty ? "无 ALPN" : hello.alpn.joined(separator: ",")
                // 首期 MITM 只实现 HTTP/1.1 服务端；只给 h2 的客户端必须透传，
                // 而不是被我们拒掉握手。
                return .passthrough("客户端不支持 HTTP/1.1（ALPN=\(alpn)）")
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

    /// 用 `MSG_PEEK` 读连接开头的字节，读完不消费。
    ///
    /// 只读到能判断出结果为止；上限 16 KiB（SNI/ALPN 在 ClientHello 前部，
    /// 后量子 key share 会把整体撑大，但扩展区仍在前面）。
    private static func peekPrefix(clientFD: Int32, timeout: TimeInterval) -> Data? {
        let deadline = Date().addingTimeInterval(timeout)
        let bufferSize = 16 * 1024
        while true {
            var buffer = [UInt8](repeating: 0, count: bufferSize)
            let count = recv(clientFD, &buffer, buffer.count, MSG_PEEK | MSG_DONTWAIT)
            if count > 0 {
                let data = Data(buffer[0..<count])
                // 已经有结论（或明显不够）就返回；needMore 继续等更多字节。
                switch ClientHelloParser.parse(data) {
                case .needMore:
                    if data.count >= bufferSize { return data }
                default:
                    return data
                }
            } else if count == 0 {
                return nil       // 对端已关闭
            }
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                return count > 0 ? Data(buffer[0..<count]) : nil
            }
            var descriptor = pollfd(fd: clientFD, events: Int16(POLLIN), revents: 0)
            let ready = poll(&descriptor, 1, Int32(remaining * 1000))
            if ready < 0, errno != EINTR { return nil }
        }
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
            capture: captureRecorder,
            rewrites: rewriteRules,
            rules: httpRules,
            dialUpstream: dialUpstream,
            skipUpstreamVerify: skipUpstreamVerify,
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
