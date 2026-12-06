import Foundation
import FlameShared
import Combine

/// 纯 Swift 核心引擎：登录 / 会话 / 资源策略 / 状态机
/// 主引擎：登录 / 会话 / 策略 / 代理生命周期。
/// `@unchecked Sendable`：定时器与 async 任务需把 self 带进 Task；
/// 所有 @Published 更新都切回主队列，符合「外部串行化」前提。
final class Engine: ObservableObject, @unchecked Sendable {
    @Published var state = "login_required"   // login_required|scanning|checking|connected|offline
    @Published var username = ""
    @Published var sessionOK = false
    @Published var loginError = ""
    @Published var qrURL = ""
    @Published var qrTS: Int64 = 0

    let logChanged = PassthroughSubject<Void, Never>()

    let cfgPath: String
    private(set) var cfg: SDPConfig
    private(set) var api: SDPApiClient
    let store = RuleStore()
    private(set) var token: String?
    private var serverInfo: [String: Any]?

    private var pollTask: Task<Void, Never>?
    private var scannedAt: Int64?
    private let scanLock = NSLock()
    private var sessionTimer: DispatchSourceTimer?
    private let logLock = NSLock()
    private var logs: [String] = []
    private let logIOQueue = DispatchQueue(label: "com.infogo.sdp.engine.log", qos: .utility)

    init(cfgPath: String = SDPConfig.defaultPath) {
        self.cfgPath = cfgPath
        self.cfg = (try? SDPConfig.load(path: cfgPath)) ?? SDPConfig(
            gateway: "122.191.10.77:27442,122.191.10.77:37442,122.191.10.77:47442",
            serverName: "sdp.cscec5b.com.cn",
            serverBase: "https://sdp.cscec5b.com.cn:17441",
            deviceID: "888499",
            token: nil, tokenTimestamp: nil,
            listen: "127.0.0.1:11095", httpListen: "127.0.0.1:11096",
            uiListen: "127.0.0.1:28181",
            resources: nil, learnedResources: nil, directDomains: nil)
        self.api = SDPApiClient(base: cfg.serverBase, token: cfg.token)
        self.token = (cfg.token?.isEmpty == false) ? cfg.token : nil
        api.token = token
        store.setConfigResources(cfg.resources ?? [])
    }

    func logsSnapshot() -> [String] {
        logLock.lock(); defer { logLock.unlock() }
        return logs
    }

    func log(_ s: String) {
        let now = Date()
        logIOQueue.async { [weak self] in
            guard let self else { return }
            let line = "\(Self.df.string(from: now)) \(s)"
            self.logLock.lock()
            self.logs.append(line)
            if self.logs.count > 300 { self.logs.removeFirst(self.logs.count - 300) }
            self.logLock.unlock()
            self.appendToFile(line)
            self.logChanged.send(())
        }
    }

    private var logPath: String {
        // 日志与配置同目录（App Group 容器内）
        let dir = (cfgPath as NSString).deletingLastPathComponent
        return (dir.isEmpty ? SharedStore.configPath : dir + "/app.log")
    }

    private var logFileBytes = -1
    private let logFileLimit = 5 * 1024 * 1024

    private func appendToFile(_ line: String) {
        let path = logPath
        let fm = FileManager.default
        if logFileBytes < 0 {
            logFileBytes = (try? fm.attributesOfItem(atPath: path))?[.size] as? Int ?? 0
        }
        if logFileBytes > logFileLimit {
            // 超过 5MB 滚动：保留一份 .1，过大则直接清掉
            let backup = path + ".1"
            try? fm.removeItem(atPath: backup)
            if logFileBytes > logFileLimit * 2 {
                try? fm.removeItem(atPath: path)
            } else {
                try? fm.moveItem(atPath: path, toPath: backup)
            }
            logFileBytes = 0
        }
        let data = Data((line + "\n").utf8)
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile(); h.write(data); h.closeFile()
        } else {
            try? data.write(to: URL(fileURLWithPath: path))
        }
        logFileBytes += data.count
    }

    static let df: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy/MM/dd HH:mm:ss"
        return f
    }()

    // MARK: - 启动

    func start() async {
        if token != nil {
            let ok = await checkSession()
            if ok {
                SharedToken.clearExpired()
                state = "connected"
                sessionOK = true
                await fetchPolicyForDisplay()
                startTimers()
                log("[会话] 已连接")
                return
            }
            SharedToken.markExpired(reason: "startup_check")
            log("[会话] token 失效，需要重新扫码")
        }
        state = "login_required"
    }

    private func startTimers() {
        stopTimers()
        let queue = DispatchQueue(label: "sdp.timers")

        let st = DispatchSource.makeTimerSource(queue: queue)
        st.schedule(deadline: .now() + 60, repeating: 60)
        st.setEventHandler { [weak self] in
            guard let self = self else { return }
            Task { await self.checkSession() }
        }
        st.resume()
        sessionTimer = st

        // 企业资源表已迁到 NE（PolicyRefresher）：它是数据面依赖，必须随
        // 隧道常驻。主 App 再拉一次只会与 NE 争着写，且主 App 退出后就断。
        // 界面需要条数时读 state.json（NE 写的）。
    }

    private func stopTimers() {
        sessionTimer?.cancel(); sessionTimer = nil
    }

    // MARK: - 登录

    /// 准备登录页并返回二维码 URL
    func beginLogin() async -> String? {
        loginError = ""
        do {
            let info = try await api.serverInfo()
            serverInfo = info
            let url = makeQRURL(info: info)
            state = "scanning"
            await startPoll(ts: qrTS)
            log("[界面] 登录二维码已生成")
            return url
        } catch {
            loginError = Self.readable(error)
            // 失败也留在扫码页：用户点了「重新登录」就是要回到这里看二维码，
            // 停在表单页会让人以为按钮没反应。二维码拿不到时页面显示错误，
            // 顶部「刷新」会重新走一遍 beginLogin。
            state = "scanning"
            log("[界面] 登录失败: \(Self.readable(error))")
            return nil
        }
    }

    func refreshQR() async -> String? {
        loginError = ""
        pollTask?.cancel()
        guard serverInfo != nil else { return await beginLogin() }
        _ = refreshQRInternal()
        state = "scanning"
        await startPoll(ts: qrTS)
        return qrURL
    }

    private func makeQRURL(info: [String: Any]) -> String {
        let ts = Int64(Date().timeIntervalSince1970 * 1000)
        qrTS = ts
        let control: String = (info["ControlUrl"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? cfg.serverBase
        let redirect = "\(control)/access/1.0/linux/json/wework/user?deviceid=\(cfg.deviceID)&time=\(ts)&zjt=1"
        let zjt = info["ZJTConfig"] as? [String: Any] ?? [:]
        let portal = (zjt["url"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "https://portal.cscec.com"
        let corpId = (zjt["corpId"] as? String) ?? ""
        let agentId = (zjt["agentid"] as? String) ?? ""
        let escaped = redirect.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? redirect
        let url = "\(portal)/wwopen/sso/qrConnect?appid=\(corpId)&agentid=\(agentId)&redirect_uri=\(escaped)&state=&login_type=jssdk&t=\(ts + 5)"
        qrURL = url
        return url
    }

    private func startPoll(ts: Int64) async {
        pollTask?.cancel()
        scanLock.withLock { scannedAt = nil }
        pollTask = Task { [weak self] in
            guard let self = self else { return }
            var currentTS = ts
            var started = Self.nowMillis()
            while !Task.isCancelled {
                guard self.state == "scanning" else { return }

                if let (wecomToken, user) = await self.pollScan(ts: currentTS) {
                    self.state = "checking"
                    let ok = await self.finishLogin(wecomToken: wecomToken, username: user)
                    if ok { return }
                    self.state = "scanning"
                }

                let now = Self.nowMillis()
                let notified = self.scanLock.withLock { self.scannedAt }

                var refresh = false
                var reason = ""
                if let notified = notified, now - notified > 20_000 {
                    refresh = true
                    reason = "已收到扫码回传但轮询未成功，刷新二维码"
                }
                if now - started > 120_000 {
                    refresh = true
                    reason = "二维码已自动刷新（2 分钟）"
                }
                if refresh {
                    self.log("[界面] \(reason)")
                    self.loginError = ""
                    self.refreshQRInternal()
                    currentTS = self.qrTS
                    started = now
                    self.scanLock.withLock { self.scannedAt = nil }
                }
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    static func nowMillis() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// 用缓存的 serverInfo 重新生成二维码
    @discardableResult
    private func refreshQRInternal() -> Bool {
        guard let info = serverInfo else { return false }
        _ = makeQRURL(info: info)
        return true
    }

    /// QR 页面被重定向到 SDP 服务端时调用（说明已扫码）
    func onScanned() async {
        guard state == "scanning" else { return }
        scanLock.withLock { scannedAt = Self.nowMillis() }
        log("[扫码] 检测到扫码跳转")
    }

    private func pollScan(ts: Int64) async -> (String, String)? {
        do {
            let r = try await api.call(method: "POST", path: "/access/1.0/linux/json/wework/user",
                                       params: ["action": "check", "deviceid": cfg.deviceID, "time": "\(ts)"])
            guard r.errCode == "0", let d = r.data as? [String: Any] else { return nil }
            let st = (d["state"] as? Bool) ?? false
            if st, let tok = d["token"] as? String {
                let user = (d["username"] as? String) ?? ""
                log("[扫码] 轮询成功 user=\(user) token长度=\(tok.count) ts=\(ts)")
                return (tok, user)
            }
        } catch {
            log("[扫码] 轮询失败: \(error)")
        }
        return nil
    }

    func finishLogin(wecomToken: String, username: String) async -> Bool {
        guard let info = serverInfo, let pub = info["pubKey"] as? String else {
            loginError = "缺少公钥"
            return false
        }
        guard let enc = RSA.encryptPKCS1(plain: Data(wecomToken.utf8), pemPublicKey: pub) else {
            loginError = "RSA 加密失败"
            return false
        }
        let encB64 = enc.base64EncodedString()
        let userNameB64 = Data(username.utf8).base64EncodedString()
        log("[登录] auth 请求 user=\(username) userB64=\(userNameB64) pwB64长度=\(encB64.count) deviceid=\(cfg.deviceID)")
        do {
            let r = try await api.call(method: "POST", path: "/access/1.0/linux/json/auth/index", params: [
                "type": "User", "user_name": userNameB64, "password": encB64,
                "weworkqrlogin": "1", "zjt": "1", "deviceid": cfg.deviceID,
                "autoAuth": "0", "hintOver": "0", "idp": "", "isRecord": "1",
                "remoteIp": "", "tokenId": "",
            ])
            if r.errCode != "0" {
                let raw = String(data: r.raw.prefix(400), encoding: .utf8) ?? ""
                log("[登录] auth 响应 errcode=\(r.errCode) errmsg=\(r.errMsg) raw=\(raw)")
            }
            guard r.errCode == "0", let d = r.data as? [String: Any], let tok = d["Token"] as? String else {
                loginError = "认证失败: \(r.errCode) \(r.errMsg)"
                log("[登录] \(loginError)")
                return false
            }
            token = tok
            api.token = tok
            cfg.token = tok
            try? cfg.save(path: cfgPath)
            SharedToken.write(tok)
            SharedToken.clearExpired()
            self.username = (d["UserName"] as? String) ?? username
            // 与 Go 版一致：登录后上报 check/success 并拉取网关列表
            let deviceID = (d["DeviceID"] as? String) ?? cfg.deviceID
            let roleID = (d["RoleID"] as? String) ?? ""
            _ = try? await api.call(method: "POST", path: "/access/1.0/linux/json/check/success",
                                    params: ["deviceid": deviceID, "roleid": roleID,
                                             "policyid": "3", "sceneid": "3"])
            _ = try? await api.call(method: "POST", path: "/access/1.0/linux/json/ZtpGateway/getGateway",
                                    params: [:])
            log("[界面] 扫码登录成功: \(self.username)")
            state = "connected"
            sessionOK = true
            await fetchPolicyForDisplay()
            startTimers()
            return true
        } catch {
            loginError = "认证异常: \(Self.readable(error))"
            log("[登录] \(loginError)")
            return false
        }
    }

    /// 把错误转成一句人能看懂的话。
    ///
    /// 不能直接用 `"\(error)"`：底层错误里常带服务端返回的整个 JSON 正文
    /// （形如 `{errCode:0, errMsg:..., data:{...}}`），整段丢进界面会变成
    /// 一屏乱码般的 JSON，用户完全无法理解，也遮住了本来该显示的二维码。
    static func readable(_ error: Error) -> String {
        // 我们自己的错误类型都有可读描述，优先用它
        if let e = error as? HTTPError { return e.description }
        if let e = error as? GatewayError { return e.description }
        let text = error.localizedDescription
        // 兜底：正文过长时截断，避免把整段 JSON 顶到界面上
        let limit = 120
        if text.count > limit {
            return String(text.prefix(limit)) + "…"
        }
        return text
    }

    // MARK: - 会话 / 策略

    @discardableResult
    func checkSession() async -> Bool {
        guard token != nil else { return false }
        do {
            let r = try await api.call(method: "POST", path: "/access/1.0/linux/json/device/netStatus",
                                       params: ["deviceId": cfg.deviceID])
            var sessionStatus = ""
            if r.errCode == "0", let d = r.data as? [String: Any] {
                sessionStatus = (d["SessionStatus"] as? String) ?? ""
                if let newToken = d["Token"] as? String, !newToken.isEmpty, newToken != token {
                    token = newToken; api.token = newToken; cfg.token = newToken
                    try? cfg.save(path: cfgPath)
                    // 必须同步给 NE：续期现在由 NE 主导（主 App 退出后仍继续），
                    // 这里写文件保证两边看到同一个 token。不写的话主 App 续到
                    // 新值、NE 还在用旧的，两边各自判断「自己才是最新的」。
                    SharedToken.write(newToken)
                    log("[会话] Token 已续期")
                }
                if let name = d["userName"] as? String, !name.isEmpty { username = name }
            }
            // 用资源接口验证 token 有效性
            let tr = try await api.call(method: "POST", path: "/access/1.0/linux/json/ztpResource/list",
                                        params: ["deviceid": cfg.deviceID, "listType": "0", "queryStr": ""])
            let tokenValid = tr.errCode != "21120055"
            let ok = (sessionStatus == "0" || sessionStatus == "8") && tokenValid
            if ok {
                SharedToken.clearExpired()
            } else {
                SharedToken.markExpired(reason: "session_check")
            }
            log("[会话] 检查: \(ok ? "正常" : "失效")")
            DispatchQueue.main.async {
                if self.sessionOK != ok { self.sessionOK = ok }
                if ok {
                    if self.state == "offline" || self.state == "login_required" { self.state = "connected" }
                } else if self.state == "connected" {
                    self.state = "offline"
                    self.log("[会话] 已过期，需要重新登录")
                }
            }
            return ok
        } catch {
            log("[会话] 检查失败: \(error)")
            if String(describing: error).contains("21120055") {
                SharedToken.markExpired(reason: "21120055")
                DispatchQueue.main.async {
                    self.sessionOK = false
                    if self.state == "connected" {
                        self.state = "offline"
                        self.log("[会话] 已过期，需要重新登录")
                    }
                }
            }
            return false
        }
    }

    /// 主 App 侧的首次拉取，仅用于登录后立刻填充界面列表。
    ///
    /// **不参与数据面**：真正生效的资源表由 NE 的 PolicyRefresher 维护。
    /// 这里拉到的结果只喂 UI，不写 ne-config.json——否则会覆盖 NE 自己维护的表。
    func fetchPolicyForDisplay() async {
        guard let token = token, !token.isEmpty else { return }
        do {
            let r = try await api.call(method: "GET", path: "/access/2.0/linux/json/resource/distributeConfig",
                                       params: ["deviceid": cfg.deviceID])
            guard r.errCode == "0", let d = r.data as? [String: Any],
                  let policyArr = d["appPolicy"] as? [[String: Any]] else {
                log("[资源] 策略表解析失败")
                return
            }
            var out: [Rule] = []
            var seen = Set<String>()
            for p in policyArr {
                let resid = (p["resID"] as? String) ?? ""
                if resid.isEmpty { continue }
                for key in ["resDomainContent", "resIpContent"] {
                    guard let content = p[key] as? String, !content.isEmpty else { continue }
                    for item in Self.parsePolicyEntries(content) {
                        let k = "\(item.host)|\(resid)|\(item.ports)"
                        if seen.insert(k).inserted {
                            out.append(Rule(pattern: item.host, resid: resid, ports: item.ports))
                        }
                    }
                }
            }
            store.replacePolicy(out)
            for (host, resid) in (cfg.learnedResources ?? [:]) {
                store.addLearned(host: host, resid: resid)
            }
            log("[资源] 策略表 \(out.count) 条")
        } catch {
            log("[资源] 拉取失败: \(error)")
        }
    }

    struct PolicyItem { let host: String; let ports: String }

    static func parsePolicyEntries(_ s: String) -> [PolicyItem] {
        var out: [PolicyItem] = []
        for chunk in s.components(separatedBy: "##") {
            var c = chunk.trimmingCharacters(in: .whitespaces)
            if c.isEmpty { continue }
            var host = c
            var ports = ""
            // 一条记录可能是 `域名/端口`、`IP/端口`，也可能是 `CIDR` 甚至
            // `CIDR/端口`。只按第一个 "/" 切会把 `10.240.0.0/12` 切成
            // host=10.240.0.0 ports=12，整个网段就丢了——这正是「企业内网
            // 只有个别 IP 能走 SDP」的原因。
            let slashes = c.filter { $0 == "/" }.count
            if slashes >= 2, let first = c.firstIndex(of: "/"),
               let second = c[c.index(after: first)...].firstIndex(of: "/") {
                host = String(c[..<second]).trimmingCharacters(in: .whitespaces)
                ports = String(c[c.index(after: second)...]).trimmingCharacters(in: .whitespaces)
            } else if let idx = c.firstIndex(of: "/") {
                let lhs = String(c[..<idx]).trimmingCharacters(in: .whitespaces)
                let rhs = String(c[c.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
                // IPv4 后面 1~2 位且 ≤32 的数字：当成掩码（CIDR）。
                // 端口 1~32 在企业内网资源里几乎不会出现，这样判不会误伤
                // 常见的 443/5432/8080。
                if PublicDNS.isIPv4(lhs),
                   (1...2).contains(rhs.utf8.count),
                   rhs.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }),
                   let mask = Int(rhs), mask <= 32 {
                    host = "\(lhs)/\(rhs)"
                    ports = ""
                } else {
                    host = lhs
                    ports = rhs
                }
            }
            var fields = host.split(separator: " ").map(String.init)
            if let last = fields.last?.uppercased(), ["TCP", "UDP", "ALL"].contains(last) {
                fields.removeLast()
            }
            host = fields.joined(separator: " ").trimmingCharacters(in: .whitespaces)
            if !host.isEmpty { out.append(PolicyItem(host: host, ports: ports)) }
        }
        return out
    }

    // MARK: - 退出登录

    func markOfflineFromNE() {
        DispatchQueue.main.async {
            guard self.sessionOK || self.state == "connected" else { return }
            self.sessionOK = false
            if self.state == "connected" {
                self.state = "offline"
            }
            self.log("[会话] 扩展检测到 token 已失效，需要重新登录")
        }
    }

    func logout() async {
        pollTask?.cancel()
        token = nil
        api.token = nil
        cfg.token = ""
        try? cfg.save(path: cfgPath)
        stopTimers()
        state = "login_required"
        sessionOK = false
        log("[退出] 已断开连接")
    }

}
