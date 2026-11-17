import Foundation

/// 企业内网资源表的拉取与维护。
///
/// ## 为什么在 NE
///
/// 这张表把「域名 / IP / 网段」映射到 `resid`——网关只认 resid，不认域名。
/// 没有它，SDP 对所有目标都会 `badConfig: 无可用路由`。它属于**数据面依赖**，
/// 不是界面数据，所以必须由 NE 自己维护。
///
/// 之前它在主 App 的 `Engine.fetchPolicy()` 里，由 UI 每 600 秒拉一次，
/// 再经 `buildNEConfig()` 写进 ne-config.json 让 NE 读。主 App 一退出这条链
/// 就断了：企业新增的内网资源访问不到，而已有的还能用——这种「部分失效」
/// 比全断更难察觉。
///
/// ## 与主 App 的分工
///
/// NE 拉取并更新自己的 `RuleStore`，把结果（资源条数、更新时间）写进
/// `state.json`；主 App 只读状态文件展示，不再参与资源表的获取。
final class PolicyRefresher: @unchecked Sendable {
    static let shared = PolicyRefresher()

    /// 资源表变化不快，10 分钟一次足够。
    ///
    /// 与主 App 原先的 `policyTimer` 同频。更快没有意义：服务端
    /// distributeConfig 本身就是按分钟级下发的。
    private static let interval: TimeInterval = 600

    private let lock = NSLock()
    private var timer: DispatchSourceTimer?
    private var started = false

    /// 已生效的资源条数，供状态上报。
    private(set) var ruleCount = 0
    private(set) var lastUpdated: Date?

    private init() {}

    // MARK: - 生命周期

    func start() {
        lock.lock()
        guard !started else { lock.unlock(); return }
        started = true
        lock.unlock()

        let t = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        // 首次延迟 15 秒：NE 刚起来时网络与 DNS 都在初始化，立刻拉必然失败。
        // 主 App 当年的实测是所有源都返回 0。
        t.schedule(deadline: .now() + 15, repeating: Self.interval)
        t.setEventHandler { [weak self] in
            self?.tick()
        }
        t.resume()

        lock.lock(); timer = t; lock.unlock()
        Diag.log("policy", "资源表定时器已启动（每 \(Int(Self.interval)) 秒）")
    }

    func stop() {
        lock.lock()
        guard started else { lock.unlock(); return }
        started = false
        let t = timer
        timer = nil
        lock.unlock()
        t?.cancel()
        Diag.log("policy", "资源表定时器已停止")
    }

    private func tick() {
        Task {
            do {
                let count = try await refreshOnce()
                Diag.log("policy", "资源表 \(count) 条")
            } catch {
                // 失败保留旧表：网络抖动时清空会让所有 SDP 目标立刻失效，
                // 比继续用一份稍旧的表糟糕得多。
                Diag.log("policy", "拉取失败：\(error.localizedDescription)")
            }
        }
    }

    // MARK: - 拉取

    /// 执行一次拉取，返回生效后的规则条数。
    @discardableResult
    func refreshOnce() async throws -> Int {
        let login = Self.readLoginConfig()
        let serverBase = login["server_base"] ?? ""
        let deviceID = login["device_id"] ?? ""
        let token = SharedToken.read() ?? ""
        guard !serverBase.isEmpty, !deviceID.isEmpty, !token.isEmpty else {
            throw PolicyError.incompleteConfig
        }

        let api = SDPApiClient(base: serverBase, token: token)
        let resp = try await api.call(
            method: "GET",
            path: "/access/2.0/linux/json/resource/distributeConfig",
            params: ["deviceid": deviceID])
        guard resp.errCode == "0",
              let d = resp.data as? [String: Any],
              let policyArr = d["appPolicy"] as? [[String: Any]] else {
            throw PolicyError.badResponse(resp.errMsg)
        }

        var out: [Rule] = []
        var seen = Set<String>()
        for p in policyArr {
            let resid = (p["resID"] as? String) ?? ""
            if resid.isEmpty { continue }
            for key in ["resDomainContent", "resIpContent"] {
                guard let content = p[key] as? String, !content.isEmpty else { continue }
                for item in PolicyRefresher.parseEntries(content) {
                    let k = "\(item.host)|\(resid)|\(item.ports)"
                    if seen.insert(k).inserted {
                        out.append(Rule(pattern: item.host, resid: resid,
                                                  ports: item.ports))
                    }
                }
            }
        }
        guard !out.isEmpty else {
            throw PolicyError.emptyTable
        }

        // 写入 SDPDialer 正在用的那个 store，规则立刻生效（无需重建隧道）。
        RuleStore.shared.replacePolicy(out)

        // 附带路由：策略表里的网段会决定 utun 的 includedRoutes。
        // 这里只记录、不重下发网络设置——改路由要重建会话，代价远大于收益，
        // 新增网段在下次重启隧道时自然生效。
        let routes = Self.deriveRoutes(from: out)

        record(count: out.count, routes: routes.count)

        return out.count
    }

    private(set) var routeCount = 0

    /// 同步更新计数。Swift 不允许在 async 上下文里直接 lock/unlock，
    /// 抽成同步方法后调用点就在普通函数里了。
    private func record(count: Int, routes: Int) {
        lock.lock(); defer { lock.unlock() }
        ruleCount = count
        routeCount = routes
        lastUpdated = Date()
    }

    /// 从规则里推出需要收进隧道的网段。
    ///
    /// 与主 App 的 `buildNEConfig` 用同一套工具（RuleText）保持推导一致：
    /// CIDR 直接用，纯 IPv4 补 /32，`a.b.c.d-e.f.g.h` 区间展开成 CIDR。
    /// 域名不进这里——它们由 SNI / 假 IP 还原，不需要在网络层捕获。
    ///
    /// 只记录不重下发网络设置：改 includedRoutes 要重建隧道会话，代价远大于
    /// 收益。新增网段在下次启动隧道时自然生效。
    private static func deriveRoutes(from rules: [Rule]) -> [String] {
        var routes = Set<String>()
        for r in rules {
            let p = r.pattern.lowercased()
            if p.contains("/") {
                routes.insert(p)
            } else if PublicDNS.isIPv4(p) {
                routes.insert(p + "/32")
            } else if p.contains("-") && p.filter({ $0 == "." }).count == 6 {
                let segs = p.split(separator: "-", maxSplits: 1)
                if segs.count == 2 {
                    for c in RuleText.ipRangeToCIDRs(String(segs[0]), String(segs[1])) {
                        routes.insert(c)
                    }
                }
            }
        }
        return routes.sorted()
    }

    // MARK: - 解析

    struct PolicyItem { let host: String; let ports: String }

    /// 解析服务端的 `resDomainContent` / `resIpContent` 字段。
    ///
    /// 一条记录可能是 `域名/端口`、`IP/端口`、纯 CIDR，也可能是 `CIDR/端口`。
    /// 只按第一个 `/` 切会把 `10.240.0.0/12` 切成 host=10.240.0.0 ports=12，
    /// 整个网段就丢了。
    static func parseEntries(_ s: String) -> [PolicyItem] {
        var out: [PolicyItem] = []
        for chunk in s.components(separatedBy: "##") {
            var c = chunk.trimmingCharacters(in: .whitespaces)
            if c.isEmpty { continue }
            var host = c
            var ports = ""
            let slashes = c.filter { $0 == "/" }.count
            if slashes >= 2, let first = c.firstIndex(of: "/"),
               let second = c[c.index(after: first)...].firstIndex(of: "/") {
                host = String(c[..<second]).trimmingCharacters(in: .whitespaces)
                ports = String(c[c.index(after: second)...]).trimmingCharacters(in: .whitespaces)
            } else if let idx = c.firstIndex(of: "/") {
                let lhs = String(c[..<idx]).trimmingCharacters(in: .whitespaces)
                let rhs = String(c[c.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
                // IPv4 后面 1~2 位且 ≤32 的数字：当成掩码（CIDR）。
                if PublicDNS.isIPv4(lhs), rhs.count <= 2, let n = Int(rhs), n <= 32 {
                    host = c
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

    private static func readLoginConfig() -> [String: String] {
        guard let path = SharedStore.fileURL("sdp-config.json")?.path,
              let data = FileManager.default.contents(atPath: path),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return [:] }
        var out: [String: String] = [:]
        for (k, v) in obj {
            if let s = v as? String, !s.isEmpty { out[k] = s }
        }
        return out
    }
}

enum PolicyError: LocalizedError {
    case incompleteConfig
    case badResponse(String)
    case emptyTable

    var errorDescription: String? {
        switch self {
        case .incompleteConfig: return "登录配置不全"
        case .badResponse(let m): return "服务端响应异常：\(m)"
        case .emptyTable: return "策略表为空，保留旧表"
        }
    }
}
