import Foundation

/// 订阅源与规则集的定期刷新。
///
/// ## 分工
///
/// **首次拉取由主 App 做**：NE 启动瞬间隧道还没建好，自己的 DNS 接管正在
/// 初始化，此时发起的拉取会全部超时（实测 4 个源全返回 0）。主 App 在网络
/// 正常时先把缓存写好，NE 起来就能读到节点。
///
/// **之后的定期刷新由 NE 做**：主 App 退出后订阅若不再更新，机场换了节点、
/// 规则集加了新域名都不会生效，而隧道还在跑——这种「看起来正常但数据是旧的」
/// 比直接断开更难察觉。
///
/// ## 与 TTL 的关系
///
/// 刷新不是「到点必拉」，而是**先问缓存是否过期**：`isStale` 按订阅源自己
/// 声明的 `interval`（缺省 `RuleSet.cacheTTL`）判断。服务端给了长 TTL 的
/// 源不会被反复拉，避免无谓请求和被判成滥用。
final class ProviderRefresher: @unchecked Sendable {
    static let shared = ProviderRefresher()

    /// 检查频率。实际是否发请求由每个源自己的 TTL 决定。
    ///
    /// 取 300 秒：机场订阅 TTL 通常是小时级，规则集更短。5 分钟一次的
    /// 到期检查足够及时，又不会让「明明还没过期」的源被反复问。
    private static let interval: TimeInterval = 300

    private let lock = NSLock()
    private var timer: DispatchSourceTimer?
    private var started = false

    /// 最近一次成功刷新的时间与数量，供状态上报。
    private(set) var lastRefresh: Date?
    private(set) var refreshedCount = 0

    private init() {}

    // MARK: - 生命周期

    func start() {
        lock.lock()
        guard !started else { lock.unlock(); return }
        started = true
        lock.unlock()

        let t = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        // 首次延迟 60 秒：给隧道建立和 DNS 接管留出时间。这一点正是当年
        // 把刷新放在主 App 的原因，现在用延迟而不是搬到 UI 进程来解决。
        t.schedule(deadline: .now() + 60, repeating: Self.interval)
        t.setEventHandler { [weak self] in
            self?.tick()
        }
        t.resume()

        lock.lock(); timer = t; lock.unlock()
        Diag.log("provider", "订阅刷新定时器已启动（每 \(Int(Self.interval)) 秒检查到期）")
    }

    func stop() {
        lock.lock()
        guard started else { lock.unlock(); return }
        started = false
        let t = timer
        timer = nil
        lock.unlock()
        t?.cancel()
        Diag.log("provider", "订阅刷新定时器已停止")
    }

    private func tick() {
        let profile = MergedProvider.loadProfile()
        guard !profile.proxyProviders.isEmpty || !profile.ruleProviders.isEmpty else { return }

        DispatchQueue.global(qos: .utility).async { [weak self] in
            var providers = 0
            for (name, p) in profile.proxyProviders.sorted(by: { $0.key < $1.key })
            where ProxyProviderLoader.isStale(url: p.url, interval: p.interval) {
                _ = ProxyProviderLoader.refresh(name: name, url: p.url,
                                                filter: p.filter, excludeFilter: p.excludeFilter)
                providers += 1
            }

            var sets = 0
            for (_, p) in profile.ruleProviders.sorted(by: { $0.key < $1.key })
            where RuleSetLoader.isStale(source: p.url) {
                _ = RuleSetLoader.load(source: p.url, behavior: p.behavior)
                sets += 1
            }

            guard providers > 0 || sets > 0 else { return }
            Diag.log("provider", "已刷新 \(providers) 个订阅源、\(sets) 个规则集")
            self?.noteRefreshed(count: providers + sets)

            // 缓存换了，规则表要重算：规则集展开出的具体规则变了，
            // 订阅节点也可能增减。直接让 MergedProvider 重建一次。
            MergedProvider.notifyProvidersRefreshed()
        }
    }

    func metrics() -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        return ["lastRefresh": lastRefresh?.timeIntervalSince1970 ?? 0,
                "refreshedCount": refreshedCount]
    }

    private func noteRefreshed(count: Int) {
        lock.lock(); defer { lock.unlock() }
        lastRefresh = Date()
        refreshedCount = count
    }
}
