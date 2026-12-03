import SwiftUI
import Combine
import Observation

// MARK: - 概览

/// 首页高频流量/连接数采样 store：只承接每秒刷新的速率、连接数与内存指标，
/// 与低频探测 store 彻底隔离，避免每秒刷新牵连整页卡片重排与玻璃重合成。
@MainActor
@Observable
final class OverviewTrafficStore {
    static let shared = OverviewTrafficStore()

    var uploadRates: [Double] = Array(repeating: 0, count: 24)
    var downloadRates: [Double] = Array(repeating: 0, count: 24)
    var trafficSamples: [OverviewTrafficSample] = []
    var connectionCounts: [Double] = Array(repeating: 0, count: 24)
    var sparklineFrameID: Date = Date()
    var sparklineSampleInterval: TimeInterval = 1.0
    var currentUpRate: Double = 0
    var currentDownRate: Double = 0
    var totalUp: UInt64 = 0
    var totalDown: UInt64 = 0
    var activeTCP: Int = 0
    var activeUDP: Int = 0
    var memoryBytes: UInt64 = 0
    var recentRequestCount: Int = 0
    var isVPNActive: Bool = false

    // 展示层去重字段：只有文本或量化比例真正变化时才写入，让每个细粒度叶视图只观察自己的展示值。
    var upRateValue: String = "0.00"
    var upRateUnit: String = "B/s"
    var downRateValue: String = "0.00"
    var downRateUnit: String = "B/s"
    var totalUpValue: String = "0.00"
    var totalUpUnit: String = "B"
    var totalDownValue: String = "0.00"
    var totalDownUnit: String = "B"
    /// 量化到千分位（0...1000）：总流量比例未变化 0.1% 时不触发 Swift Charts 圆环重绘。
    var ratioUpPermille: Int = 500
    var activeConnectionCount: Int = 0
    var memoryValue: String = "0.00"
    var memoryUnit: String = "B"
    var memorySummaryText: String = "0.00 B"

    @ObservationIgnored private var lastUpBytes: UInt64?
    @ObservationIgnored private var lastDownBytes: UInt64?
    @ObservationIgnored private var lastSampleAt: Date?
    @ObservationIgnored private var lastStateUpdatedAt: Double = 0
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private let maxSamples = 24

    private init() {}

    func startObserving(vpnOn: Bool) {
        if isVPNActive != vpnOn { isVPNActive = vpnOn }
        if vpnOn {
            ensurePollingLoop()
        } else {
            resetForDisconnect()
        }
    }

    func updateVPNState(_ vpnOn: Bool) {
        if isVPNActive != vpnOn { isVPNActive = vpnOn }
        if vpnOn {
            MergedTunnel.invalidateLiveSessionCache()
            ensurePollingLoop()
        } else {
            resetForDisconnect()
        }
    }

    func stopObserving() {
        stopSampling()
    }

    func clearSamples() {
        guard pollTask == nil else { return }
        if !trafficSamples.isEmpty { trafficSamples = [] }
    }

    private func resetForDisconnect() {
        stopSampling()
        if !trafficSamples.isEmpty { trafficSamples = [] }
        if currentUpRate != 0 { currentUpRate = 0 }
        if currentDownRate != 0 { currentDownRate = 0 }
        if upRateValue != "0.00" { upRateValue = "0.00" }
        if upRateUnit != "B/s" { upRateUnit = "B/s" }
        if downRateValue != "0.00" { downRateValue = "0.00" }
        if downRateUnit != "B/s" { downRateUnit = "B/s" }
        if activeTCP != 0 { activeTCP = 0 }
        if activeUDP != 0 { activeUDP = 0 }
        if activeConnectionCount != 0 { activeConnectionCount = 0 }
        if memoryBytes != 0 { memoryBytes = 0 }
        if memoryValue != "0.00" { memoryValue = "0.00" }
        if memoryUnit != "B" { memoryUnit = "B" }
        if memorySummaryText != "0.00 B" { memorySummaryText = "0.00 B" }
        lastUpBytes = nil
        lastDownBytes = nil
        lastSampleAt = nil
        lastStateUpdatedAt = 0
        let zeros = Array(repeating: 0.0, count: maxSamples)
        if uploadRates != zeros { uploadRates = zeros }
        if downloadRates != zeros { downloadRates = zeros }
        if connectionCounts != zeros { connectionCounts = zeros }
        sparklineFrameID = Date()
    }

    private func ensurePollingLoop() {
        guard isVPNActive, pollTask == nil else { return }
        pollTask = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.pollOnce()
            while !Task.isCancelled && self.isVPNActive {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled && self.isVPNActive else { break }
                await self.pollOnce()
            }
            self.pollTask = nil
        }
    }

    private func pollOnce() async {
        guard isVPNActive else { return }
        if let m = await MergedTunnel.fetchLiveMetrics() {
            applyLiveSample(
                up: m.up,
                down: m.down,
                activeTCP: m.activeTCP,
                activeUDP: m.activeUDP,
                memoryBytes: m.memoryBytes,
                requestCount: m.requestCount,
                timestamp: m.updatedAt
            )
            return
        }
        // IPC 暂不可用时（如刚启动瞬间）回退读 NEStateStore 内存快照，不强行塞 0。
        let store = NEStateStore.shared
        let state = store.state
        let traffic = state["traffic"] as? [String: Any] ?? [:]
        let up = (traffic["up"] as? NSNumber)?.uint64Value ?? totalUp
        let down = (traffic["down"] as? NSNumber)?.uint64Value ?? totalDown
        let stream = state["stream"] as? [String: Any] ?? [:]
        let tcp = (stream["activeTcpConnections"] as? NSNumber)?.intValue ?? activeTCP
        let udp = (stream["activeUDPFlows"] as? NSNumber)?.intValue ?? activeUDP
        let mem = (state["memoryBytes"] as? NSNumber)?.uint64Value ?? memoryBytes
        let ts = (state["updatedAt"] as? NSNumber)?.doubleValue ?? Date().timeIntervalSince1970
        applyLiveSample(
            up: up,
            down: down,
            activeTCP: tcp,
            activeUDP: udp,
            memoryBytes: mem,
            requestCount: RequestsStore.shared.rows.count,
            timestamp: ts
        )
    }

    private func applyLiveSample(
        up: UInt64,
        down: UInt64,
        activeTCP tcp: Int,
        activeUDP udp: Int,
        memoryBytes mem: UInt64,
        requestCount: Int,
        timestamp: Double
    ) {
        if recentRequestCount != requestCount { recentRequestCount = requestCount }
        if totalUp != up { totalUp = up }
        if totalDown != down { totalDown = down }
        let upTot = OverviewFormat.splitBytes(up)
        if totalUpValue != upTot.value { totalUpValue = upTot.value }
        if totalUpUnit != upTot.unit { totalUpUnit = upTot.unit }
        let dnTot = OverviewFormat.splitBytes(down)
        if totalDownValue != dnTot.value { totalDownValue = dnTot.value }
        if totalDownUnit != dnTot.unit { totalDownUnit = dnTot.unit }
        let sumBytes = Double(up) + Double(down)
        let nextPermille = sumBytes > 0 ? Int((Double(up) / sumBytes * 1000.0).rounded()) : 500
        if ratioUpPermille != nextPermille { ratioUpPermille = nextPermille }
        if activeTCP != tcp { activeTCP = tcp }
        if activeUDP != udp { activeUDP = udp }
        let totalActive = tcp + udp
        if activeConnectionCount != totalActive { activeConnectionCount = totalActive }
        if memoryBytes != mem { memoryBytes = mem }
        let memFmt = OverviewFormat.splitBytes(mem)
        if memoryValue != memFmt.value { memoryValue = memFmt.value }
        if memoryUnit != memFmt.unit { memoryUnit = memFmt.unit }
        let memText = "\(memFmt.value) \(memFmt.unit)"
        if memorySummaryText != memText { memorySummaryText = memText }

        let now = Date()
        if let prevUp = lastUpBytes, let prevDown = lastDownBytes, let prevAt = lastSampleAt {
            let wallDt = now.timeIntervalSince(prevAt)
            let remoteDt = (timestamp > 0 && lastStateUpdatedAt > 0 && timestamp > lastStateUpdatedAt)
                ? (timestamp - lastStateUpdatedAt)
                : wallDt
            if wallDt > 5.0 || up < prevUp || down < prevDown {
                // 切离概览页较久返回或 NE 重启导致计数归零：只重置基准，不制造虚假尖峰。
                lastUpBytes = up
                lastDownBytes = down
                lastSampleAt = now
                lastStateUpdatedAt = timestamp
            } else {
                let dt = max(0.25, remoteDt)
                let upRate = Double(up - prevUp) / dt
                let downRate = Double(down - prevDown) / dt
                recordSample(upRate: upRate, downRate: downRate, upBytes: up, downBytes: down,
                             now: now, stateUpdatedAt: timestamp)
            }
        } else {
            lastUpBytes = up
            lastDownBytes = down
            lastSampleAt = now
            lastStateUpdatedAt = timestamp
        }

        connectionCounts.append(Double(tcp + udp))
        if connectionCounts.count > maxSamples {
            connectionCounts.removeFirst(connectionCounts.count - maxSamples)
        }
        sparklineFrameID = now
    }

    func stopSampling() {
        pollTask?.cancel()
        pollTask = nil
    }

    private func recordSample(
        upRate: Double,
        downRate: Double,
        upBytes: UInt64,
        downBytes: UInt64,
        now: Date,
        stateUpdatedAt: Double
    ) {
        lastUpBytes = upBytes
        lastDownBytes = downBytes
        lastSampleAt = now
        if stateUpdatedAt > 0 { lastStateUpdatedAt = stateUpdatedAt }
        if currentUpRate != upRate { currentUpRate = upRate }
        if currentDownRate != downRate { currentDownRate = downRate }
        let upFmt = OverviewFormat.splitRate(upRate)
        if upRateValue != upFmt.value { upRateValue = upFmt.value }
        if upRateUnit != upFmt.unit { upRateUnit = upFmt.unit }
        let dnFmt = OverviewFormat.splitRate(downRate)
        if downRateValue != dnFmt.value { downRateValue = dnFmt.value }
        if downRateUnit != dnFmt.unit { downRateUnit = dnFmt.unit }

        trafficSamples.append(OverviewTrafficSample(upRate: upRate, downRate: downRate))
        if trafficSamples.count > 30 {
            trafficSamples.removeFirst(trafficSamples.count - 30)
        }
        uploadRates.append(upRate)
        if uploadRates.count > maxSamples { uploadRates.removeFirst(uploadRates.count - maxSamples) }
        downloadRates.append(downRate)
        if downloadRates.count > maxSamples { downloadRates.removeFirst(downloadRates.count - maxSamples) }
    }
}

/// 首页低频探测 store：延迟、可用性、公网 IP 与订阅流量配额。
/// 只在进入页面、切换配置/隧道或手动刷新时更新，完全不受每秒流量采样影响。
@MainActor
@Observable
final class OverviewProbeStore {
    static let shared = OverviewProbeStore()

    struct LatencyItem: Identifiable {
        let id: String
        let name: String
        let shortCode: String
        let assetName: String
        let url: String
        var samples: [Int] = []
        var failed = false
        var testing = false

        var statistics: OverviewLatencyStatistics? {
            let valid = samples.filter { $0 > 0 }
            guard let minV = valid.min(), let maxV = valid.max() else { return nil }
            let avgV = Int((Double(valid.reduce(0, +)) / Double(valid.count)).rounded())
            return OverviewLatencyStatistics(min: minV, avg: avgV, max: maxV)
        }
    }

    struct AvailabilityItem: Identifiable {
        enum Status { case available, unavailable, coming, timeout, error }
        let id: String
        let name: String
        let assetName: String
        var status: Status = .coming
        var ms: Int?
        var regionCode: String?
        var testing = false
    }

    struct NetworkIdentity: Identifiable {
        let id: String
        let title: String
        var source: String
        let symbolName: String
        var ip: String = ""
        var location: String = ""
        var loading = false
        var failed = false
    }

    struct ProviderTrafficSummary: Identifiable, Equatable {
        let id: String
        let name: String
        let url: String
        let used: Int64
        let remaining: Int64
        let total: Int64
        let percentage: Double
        let expire: TimeInterval?
    }

    var providerTraffics: [ProviderTrafficSummary] = []
    var refreshingProviders = false
    var latencyItems: [LatencyItem] = [
        .init(id: "baidu", name: "Baidu", shortCode: "du", assetName: "Baidu",
              url: "https://apps.bdimg.com/favicon.ico"),
        .init(id: "cloudflare", name: "Cloudflare", shortCode: "CF", assetName: "Cloudflare",
              url: "https://www.cloudflare.com/favicon.ico"),
        .init(id: "apple", name: "Apple", shortCode: "AP", assetName: "Apple",
              url: "http://captive.apple.com"),
        .init(id: "github", name: "GitHub", shortCode: "GH", assetName: "GitHub",
              url: "https://github.githubassets.com/favicon.ico"),
        .init(id: "youtube", name: "YouTube", shortCode: "YT", assetName: "YouTube",
              url: "https://yt3.ggpht.com/favicon.ico"),
        .init(id: "bytedance", name: "ByteDance", shortCode: "BD", assetName: "ByteDance",
              url: "https://lf3-zlink-tos.ugurl.cn/obj/zebra-public/resource_lmmizj_1632398893.png"),
        .init(id: "bilibili", name: "Bilibili", shortCode: "BL", assetName: "Bilibili",
              url: "https://i0.hdslb.com/bfs/face/member/noface.jpg@24w_24h_1c"),
        .init(id: "wechat", name: "WeChat", shortCode: "WC", assetName: "WeChat",
              url: "https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico"),
        .init(id: "taobao", name: "Taobao", shortCode: "TB", assetName: "Taobao",
              url: "https://img.alicdn.com/imgextra/i2/O1CN01qnQCrN1VkzAWiU4Hs_!!6000000002692-2-tps-33-33.png"),
        .init(id: "jsdelivr", name: "jsDelivr", shortCode: "JD", assetName: "jsDelivr",
              url: "https://cdn.jsdelivr.net/npm/latency-test@1.0.0/generate_200"),
    ]
    var availabilityItems: [AvailabilityItem] = [
        .init(id: "chatgpt", name: "ChatGPT", assetName: "OpenAI"),
        .init(id: "netflix", name: "Netflix", assetName: "Netflix"),
        .init(id: "disneyplus", name: "Disney+", assetName: "DisneyPlus"),
        .init(id: "youtube", name: "YouTube Premium", assetName: "YouTube"),
        .init(id: "primevideo", name: "Prime Video", assetName: "PrimeVideo"),
        .init(id: "hbomax", name: "HBO Max", assetName: "HBOMax"),
        .init(id: "hulu", name: "Hulu JP", assetName: "Hulu"),
        .init(id: "spotify", name: "Spotify", assetName: "Spotify"),
        .init(id: "tiktok", name: "TikTok", assetName: "TikTok"),
        .init(id: "claude", name: "Claude", assetName: "Claude"),
    ]
    enum DomesticIPSource: String, CaseIterable, Identifiable, Sendable {
        case ipip = "ipip.net"
        case ip138 = "iP138.com"
        case ipCN = "IP.cn 查询网"

        var id: String { rawValue }
        var displayName: String { rawValue }
    }

    enum GlobalIPSource: String, CaseIterable, Identifiable, Sendable {
        case ipSB = "ip.sb"
        case cloudflare = "Cloudflare"
        case ipInfo = "IPinfo.io"
        case ipWhois = "ipwho.is"
        case ipAPI = "ipapi.is"

        var id: String { rawValue }
        var displayName: String { rawValue }
    }

    var domesticIPSource: DomesticIPSource = .ipip
    var globalIPSource: GlobalIPSource = .ipSB

    var networkInfos: [NetworkIdentity] = [
        .init(id: "domestic", title: "国内", source: DomesticIPSource.ipip.displayName, symbolName: "house"),
        .init(id: "global", title: "海外", source: GlobalIPSource.ipSB.displayName, symbolName: "globe.asia.australia"),
    ]

    /// 详情页里勾选的目标才会出现在首页卡片上，顺序同样由详情页决定。
    private(set) var selectedLatencyIDs: Set<String> = []
    private(set) var selectedAvailabilityIDs: Set<String> = []

    private static let latencyOrderKey = "sdp.overview.latencyOrder"
    private static let latencySelectionKey = "sdp.overview.latencySelection"
    private static let availabilityOrderKey = "sdp.overview.availabilityOrder"
    private static let availabilitySelectionKey = "sdp.overview.availabilitySelection"
    private static let domesticIPSourceKey = "sdp.overview.domesticIPSource"
    private static let globalIPSourceKey = "sdp.overview.globalIPSource"

    @ObservationIgnored private var isProbingLatency = false
    @ObservationIgnored private var isProbingAvailability = false
    @ObservationIgnored private var hasProbedAvailability = false
    @ObservationIgnored private var isProbingDomesticNetwork = false
    @ObservationIgnored private var isProbingGlobalNetwork = false
    @ObservationIgnored private var globalCountryCode: String?

    private init() {
        let d = UserDefaults.standard
        if let rawDom = d.string(forKey: Self.domesticIPSourceKey),
           let savedDom = DomesticIPSource(rawValue: rawDom) {
            domesticIPSource = savedDom
        }
        if let rawGlo = d.string(forKey: Self.globalIPSourceKey),
           let savedGlo = GlobalIPSource(rawValue: rawGlo) {
            globalIPSource = savedGlo
        }
        networkInfos[0].source = domesticIPSource.displayName
        networkInfos[1].source = globalIPSource.displayName
        latencyItems = Self.applyOrder(latencyItems,
                                       order: d.stringArray(forKey: Self.latencyOrderKey),
                                       id: \.id)
        availabilityItems = Self.applyOrder(availabilityItems,
                                            order: d.stringArray(forKey: Self.availabilityOrderKey),
                                            id: \.id)
        selectedLatencyIDs = Set(d.stringArray(forKey: Self.latencySelectionKey)
            ?? ["baidu", "apple", "youtube"])
        selectedAvailabilityIDs = Set(d.stringArray(forKey: Self.availabilitySelectionKey)
            ?? ["chatgpt", "netflix", "youtube"])
    }

    func selectDomesticIPSource(_ source: DomesticIPSource) {
        domesticIPSource = source
        UserDefaults.standard.set(source.rawValue, forKey: Self.domesticIPSourceKey)
        if !networkInfos.isEmpty {
            networkInfos[0].source = source.displayName
        }
        refreshDomesticNetworkInfo(force: true)
    }

    func selectGlobalIPSource(_ source: GlobalIPSource) {
        globalIPSource = source
        UserDefaults.standard.set(source.rawValue, forKey: Self.globalIPSourceKey)
        if networkInfos.count >= 2 {
            networkInfos[1].source = source.displayName
        }
        refreshGlobalNetworkInfo(force: true)
    }

    /// 按保存过的顺序排列；不认识的条目保持原相对顺序排在后面。
    private static func applyOrder<T>(_ items: [T], order: [String]?, id: (T) -> String) -> [T] {
        guard let order, !order.isEmpty else { return items }
        let rank = Dictionary(uniqueKeysWithValues: order.enumerated().map { ($1, $0) })
        let fallback = order.count
        return items.enumerated()
            .sorted {
                let left = rank[id($0.element)] ?? (fallback + $0.offset)
                let right = rank[id($1.element)] ?? (fallback + $1.offset)
                return left < right
            }
            .map(\.element)
    }

    var selectedLatencyItems: [LatencyItem] {
        latencyItems.filter { selectedLatencyIDs.contains($0.id) }
    }

    var selectedAvailabilityItems: [AvailabilityItem] {
        availabilityItems.filter { selectedAvailabilityIDs.contains($0.id) }
    }

    func setLatencySelected(_ id: String, selected: Bool) {
        if selected { selectedLatencyIDs.insert(id) } else { selectedLatencyIDs.remove(id) }
        UserDefaults.standard.set(Array(selectedLatencyIDs), forKey: Self.latencySelectionKey)
    }

    func setAvailabilitySelected(_ id: String, selected: Bool) {
        if selected { selectedAvailabilityIDs.insert(id) } else { selectedAvailabilityIDs.remove(id) }
        UserDefaults.standard.set(Array(selectedAvailabilityIDs), forKey: Self.availabilitySelectionKey)
    }

    /// 系统 reorderContainer 回调的重排结果。
    func reorderLatencies(sources: [String], before targetID: String?) {
        applyReorder(&latencyItems, sources: sources, before: targetID)
        UserDefaults.standard.set(latencyItems.map(\.id), forKey: Self.latencyOrderKey)
    }

    func reorderAvailabilities(sources: [String], before targetID: String?) {
        applyReorder(&availabilityItems, sources: sources, before: targetID)
        UserDefaults.standard.set(availabilityItems.map(\.id), forKey: Self.availabilityOrderKey)
    }

    private func applyReorder<T: Identifiable>(_ items: inout [T],
                                               sources: [String],
                                               before targetID: String?) where T.ID == String {
        let moving = items.filter { sources.contains($0.id) }
        guard !moving.isEmpty else { return }
        items.removeAll { sources.contains($0.id) }
        if let targetID, let target = items.firstIndex(where: { $0.id == targetID }) {
            items.insert(contentsOf: moving, at: target)
        } else {
            items.append(contentsOf: moving)
        }
    }

    /// 详情页里把一张卡拖到另一张卡上时，插到目标卡的位置。
    func moveLatency(_ id: String, before targetID: String) {
        guard id != targetID,
              let from = latencyItems.firstIndex(where: { $0.id == id }),
              let to = latencyItems.firstIndex(where: { $0.id == targetID }) else { return }
        let insertIndex = from < to ? to - 1 : to
        var items = latencyItems
        let moved = items.remove(at: from)
        items.insert(moved, at: insertIndex)
        latencyItems = items
        UserDefaults.standard.set(latencyItems.map(\.id), forKey: Self.latencyOrderKey)
    }

    func moveAvailability(_ id: String, before targetID: String) {
        guard id != targetID,
              let from = availabilityItems.firstIndex(where: { $0.id == id }),
              let to = availabilityItems.firstIndex(where: { $0.id == targetID }) else { return }
        let insertIndex = from < to ? to - 1 : to
        var items = availabilityItems
        let moved = items.remove(at: from)
        items.insert(moved, at: insertIndex)
        availabilityItems = items
        UserDefaults.standard.set(availabilityItems.map(\.id), forKey: Self.availabilityOrderKey)
    }

    func refreshInitialIfNeeded(subscriptionSources: [(name: String, url: String)]) {
        loadCachedProviderTraffics(sources: subscriptionSources)
    }

    private var latencyTask: Task<Void, Never>?
    private var availabilityTask: Task<Void, Never>?
    private var domesticNetworkTask: Task<Void, Never>?
    private var globalNetworkTask: Task<Void, Never>?
    private var providerTask: Task<Void, Never>?
    private var vpnConnectProbeTask: Task<Void, Never>?
    private var latencyGeneration = 0
    private var availabilityGeneration = 0
    private var domesticNetworkGeneration = 0
    private var globalNetworkGeneration = 0
    private var providerGeneration = 0

    func refreshOnVPNConnect() {
        vpnConnectProbeTask?.cancel()
        vpnConnectProbeTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(3))
            guard !Task.isCancelled, let self else { return }
            self.vpnConnectProbeTask = nil
            OverviewConnectivityProbe.resetSession()
            let sources = OverviewSubscriptionHelper.sources(from: ProfileStore.shared)
            if !sources.isEmpty {
                self.loadCachedProviderTraffics(sources: sources)
                self.refreshProviderTraffics(sources: sources, force: true)
            }
            self.refreshNetworkInfo(force: true)
            self.refreshLatencies(force: true)
            self.refreshAvailabilities(force: true)
        }
    }

    func cancelVPNConnectRefresh() {
        vpnConnectProbeTask?.cancel()
        vpnConnectProbeTask = nil
    }

    func refreshLatencies(force: Bool = false) {
        if !force, isProbingLatency { return }
        latencyTask?.cancel()
        latencyGeneration &+= 1
        let gen = latencyGeneration
        isProbingLatency = true
        let snapshot = latencyItems
        for idx in latencyItems.indices {
            latencyItems[idx].samples = []
            latencyItems[idx].testing = true
            latencyItems[idx].failed = false
        }
        latencyTask = Task {
            let maxConcurrency = 4
            await withTaskGroup(of: Void.self) { group in
                var nextIndex = 0
                while nextIndex < min(maxConcurrency, snapshot.count) {
                    let item = snapshot[nextIndex]
                    nextIndex += 1
                    group.addTask {
                        for _ in 0..<OverviewConnectivityProbe.latencyRounds {
                            if Task.isCancelled { return }
                            let ms = await OverviewConnectivityProbe
                                .latencyMilliseconds(urlString: item.url)
                            await self.appendLatencySample(ms, id: item.id, generation: gen)
                        }
                    }
                }
                for await _ in group {
                    if Task.isCancelled { return }
                    if nextIndex < snapshot.count {
                        let item = snapshot[nextIndex]
                        nextIndex += 1
                        group.addTask {
                            for _ in 0..<OverviewConnectivityProbe.latencyRounds {
                                if Task.isCancelled { return }
                                let ms = await OverviewConnectivityProbe
                                    .latencyMilliseconds(urlString: item.url)
                                await self.appendLatencySample(ms, id: item.id, generation: gen)
                            }
                        }
                    }
                }
            }
            guard self.latencyGeneration == gen else { return }
            for idx in self.latencyItems.indices {
                self.latencyItems[idx].testing = false
                self.latencyItems[idx].failed = self.latencyItems[idx].samples
                    .allSatisfy { $0 == 0 }
            }
            self.isProbingLatency = false
        }
    }

    /// 每轮结束立即写入，详情页的柱子是随采样逐根长出来的。
    func appendLatencySample(_ ms: Int, id: String, generation: Int? = nil) {
        if let generation, generation != latencyGeneration { return }
        guard let idx = latencyItems.firstIndex(where: { $0.id == id }) else { return }
        latencyItems[idx].samples.append(ms)
        if latencyItems[idx].samples.count > OverviewConnectivityProbe.latencyRounds {
            latencyItems[idx].samples.removeFirst(
                latencyItems[idx].samples.count - OverviewConnectivityProbe.latencyRounds)
        }
    }

    func refreshAvailabilities(force: Bool = false) {
        if !force, isProbingAvailability { return }
        availabilityTask?.cancel()
        availabilityGeneration &+= 1
        let gen = availabilityGeneration
        isProbingAvailability = true
        hasProbedAvailability = true
        let snapshot = availabilityItems
        for idx in availabilityItems.indices {
            availabilityItems[idx].testing = true
        }
        availabilityTask = Task {
            let maxConcurrency = 3
            await withTaskGroup(of: (String, OverviewConnectivityProbe.AvailabilityResult).self) { group in
                var nextIndex = 0
                while nextIndex < min(maxConcurrency, snapshot.count) {
                    let item = snapshot[nextIndex]
                    nextIndex += 1
                    group.addTask {
                        let result = await OverviewConnectivityProbe.availability(id: item.id)
                        return (item.id, result)
                    }
                }
                for await (id, result) in group {
                    if self.availabilityGeneration != gen { return }
                    self.applyAvailability(result, id: id)
                    if nextIndex < snapshot.count {
                        let item = snapshot[nextIndex]
                        nextIndex += 1
                        group.addTask {
                            let result = await OverviewConnectivityProbe.availability(id: item.id)
                            return (item.id, result)
                        }
                    }
                }
            }
            guard self.availabilityGeneration == gen else { return }
            for idx in self.availabilityItems.indices {
                self.availabilityItems[idx].testing = false
            }
            self.isProbingAvailability = false
        }
    }

    /// 每个目标一测完就更新，不等其它目标。
    func applyAvailability(_ result: OverviewConnectivityProbe.AvailabilityResult, id: String) {
        guard let idx = availabilityItems.firstIndex(where: { $0.id == id }) else { return }
        availabilityItems[idx].status = result.status
        availabilityItems[idx].ms = result.millis
        availabilityItems[idx].regionCode = result.regionCode
        availabilityItems[idx].testing = false
    }

    func refreshNetworkInfo(force: Bool = false) {
        refreshDomesticNetworkInfo(force: force)
        refreshGlobalNetworkInfo(force: force)
    }

    func refreshDomesticNetworkInfo(force: Bool = false) {
        if !force, isProbingDomesticNetwork { return }
        domesticNetworkTask?.cancel()
        domesticNetworkGeneration &+= 1
        let gen = domesticNetworkGeneration
        let source = domesticIPSource
        isProbingDomesticNetwork = true
        if !networkInfos.isEmpty {
            networkInfos[0].source = source.displayName
            networkInfos[0].loading = true
            networkInfos[0].failed = false
        }
        domesticNetworkTask = Task {
            let domRes = await Self.fetchDomesticIP(source: source)
            guard self.domesticNetworkGeneration == gen else { return }
            if !self.networkInfos.isEmpty {
                self.networkInfos[0].loading = false
                if let domRes {
                    self.networkInfos[0].ip = domRes.ip
                    self.networkInfos[0].location = domRes.location
                    self.networkInfos[0].failed = false
                } else {
                    self.networkInfos[0].failed = true
                }
            }
            self.isProbingDomesticNetwork = false
        }
    }

    func refreshGlobalNetworkInfo(force: Bool = false) {
        if !force, isProbingGlobalNetwork { return }
        globalNetworkTask?.cancel()
        globalNetworkGeneration &+= 1
        let gen = globalNetworkGeneration
        let source = globalIPSource
        isProbingGlobalNetwork = true
        if networkInfos.count >= 2 {
            networkInfos[1].source = source.displayName
            networkInfos[1].loading = true
            networkInfos[1].failed = false
        }
        globalNetworkTask = Task {
            let gloRes = await Self.fetchGlobalIP(source: source)
            guard self.globalNetworkGeneration == gen else { return }
            if self.networkInfos.count >= 2 {
                self.networkInfos[1].loading = false
                if let gloRes {
                    self.networkInfos[1].ip = gloRes.ip
                    self.networkInfos[1].location = gloRes.location
                    self.networkInfos[1].failed = false
                    self.globalCountryCode = gloRes.countryCode
                } else {
                    self.networkInfos[1].failed = true
                }
            }
            self.isProbingGlobalNetwork = false
        }
    }

    private static func makeSession(timeout: TimeInterval) -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: cfg)
    }

    private static func applyBrowserHeaders(to request: inout URLRequest) {
        request.setValue(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
            forHTTPHeaderField: "User-Agent"
        )
        request.setValue("zh-CN,zh-Hans;q=0.9,en;q=0.8", forHTTPHeaderField: "Accept-Language")
    }

    private static func extractFirstMatch(pattern: String, in text: String) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              match.numberOfRanges > 1,
              let range = Range(match.range(at: 1), in: text) else {
            return ""
        }
        return String(text[range]).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func cleanedLocation(_ raw: String) -> String {
        raw.replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func fetchDomesticIP(source: DomesticIPSource) async -> (ip: String, location: String)? {
        let session = makeSession(timeout: 6)
        defer { session.finishTasksAndInvalidate() }
        switch source {
        case .ipip:
            guard let url = URL(string: "https://myip.ipip.net/json?t=\(Int(Date().timeIntervalSince1970))") else { return nil }
            var req = URLRequest(url: url, timeoutInterval: 6)
            applyBrowserHeaders(to: &req)
            req.setValue("application/json", forHTTPHeaderField: "Accept")
            guard let (data, resp) = try? await session.data(for: req),
                  let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let inner = obj["data"] as? [String: Any],
                  let ip = (inner["ip"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !ip.isEmpty else { return nil }
            let locArr = (inner["location"] as? [String]) ?? []
            let loc = locArr.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: " ")
            return (ip, loc.isEmpty ? "国内" : loc)
        case .ip138:
            guard let url = URL(string: "https://2026.ip138.com/") else { return nil }
            var req = URLRequest(url: url, timeoutInterval: 6)
            applyBrowserHeaders(to: &req)
            guard let (data, resp) = try? await session.data(for: req),
                  let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else { return nil }
            let html = String(decoding: data, as: UTF8.self)
            let ip = extractFirstMatch(pattern: "您的IP地址是[：:]\\s*\\[?\\s*([0-9a-fA-F:.]+)", in: html)
            let loc = cleanedLocation(extractFirstMatch(pattern: "来自[：:]\\s*([^<\\n\\r]+)", in: html))
            guard !ip.isEmpty else { return nil }
            return (ip, loc.isEmpty ? "国内" : loc)
        case .ipCN:
            guard let pageURL = URL(string: "https://www.ip.cn/") else { return nil }
            var pageReq = URLRequest(url: pageURL, timeoutInterval: 6)
            applyBrowserHeaders(to: &pageReq)
            guard let (pageData, pageResp) = try? await session.data(for: pageReq),
                  let pageHTTP = pageResp as? HTTPURLResponse, (200..<300).contains(pageHTTP.statusCode) else { return nil }
            let html = String(decoding: pageData, as: UTF8.self)
            let ticket = extractFirstMatch(pattern: "var\\s+_ticket\\s*=\\s*\"([^\"]+)\"", in: html)
            guard !ticket.isEmpty,
                  let jsonURL = URL(string: "https://my.ip.cn/json/?ticket=\(ticket)") else { return nil }
            var jsonReq = URLRequest(url: jsonURL, timeoutInterval: 6)
            applyBrowserHeaders(to: &jsonReq)
            jsonReq.setValue("application/json", forHTTPHeaderField: "Accept")
            guard let (data, resp) = try? await session.data(for: jsonReq),
                  let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  (obj["status"] as? Bool) == true,
                  let inner = obj["data"] as? [String: Any],
                  let ip = inner["ip"] as? String, !ip.isEmpty else { return nil }
            let parts = [
                inner["country"] as? String ?? "",
                inner["province"] as? String ?? "",
                inner["city"] as? String ?? "",
                inner["district"] as? String ?? "",
                inner["isp"] as? String ?? ""
            ].filter { !$0.isEmpty }
            return (ip, parts.isEmpty ? "国内" : cleanedLocation(parts.joined(separator: " ")))
        }
    }

    private static func fetchGlobalIP(source: GlobalIPSource) async -> (ip: String, location: String, countryCode: String?)? {
        let session = makeSession(timeout: 6)
        defer { session.finishTasksAndInvalidate() }
        switch source {
        case .ipSB:
            guard let url = URL(string: "https://api-ipv4.ip.sb/geoip?t=\(Int(Date().timeIntervalSince1970))") else { return nil }
            let req = URLRequest(url: url, timeoutInterval: 6)
            guard let (data, resp) = try? await session.data(for: req),
                  let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let ip = obj["ip"] as? String, !ip.isEmpty else { return nil }
            let country = obj["country"] as? String ?? ""
            let region = obj["region"] as? String ?? ""
            let city = obj["city"] as? String ?? ""
            let code = obj["country_code"] as? String
            let org = (obj["organization"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (obj["asn_organization"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (obj["isp"] as? String ?? "")
            let loc = cleanedLocation([country, region, city, org].filter { !$0.isEmpty }.joined(separator: " "))
            return (ip, loc.isEmpty ? "海外" : loc, code)
        case .cloudflare:
            guard let url = URL(string: "https://1.1.1.1/cdn-cgi/trace") else { return nil }
            var req = URLRequest(url: url, timeoutInterval: 6)
            applyBrowserHeaders(to: &req)
            guard let (data, resp) = try? await session.data(for: req),
                  let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let text = String(data: data, encoding: .utf8) else { return nil }
            var ip = ""
            var loc = ""
            var colo = ""
            for line in text.split(whereSeparator: \.isNewline) {
                if line.hasPrefix("ip=") { ip = String(line.dropFirst(3)) }
                else if line.hasPrefix("loc=") { loc = String(line.dropFirst(4)) }
                else if line.hasPrefix("colo=") { colo = String(line.dropFirst(5)) }
            }
            guard !ip.isEmpty else { return nil }
            let desc = [loc, colo, "Cloudflare"].filter { !$0.isEmpty }.joined(separator: " ")
            return (ip, desc, loc.isEmpty ? nil : loc)
        case .ipInfo:
            guard let url = URL(string: "https://ipinfo.io/json") else { return nil }
            let req = URLRequest(url: url, timeoutInterval: 6)
            guard let (data, resp) = try? await session.data(for: req),
                  let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let ip = obj["ip"] as? String, !ip.isEmpty else { return nil }
            let country = obj["country"] as? String ?? ""
            let region = obj["region"] as? String ?? ""
            let city = obj["city"] as? String ?? ""
            let org = obj["org"] as? String ?? ""
            let loc = [country, region, city, org].filter { !$0.isEmpty }.joined(separator: " ")
            return (ip, loc.isEmpty ? "海外" : loc, country.isEmpty ? nil : country)
        case .ipWhois:
            guard let url = URL(string: "https://ipwho.is?t=\(Int(Date().timeIntervalSince1970))") else { return nil }
            let req = URLRequest(url: url, timeoutInterval: 6)
            guard let (data, resp) = try? await session.data(for: req),
                  let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  (obj["success"] as? Bool) == true,
                  let ip = obj["ip"] as? String, !ip.isEmpty else { return nil }
            let country = obj["country"] as? String ?? ""
            let region = obj["region"] as? String ?? ""
            let city = obj["city"] as? String ?? ""
            let code = obj["country_code"] as? String
            let conn = obj["connection"] as? [String: Any]
            let org = (conn?["org"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (conn?["isp"] as? String ?? "")
            let loc = cleanedLocation([country, region, city, org].filter { !$0.isEmpty }.joined(separator: " "))
            return (ip, loc.isEmpty ? "海外" : loc, code)
        case .ipAPI:
            guard let url = URL(string: "https://api.ipapi.is?t=\(Int(Date().timeIntervalSince1970))") else { return nil }
            let req = URLRequest(url: url, timeoutInterval: 6)
            guard let (data, resp) = try? await session.data(for: req),
                  let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let ip = obj["ip"] as? String, !ip.isEmpty else { return nil }
            let locObj = obj["location"] as? [String: Any]
            let asnObj = obj["asn"] as? [String: Any]
            let country = locObj?["country"] as? String ?? ""
            let state = locObj?["state"] as? String ?? ""
            let city = locObj?["city"] as? String ?? ""
            let code = locObj?["country_code"] as? String
            let org = asnObj?["org"] as? String ?? ""
            let loc = cleanedLocation([country, state, city, org].filter { !$0.isEmpty }.joined(separator: " "))
            return (ip, loc.isEmpty ? "海外" : loc, code)
        }
    }

    func loadCachedProviderTraffics(sources: [(name: String, url: String)]) {
        providerTraffics = sources.compactMap { src in
            guard let info = ProxyProviderLoader.cachedUserinfo(url: src.url), info.total > 0 else {
                return nil
            }
            return ProviderTrafficSummary(
                id: src.url,
                name: src.name,
                url: src.url,
                used: info.used,
                remaining: info.remaining,
                total: info.total,
                percentage: info.percentage,
                expire: info.expire
            )
        }
    }

    func refreshProviderTraffics(sources: [(name: String, url: String)], force: Bool = false) {
        if !force, refreshingProviders { return }
        providerTask?.cancel()
        providerGeneration &+= 1
        let gen = providerGeneration
        refreshingProviders = true
        providerTask = Task {
            let fetched = await withTaskGroup(of: (Int, SubscriptionUserinfo?).self) { group in
                for (idx, src) in sources.enumerated() {
                    group.addTask {
                        (idx, await ProxyProviderLoader.fetchUserinfo(url: src.url))
                    }
                }
                var dict: [Int: SubscriptionUserinfo] = [:]
                for await (idx, info) in group {
                    if let info { dict[idx] = info }
                }
                return dict
            }
            guard self.providerGeneration == gen else { return }
            var next: [ProviderTrafficSummary] = []
            for (idx, src) in sources.enumerated() {
                if let info = fetched[idx], info.total > 0 {
                    next.append(ProviderTrafficSummary(
                        id: src.url,
                        name: src.name,
                        url: src.url,
                        used: info.used,
                        remaining: info.remaining,
                        total: info.total,
                        percentage: info.percentage,
                        expire: info.expire
                    ))
                }
            }
            if !next.isEmpty || self.providerTraffics.isEmpty {
                self.providerTraffics = next
            }
            self.refreshingProviders = false
        }
    }
}

/// 概览页卡片标识与布局配置（显隐 + 排序）。
enum OverviewCardID: String, CaseIterable, Identifiable, Codable, Sendable {
    case networkActivity
    case recentRequests
    case capabilities
    case latency
    case availability
    case proxyTraffic
    case networkInfo
    case routeFlows

    var id: String { rawValue }

    var title: String {
        switch self {
        case .networkActivity: return "网络活动"
        case .recentRequests: return "最近请求"
        case .capabilities: return "能力开关"
        case .latency: return "延迟"
        case .availability: return "可用性"
        case .proxyTraffic: return "代理流量"
        case .networkInfo: return "网络信息"
        case .routeFlows: return "连接流向"
        }
    }

    var systemImage: String {
        switch self {
        case .networkActivity: return "waveform.path.ecg"
        case .recentRequests: return "list.bullet.rectangle"
        case .capabilities: return "switch.2"
        case .latency: return "speedometer"
        case .availability: return "checkmark.seal"
        case .proxyTraffic: return "paperplane"
        case .networkInfo: return "network"
        case .routeFlows: return "water.waves"
        }
    }
}

@Observable @MainActor
final class OverviewCardLayoutStore {
    static let shared = OverviewCardLayoutStore()

    struct CardItem: Identifiable, Equatable, Codable {
        let id: OverviewCardID
        var isVisible: Bool
    }

    private static let storageKey = "sdp.overview.cardLayout"
    var items: [CardItem]

    var visibleCards: [OverviewCardID] {
        items.filter(\.isVisible).map(\.id)
    }

    private init() {
        if let data = UserDefaults.standard.data(forKey: Self.storageKey),
           let decoded = try? JSONDecoder().decode([CardItem].self, from: data) {
            var seen = Set<OverviewCardID>()
            var normalized = decoded.filter { seen.insert($0.id).inserted }
            for card in OverviewCardID.allCases where seen.insert(card).inserted {
                normalized.append(CardItem(id: card, isVisible: true))
            }
            self.items = normalized
        } else {
            self.items = OverviewCardID.allCases.map { CardItem(id: $0, isVisible: true) }
        }
    }

    func setVisible(_ id: OverviewCardID, _ visible: Bool) {
        guard let idx = items.firstIndex(where: { $0.id == id }),
              items[idx].isVisible != visible else { return }
        items[idx].isVisible = visible
        save()
    }

    func move(fromOffsets source: IndexSet, toOffset destination: Int) {
        items.move(fromOffsets: source, toOffset: destination)
        save()
    }

    func reset() {
        items = OverviewCardID.allCases.map { CardItem(id: $0, isVisible: true) }
        save()
    }

    private func save() {
        if let data = try? JSONEncoder().encode(items) {
            UserDefaults.standard.set(data, forKey: Self.storageKey)
        }
    }
}

struct OverviewCardLayoutPopover: View {
    private let store = OverviewCardLayoutStore.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("概览卡片")
                    .font(.headline)
                Spacer()
                Button("恢复默认") {
                    store.reset()
                }
                .font(.caption)
                .buttonStyle(.borderless)
            }
            .padding(.horizontal, 12)
            .padding(.top, 12)

            Text("拖动调整顺序，开关控制显示")
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 12)

            List {
                ForEach(store.items) { item in
                    HStack(spacing: 8) {
                        Image(systemName: "line.3.horizontal")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(.tertiary)
                        Image(systemName: item.id.systemImage)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(.secondary)
                            .frame(width: 16)
                        Text(item.id.title)
                            .font(.subheadline)
                        Spacer(minLength: 8)
                        Toggle(
                            "",
                            isOn: Binding(
                                get: { item.isVisible },
                                set: { store.setVisible(item.id, $0) }
                            )
                        )
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .controlSize(.mini)
                    }
                    .padding(.vertical, 2)
                    .listRowInsets(EdgeInsets(top: 5, leading: 10, bottom: 5, trailing: 10))
                    .listRowBackground(Color.clear)
                }
                .onMove { source, destination in
                    store.move(fromOffsets: source, toOffset: destination)
                }
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .frame(height: CGFloat(store.items.count) * 34 + 8)
            .background(
                Color.primary.opacity(0.045),
                in: RoundedRectangle(cornerRadius: 10, style: .continuous)
            )
            .overlay {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(Color.primary.opacity(0.08), lineWidth: 0.75)
            }
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            .padding(.horizontal, 12)
            .padding(.bottom, 12)
        }
        .frame(width: 260)
    }
}

/// 概览页：纯布局壳视图，不观察 NEStateStore 或高频流量 store，
/// 仅协调生命周期与瀑布流列数；各卡片拆为独立子视图分别订阅自身数据源。
struct OverviewPane: View {
    let model: AppModel
    var onNavigate: ((MainSection) -> Void)? = nil
    var onOpenRoute: ((ProfileRoute) -> Void)? = nil
    private let cardLayout = OverviewCardLayoutStore.shared

    var body: some View {
        let visible = cardLayout.visibleCards
        GeometryReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    OverviewMasonryLayout(columnCount: columnCount(for: proxy.size.width), spacing: 16) {
                        OverviewConnectionCard(model: model)
                        ForEach(visible) { id in
                            cardView(for: id)
                        }
                    }
                }
                .padding(.horizontal, AppPageLayout.horizontalPadding)
                .padding(.vertical, 16)
            }
        }
        .onAppear {
            let sources = OverviewSubscriptionHelper.sources(from: ProfileStore.shared)
            OverviewProbeStore.shared.refreshInitialIfNeeded(subscriptionSources: sources)
        }
    }

    @ViewBuilder
    private func cardView(for id: OverviewCardID) -> some View {
        switch id {
        case .networkActivity:
            OverviewNetworkActivityCard(onNavigate: onNavigate)
        case .recentRequests:
            OverviewRecentRequestsCard(onNavigate: onNavigate)
        case .capabilities:
            OverviewCapabilitiesCard(onNavigate: onNavigate, onOpenRoute: onOpenRoute)
        case .latency:
            OverviewLatencyCard()
        case .availability:
            OverviewAvailabilityCard()
        case .proxyTraffic:
            OverviewProxyTrafficCard(onNavigate: onNavigate)
        case .networkInfo:
            OverviewNetworkInfoCard()
        case .routeFlows:
            OverviewRouteFlowsCard()
        }
    }

    private func columnCount(for width: CGFloat) -> Int {
        if width < 660 { return 1 }
        if width <= 1080 { return 2 }
        return 3
    }
}

// MARK: - 概览共用辅助

private enum OverviewSubscriptionHelper {
    @MainActor
    static func sources(from profileStore: ProfileStore) -> [(name: String, url: String)] {
        var out: [(name: String, url: String)] = []
        var seen = Set<String>()
        if let entry = profileStore.entries.first(where: { $0.id == profileStore.activeID }),
           entry.mode == .subscription {
            let u = entry.url.trimmingCharacters(in: .whitespacesAndNewlines)
            if !u.isEmpty, seen.insert(u).inserted {
                out.append((name: entry.name, url: u))
            }
        }
        for (name, provider) in profileStore.profile.proxyProviders.sorted(by: { $0.key < $1.key }) {
            let u = provider.url.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !u.isEmpty, seen.insert(u).inserted else { continue }
            let displayName = name.hasPrefix("surge-") ? String(name.dropFirst(6)) : name
            out.append((name: displayName, url: u))
        }
        return out
    }
}

private enum OverviewCardHelpers {
    @ViewBuilder
    static func latencyBoundText(_ value: Int?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 1) {
            if let value {
                OverviewNumericText(
                    text: "\(value)",
                    font: .caption.weight(.semibold),
                    color: .white
                )
                .equatable()
            } else {
                Text("--")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.60))
            }
            Text("ms")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.70))
        }
        .frame(width: 52, alignment: .trailing)
        .lineLimit(1)
    }

    @ViewBuilder
    static func metricPair(
        systemImage: String,
        tint: Color,
        value: String,
        unit: String
    ) -> some View {
        HStack(spacing: 5) {
            Image(systemName: systemImage)
                .font(.system(size: 14, weight: .bold))
                .foregroundStyle(tint)
            HStack(alignment: .firstTextBaseline, spacing: 2) {
                OverviewNumericText(
                    text: value,
                    font: .subheadline.weight(.semibold),
                    color: .white
                )
                .equatable()
                OverviewNumericText(
                    text: unit,
                    font: .caption.weight(.light),
                    color: .white.opacity(0.80)
                )
                .equatable()
            }
            .lineLimit(1)
        }
    }

    static func buildTopologyFlows(from requests: [RequestRow]) -> [OverviewRouteFlow] {
        var counts: [String: (source: String, rule: String, chain: String, exit: String, count: Int)] = [:]
        for r in requests {
            let localRaw = r.localAddress ?? "127.0.0.1"
            let source = localRaw.split(separator: ":").first.map(String.init) ?? localRaw
            let ruleRaw = r.rule ?? "MATCH"
            let ruleParts = ruleRaw.split(separator: ",", maxSplits: 2)
            let ruleLabel: String
            if ruleParts.count >= 2 {
                let kind = ruleParts[0].trimmingCharacters(in: .whitespaces)
                var val = ruleParts[1].trimmingCharacters(in: .whitespaces)
                if val.hasPrefix("http://") || val.hasPrefix("https://") {
                    if let url = URL(string: val), !url.lastPathComponent.isEmpty, url.lastPathComponent != "/" {
                        val = url.lastPathComponent
                    } else if let last = val.split(separator: "/").last, !last.isEmpty {
                        val = String(last)
                    }
                }
                ruleLabel = "\(kind): \(val)"
            } else {
                ruleLabel = ruleRaw
            }
            let chain = r.group ?? ""
            let exit = r.exit
            let key = "\(source)|\(ruleLabel)|\(chain)|\(exit)"
            var cur = counts[key] ?? (source, ruleLabel, chain, exit, 0)
            cur.count += 1
            counts[key] = cur
        }
        return counts
            .map { OverviewRouteFlow(id: $0.key, source: $0.value.source, rule: $0.value.rule,
                                     chainEntry: $0.value.chain, chainExit: $0.value.exit, count: $0.value.count) }
            .sorted { $0.count > $1.count }
            .prefix(24)
            .map { $0 }
    }
}

// MARK: - 0. 连接控制（固定首卡，不参与排序与显隐）

private struct OverviewConnectionCard: View {
    @ObservedObject var model: AppModel
    @State private var showingProfileEditor = false

    private static let activeTimerCyan = Color(red: 0.35, green: 0.94, blue: 1.0)
    private static let cardGradient = LinearGradient(
        colors: [
            Color(red: 0.11, green: 0.13, blue: 0.17).opacity(0.90),
            Color(red: 0.02, green: 0.02, blue: 0.03).opacity(0.95),
        ],
        startPoint: .top,
        endPoint: .bottom
    )

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 8) {
                Button {
                    model.setVPNWanted(!model.vpnOn)
                } label: {
                    HStack(alignment: .center, spacing: 8) {
                        OverviewFlamePulseIcon(isActive: model.vpnOn)
                            .equatable()
                            .background(
                                Circle()
                                    .fill(Color.white.opacity(0.14))
                            )
                            .overlay(
                                Circle()
                                    .strokeBorder(Color.white.opacity(0.12), lineWidth: 0.5)
                            )

                        Text(model.vpnOn ? "已启动" : "点击启动")
                            .font(.headline.weight(.bold))
                            .foregroundStyle(.white)
                            .lineLimit(1)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Spacer(minLength: 4)

                if model.vpnOn, let connectedDate = model.vpnConnectedDate {
                    OverviewDurationText(
                        connectedDate: connectedDate,
                        color: Self.activeTimerCyan
                    )
                    .shadow(color: Self.activeTimerCyan.opacity(0.45), radius: 5, x: 0, y: 0)
                } else {
                    Text("00:00:00")
                        .font(.system(size: 16, weight: .bold))
                        .monospacedDigit()
                        .foregroundStyle(Color.white.opacity(0.42))
                        .lineLimit(1)
                }
            }
            .frame(maxWidth: .infinity, minHeight: OverviewCardStyle.headerMinHeight, alignment: .leading)
            .padding(.leading, OverviewCardStyle.headerLeadingPadding)
            .padding(.trailing, OverviewCardStyle.headerTrailingPadding)
            .padding(.top, OverviewCardStyle.headerTopPadding)
            .padding(.bottom, OverviewCardStyle.headerBottomPadding)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            OverviewRoutingArcSwitcher(
                mode: model.routingMode,
                onSelect: { newMode in
                    withAnimation(.spring(response: 0.38, dampingFraction: 0.78)) {
                        model.setRoutingMode(newMode)
                    }
                }
            )
            .padding(.horizontal, OverviewCardStyle.contentHorizontalPadding)
            .padding(.vertical, 10)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            HStack(alignment: .center, spacing: 8) {
                OverviewConnectionProfileMenuLeaf(
                    model: model,
                    onEditProfile: { showingProfileEditor = true }
                )

                Spacer(minLength: 8)

                HStack(spacing: 6) {
                    Text("按需连接")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.white.opacity(0.82))
                        .lineLimit(1)
                    Toggle("", isOn: Binding(
                        get: { model.vpnOnDemand },
                        set: { model.setVPNonDemand($0) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                }
            }
            .frame(minHeight: 20)
            .padding(.horizontal, OverviewCardStyle.contentHorizontalPadding)
            .padding(.top, 12)
            .padding(.bottom, OverviewCardStyle.contentBottomPadding)
        }
        .foregroundStyle(.white)
        .environment(\.colorScheme, .dark)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .clipShape(RoundedRectangle(cornerRadius: OverviewCardStyle.cornerRadius, style: .continuous))
        .background {
            let shape = RoundedRectangle(cornerRadius: OverviewCardStyle.cornerRadius, style: .continuous)
            shape
                .fill(Self.cardGradient)
                .glassEffect(.clear, in: shape)
                .allowsHitTesting(false)
        }
        .sheet(isPresented: $showingProfileEditor) {
            ProfileEditorSheet(entryID: ProfileStore.shared.activeID, model: model)
        }
    }
}

/// 独立的配置菜单叶：单独观察 ProfileStore，避免配置列表变动牵连顶栏与圆弧重算。
private struct OverviewConnectionProfileMenuLeaf: View {
    @ObservedObject var model: AppModel
    @ObservedObject private var profileStore = ProfileStore.shared
    var onEditProfile: () -> Void

    var body: some View {
        Menu {
            ForEach(profileStore.entries) { entry in
                Button {
                    if ProfileStore.shared.switchTo(entry.id) {
                        model.applyProfileChange()
                    }
                } label: {
                    if entry.id == profileStore.activeID {
                        Label(entry.name, systemImage: "checkmark")
                            .labelStyle(.titleAndIcon)
                    } else {
                        Label {
                            Text(entry.name)
                        } icon: {
                            MenuBlankIcon.image
                        }
                        .labelStyle(.titleAndIcon)
                    }
                }
                .labelStyle(.titleAndIcon)
            }

            if model.routingMode == .global && !model.globalProxyChoices.isEmpty {
                Divider()
                Menu {
                    Picker("全局出口", selection: globalProxyBinding) {
                        Text("自动（\(model.defaultGlobalProxyTarget ?? "无")）")
                            .tag("")
                        ForEach(model.globalProxyChoices, id: \.self) { name in
                            Text(name).tag(name)
                        }
                    }
                    .pickerStyle(.inline)
                } label: {
                    Label("全局出口：\(currentGlobalProxyLabel)", systemImage: "point.3.connected.trianglepath.dotted")
                        .labelStyle(.titleAndIcon)
                }
                .labelStyle(.titleAndIcon)
            }

            Divider()
            Button {
                onEditProfile()
            } label: {
                Label("编辑配置", systemImage: "square.and.pencil")
                    .labelStyle(.titleAndIcon)
            }
            .labelStyle(.titleAndIcon)
        } label: {
            HStack(spacing: 8) {
                Image(systemName: "doc.text")
                    .font(.system(size: 16, weight: .bold))
                    .foregroundStyle(.white)
                HStack(spacing: 4) {
                    Text(activeProfileName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Image(systemName: "chevron.down")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.white.opacity(0.72))
                }
            }
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
    }

    private var activeProfileName: String {
        profileStore.entries.first { $0.id == profileStore.activeID }?.name ?? "默认配置"
    }

    private var currentGlobalProxyLabel: String {
        let current = globalProxyBinding.wrappedValue
        if current.isEmpty {
            return "自动（\(model.defaultGlobalProxyTarget ?? "无")）"
        }
        return current
    }

    private var globalProxyBinding: Binding<String> {
        let choices = model.globalProxyChoices
        return Binding(
            get: {
                let current = model.globalProxy
                if current.isEmpty { return "" }
                return choices.first { $0.caseInsensitiveCompare(current) == .orderedSame } ?? ""
            },
            set: { model.setGlobalProxy($0) }
        )
    }
}

private struct OverviewRoutingArcSwitcher: View {
    let mode: RoutingMode
    var onSelect: (RoutingMode) -> Void

    private static let modes: [RoutingMode] = [.direct, .rule, .global]

    private var selectedIndex: Int {
        Self.modes.firstIndex(of: mode) ?? 1
    }

    private func color(for mode: RoutingMode) -> Color {
        switch mode {
        case .direct: return .green
        case .rule: return Color(red: 0.32, green: 0.88, blue: 1.0)
        case .global: return .orange
        }
    }

    var body: some View {
        let activeColor = color(for: mode)

        GeometryReader { geo in
            let width = geo.size.width
            let height = max(geo.size.height, 1)
            let trackLineWidth: CGFloat = 12
            let activeLineWidth: CGFloat = 12.5
            let horizontalInset: CGFloat = 14
            let halfChord = max(width / 2 - horizontalInset, 24)
            let arcTopY: CGFloat = 26
            let maxSagitta = max(height - arcTopY - 10, 26)
            let sagitta = min(max(halfChord * 0.36, 30), maxSagitta)
            let radius = (halfChord * halfChord + sagitta * sagitta) / (2 * sagitta)
            let halfAngleDeg = asin(min(max(Double(halfChord / radius), 0), 1)) * 180.0 / .pi
            let trackStartDeg = -90.0 - halfAngleDeg
            let trackEndDeg = -90.0 + halfAngleDeg
            let segmentSpanDeg = (trackEndDeg - trackStartDeg) / 3.0
            let activeStartDeg = trackStartDeg + Double(selectedIndex) * segmentSpanDeg
            let activeEndDeg = activeStartDeg + segmentSpanDeg
            let center = CGPoint(x: width / 2, y: arcTopY + radius)
            let arcBottomY = arcTopY + sagitta

            ZStack {
                OverviewRoutingArcSectorShape(
                    center: center,
                    radius: radius,
                    capRadius: activeLineWidth / 2,
                    apexY: arcBottomY,
                    startDeg: activeStartDeg,
                    endDeg: activeEndDeg
                )
                .fill(
                    LinearGradient(
                        colors: [
                            activeColor.opacity(0.42),
                            activeColor.opacity(0.18),
                            activeColor.opacity(0.04),
                        ],
                        startPoint: UnitPoint(x: 0.5, y: arcTopY / height),
                        endPoint: UnitPoint(x: 0.5, y: arcBottomY / height)
                    )
                )

                OverviewRoutingArcStrokeShape(
                    center: center,
                    radius: radius,
                    startDeg: trackStartDeg,
                    endDeg: trackEndDeg
                )
                .stroke(
                    Color(red: 0.24, green: 0.31, blue: 0.43).opacity(0.85),
                    style: StrokeStyle(lineWidth: trackLineWidth, lineCap: .round)
                )

                OverviewRoutingArcStrokeShape(
                    center: center,
                    radius: radius,
                    startDeg: activeStartDeg,
                    endDeg: activeEndDeg
                )
                .stroke(
                    activeColor,
                    style: StrokeStyle(lineWidth: activeLineWidth, lineCap: .round)
                )
                .shadow(color: activeColor.opacity(0.55), radius: 6, x: 0, y: 0)

                ForEach(Array(Self.modes.enumerated()), id: \.element.id) { index, item in
                    let midDeg = trackStartDeg + (Double(index) + 0.5) * segmentSpanDeg
                    let rad = midDeg * .pi / 180.0
                    let labelRadius = radius + 18
                    let ix = center.x + CGFloat(cos(rad)) * labelRadius
                    let iy = center.y + CGFloat(sin(rad)) * labelRadius
                    let isSelected = item == mode

                    HStack(spacing: 3) {
                        Image(systemName: item.symbol)
                            .font(.system(size: 13.5, weight: .bold))
                        Text(item.title)
                            .font(.system(size: 11.5, weight: isSelected ? .bold : .semibold))
                    }
                    .foregroundStyle(isSelected ? color(for: item) : Color.white.opacity(0.62))
                    .rotationEffect(.degrees(midDeg + 90))
                    .position(x: ix, y: iy)
                    .allowsHitTesting(false)
                }

                HStack(spacing: 0) {
                    ForEach(Self.modes) { item in
                        Button {
                            onSelect(item)
                        } label: {
                            Color.clear
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .animation(.spring(response: 0.38, dampingFraction: 0.78), value: mode)
        }
        .frame(height: 90)
    }
}

private struct OverviewRoutingArcSectorShape: Shape {
    let center: CGPoint
    let radius: CGFloat
    let capRadius: CGFloat
    let apexY: CGFloat
    var startDeg: Double
    var endDeg: Double

    var animatableData: AnimatablePair<Double, Double> {
        get { AnimatablePair(startDeg, endDeg) }
        set {
            startDeg = newValue.first
            endDeg = newValue.second
        }
    }

    func path(in rect: CGRect) -> Path {
        var path = Path()
        let apex = CGPoint(x: center.x, y: apexY)
        let startRad = startDeg * .pi / 180.0
        let endRad = endDeg * .pi / 180.0
        let leftCapCenter = CGPoint(
            x: center.x + CGFloat(cos(startRad)) * radius,
            y: center.y + CGFloat(sin(startRad)) * radius
        )
        let rightCapCenter = CGPoint(
            x: center.x + CGFloat(cos(endRad)) * radius,
            y: center.y + CGFloat(sin(endRad)) * radius
        )

        // 从底部顶点 apex 分别求到左右两个圆头圆的外切点（屏幕坐标 +y 向下：左切点逆时针偏移 -α，右切点顺时针偏移 +α）
        let leftTangent = outerTangentPoint(from: apex, toCircleAt: leftCapCenter, radius: capRadius, sign: -1)
        let rightTangent = outerTangentPoint(from: apex, toCircleAt: rightCapCenter, radius: capRadius, sign: 1)

        path.move(to: apex)
        path.addLine(to: leftTangent)
        path.addLine(to: leftCapCenter)
        path.addArc(
            center: center,
            radius: radius,
            startAngle: .degrees(startDeg),
            endAngle: .degrees(endDeg),
            clockwise: false
        )
        path.addLine(to: rightTangent)
        path.closeSubpath()
        return path
    }

    private func outerTangentPoint(
        from apex: CGPoint,
        toCircleAt capCenter: CGPoint,
        radius r: CGFloat,
        sign: Double
    ) -> CGPoint {
        let dx = Double(capCenter.x - apex.x)
        let dy = Double(capCenter.y - apex.y)
        let dist = hypot(dx, dy)
        guard dist > Double(r) + 1e-4, r > 0 else { return capCenter }
        let baseAngle = atan2(dy, dx)
        let offset = asin(min(max(Double(r) / dist, 0), 1))
        let tangentAngle = baseAngle + sign * offset
        let tangentLen = sqrt(max(0, dist * dist - Double(r * r)))
        return CGPoint(
            x: apex.x + CGFloat(cos(tangentAngle) * tangentLen),
            y: apex.y + CGFloat(sin(tangentAngle) * tangentLen)
        )
    }
}

private struct OverviewRoutingArcStrokeShape: Shape {
    let center: CGPoint
    let radius: CGFloat
    var startDeg: Double
    var endDeg: Double

    var animatableData: AnimatablePair<Double, Double> {
        get { AnimatablePair(startDeg, endDeg) }
        set {
            startDeg = newValue.first
            endDeg = newValue.second
        }
    }

    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.addArc(
            center: center,
            radius: radius,
            startAngle: .degrees(startDeg),
            endAngle: .degrees(endDeg),
            clockwise: false
        )
        return path
    }
}

/// 独立的连接时长叶：用 OverviewNumericText + 1s 定时器，不牵连卡片其他区域重算。
private struct OverviewDurationText: View {
    let connectedDate: Date
    let color: Color
    @State private var durationText: String = "00:00:00"

    var body: some View {
        OverviewNumericText(
            text: durationText,
            font: .system(size: 16, weight: .bold),
            color: color
        )
        .equatable()
        .onAppear {
            durationText = Self.formattedDuration(from: connectedDate, to: Date())
        }
        .task(id: connectedDate) {
            while !Task.isCancelled {
                let next = Self.formattedDuration(from: connectedDate, to: Date())
                if next != durationText { durationText = next }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private static func formattedDuration(from start: Date, to now: Date) -> String {
        let total = max(0, Int(now.timeIntervalSince(start)))
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        let seconds = total % 60
        return String(format: "%02d:%02d:%02d", hours, minutes, seconds)
    }
}

// MARK: - 1. 网络活动 (Network Activity)

private struct OverviewNetworkActivityCard: View {
    var onNavigate: ((MainSection) -> Void)?

    var body: some View {
        OverviewGlassCard(
            title: "网络活动",
            systemImage: "waveform.path.ecg.rectangle",
            gradient: .blue,
            contentHorizontalPadding: 0,
            contentTopPadding: 0
        ) {
            OverviewGlassCapsuleButton(title: "统计") {
                onNavigate?(.requests)
            }
        } content: {
            NetworkActivityContent()
        }
    }
}

/// 卡片内容壳：本身不读 store，由 4 个细粒度叶视图各自观察自己的字段，
/// 速率变化不再牵连总量文本与 Swift Charts 圆环重算，全部动画保持原样。
private struct NetworkActivityContent: View {
    var body: some View {
        VStack(spacing: 12) {
            VStack(spacing: 0) {
                NetworkActivityDumbbellLeaf()
                Rectangle()
                    .fill(Color.white.opacity(0.20))
                    .frame(height: 0.5)
            }

            HStack(alignment: .center, spacing: 12) {
                NetworkActivityRatesLeaf()

                Spacer(minLength: 8)

                HStack(alignment: .center, spacing: 12) {
                    NetworkActivityRatioRingLeaf()
                    NetworkActivityTotalsLeaf()
                }
            }
            .padding(.horizontal, 14)
        }
    }
}

private struct NetworkActivityDumbbellLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        OverviewTrafficDumbbellChart(
            samples: traffic.trafficSamples,
            isActive: traffic.isVPNActive,
            uploadTint: .white,
            downloadTint: Color(red: 1.0, green: 0.88, blue: 0.45),
            minimumScale: 1024,
            height: 84
        )
        .equatable()
    }
}

private struct NetworkActivityRatesLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            OverviewCardHelpers.metricPair(systemImage: "arrow.up.circle", tint: .white,
                                           value: traffic.upRateValue, unit: traffic.upRateUnit)
            OverviewCardHelpers.metricPair(systemImage: "arrow.down.circle",
                                           tint: Color(red: 1.0, green: 0.88, blue: 0.45),
                                           value: traffic.downRateValue, unit: traffic.downRateUnit)
        }
    }
}

private struct NetworkActivityRatioRingLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        let up = Double(traffic.ratioUpPermille)
        let down = Double(max(0, 1000 - traffic.ratioUpPermille))
        OverviewRatioRing(
            segments: [
                (up, .white),
                (down, Color(red: 1.0, green: 0.88, blue: 0.45)),
            ]
        )
        .equatable()
    }
}

private struct NetworkActivityTotalsLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            OverviewCardHelpers.metricPair(systemImage: "arrow.up.circle.fill", tint: .white,
                                           value: traffic.totalUpValue, unit: traffic.totalUpUnit)
            OverviewCardHelpers.metricPair(systemImage: "arrow.down.circle.fill",
                                           tint: Color(red: 1.0, green: 0.88, blue: 0.45),
                                           value: traffic.totalDownValue, unit: traffic.totalDownUnit)
        }
    }
}

// MARK: - 2. 最近请求 (Recent Requests)

private struct OverviewRecentRequestsCard: View {
    var onNavigate: ((MainSection) -> Void)?

    var body: some View {
        OverviewGlassCard(
            title: "最近请求",
            systemImage: "text.badge.checkmark",
            gradient: .green,
            contentHorizontalPadding: 0,
            contentTopPadding: 0,
            clipsContent: false
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "请求") {
                    onNavigate?(.requests)
                }
                OverviewGlassCapsuleButton(title: "日志") {
                    onNavigate?(.logs)
                }
            }
        } content: {
            RecentRequestsContent()
        }
    }
}

/// 卡片内容壳：折线图、连接/内存双行指标与请求状态环形图拆为独立叶视图，
/// sparklineFrameID 每秒推进时不会牵连未变化的连接数、内存与环形图重算。
private struct RecentRequestsContent: View {
    var body: some View {
        VStack(spacing: 12) {
            VStack(spacing: 0) {
                RecentRequestsSparklineLeaf()
                    .zIndex(1)
                Rectangle()
                    .fill(Color.white.opacity(0.20))
                    .frame(height: 0.5)
                    .zIndex(0)
            }

            HStack(alignment: .center, spacing: 12) {
                RecentRequestsLeftMetricsLeaf()

                Spacer(minLength: 8)

                RecentRequestsStatusLeaf()
            }
            .padding(.horizontal, 14)
        }
    }
}

private struct RecentRequestsSparklineLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        OverviewSparklineChart(
            primarySamples: traffic.connectionCounts,
            primaryTint: .white,
            pulseTint: Color(red: 1.0, green: 0.88, blue: 0.45),
            scaleStyle: .count,
            minimumScale: 10,
            height: 84,
            frameID: traffic.sparklineFrameID,
            sampleInterval: traffic.sparklineSampleInterval,
            isPaused: !traffic.isVPNActive
        )
        .equatable()
    }
}

private struct RecentRequestsLeftMetricsLeaf: View {
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            OverviewCardHelpers.metricPair(
                systemImage: "arrow.left.arrow.right.circle",
                tint: .white,
                value: "\(traffic.activeConnectionCount)",
                unit: "连接"
            )
            OverviewCardHelpers.metricPair(
                systemImage: "memorychip",
                tint: Color(red: 1.0, green: 0.88, blue: 0.45),
                value: traffic.memoryValue,
                unit: traffic.memoryUnit
            )
        }
    }
}

private struct RecentRequestsStatusLeaf: View {
    private struct StatusCounts: Equatable {
        var active: Int = 0
        var completed: Int = 0
        var blocked: Int = 0
        var failed: Int = 0

        var total: Int { active + completed + blocked + failed }

        static func compute(from rows: [RequestRow]) -> StatusCounts {
            var c = StatusCounts()
            for row in rows {
                switch row.state {
                case .active: c.active += 1
                case .completed: c.completed += 1
                case .rejected, .blocked: c.blocked += 1
                case .failed: c.failed += 1
                }
            }
            return c
        }
    }

    private static let activeColor = Color(red: 0.45, green: 0.94, blue: 1.0)
    private static let completedColor = Color.white
    private static let blockedColor = Color(red: 1.0, green: 0.86, blue: 0.40)
    private static let failedColor = Color(red: 1.0, green: 0.50, blue: 0.50)

    @State private var counts = StatusCounts()

    var body: some View {
        let segments: [(value: Double, color: Color)] = counts.total > 0
            ? [
                (Double(counts.active), Self.activeColor),
                (Double(counts.completed), Self.completedColor),
                (Double(counts.blocked), Self.blockedColor),
                (Double(counts.failed), Self.failedColor),
            ]
            : [(1, Color.white.opacity(0.28))]

        HStack(alignment: .center, spacing: 10) {
            OverviewRatioRing(segments: segments)
                .equatable()

            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 8) {
                GridRow {
                    statusItem(label: "进行中", count: counts.active, tint: Self.activeColor)
                    statusItem(label: "已完成", count: counts.completed, tint: Self.completedColor)
                }
                GridRow {
                    statusItem(label: "拦截", count: counts.blocked, tint: Self.blockedColor)
                    statusItem(label: "失败", count: counts.failed, tint: Self.failedColor)
                }
            }
        }
        .onAppear {
            RequestsStore.shared.addObserver()
            refreshCounts()
        }
        .onDisappear {
            RequestsStore.shared.removeObserver()
        }
        .onReceive(RequestsStore.shared.$revision) { _ in
            refreshCounts()
        }
    }

    private func refreshCounts() {
        let next = StatusCounts.compute(from: RequestsStore.shared.rows)
        if next != counts { counts = next }
    }

    private func statusItem(label: String, count: Int, tint: Color) -> some View {
        HStack(alignment: .center, spacing: 4) {
            Circle()
                .fill(tint)
                .frame(width: 6, height: 6)
            Text(label)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(.white.opacity(0.80))
                .lineLimit(1)
            OverviewNumericText(
                text: "\(count)",
                font: .system(size: 11.5, weight: .semibold),
                color: .white
            )
            .equatable()
            .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
    }
}

// MARK: - 3. 能力开关 (Capabilities)

private struct OverviewCapabilitiesCard: View {
    @ObservedObject private var vpn = MergedVPN.shared
    @State private var mitmEnabled = MITMSettings.isEnabled
    @State private var captureEnabled = MITMSettings.isCaptureEnabled
    var onNavigate: ((MainSection) -> Void)?
    var onOpenRoute: ((ProfileRoute) -> Void)?

    var body: some View {
        OverviewGlassCard(
            title: "能力开关",
            systemImage: "switch.2",
            gradient: .purple,
            contentHorizontalPadding: 0,
            contentTopPadding: 0,
            contentBottomPadding: 4
        ) {
            OverviewGlassCapsuleButton(title: "规则") {
                onNavigate?(.rules)
            }
        } content: {
            VStack(spacing: 0) {
                capabilityRow(
                    title: "MITM 解密",
                    systemImage: "lock.shield",
                    toggle: Binding(
                        get: { mitmEnabled },
                        set: { val in
                            mitmEnabled = val
                            MITMSettings.setEnabled(val)
                            MergedTunnel.shared.refreshMITMConfig()
                        }
                    ),
                    onTap: { onOpenRoute?(.mitm) }
                )
                capabilityDivider
                capabilityRow(
                    title: "流量抓包",
                    systemImage: "square.stack.3d.down.right",
                    toggle: Binding(
                        get: { captureEnabled },
                        set: { val in
                            captureEnabled = val
                            MITMSettings.setCaptureEnabled(val)
                            MergedTunnel.shared.refreshMITMConfig()
                        }
                    ),
                    onTap: { onOpenRoute?(.capture) }
                )
                capabilityDivider
                capabilityRow(
                    title: "系统代理",
                    systemImage: "network.badge.shield.half.filled",
                    toggle: Binding(
                        get: { vpn.takeoverMode.appliesSystemProxy },
                        set: { on in vpn.setTakeoverMode(on ? .proxyFirst : .full) }
                    )
                )
                capabilityDivider
                capabilityRow(
                    title: "增强模式（全接管）",
                    systemImage: "globe.badge.chevron.backward",
                    toggle: Binding(
                        get: { vpn.takeoverMode.installsDefaultRoute },
                        set: { on in vpn.setTakeoverMode(on ? .full : .standard) }
                    )
                )
                capabilityDivider
                capabilityRow(
                    title: "DNS 设置",
                    systemImage: "network",
                    detailText: dnsCapabilitySummary,
                    onTap: { onOpenRoute?(.dns) }
                )
                capabilityDivider
                capabilityRow(
                    title: "GeoIP 数据库",
                    systemImage: "globe.asia.australia",
                    detailText: GeoIPSource.activeSourceText,
                    onTap: { onOpenRoute?(.geoip) }
                )
            }
        }
        .onAppear {
            mitmEnabled = MITMSettings.isEnabled
            captureEnabled = MITMSettings.isCaptureEnabled
        }
    }

    private var capabilityDivider: some View {
        Rectangle()
            .fill(Color.white.opacity(0.18))
            .frame(height: 0.5)
            .padding(.horizontal, 14)
    }

    private func capabilityRow(
        title: String,
        systemImage: String,
        detailText: String? = nil,
        toggle: Binding<Bool>? = nil,
        onTap: (() -> Void)? = nil
    ) -> some View {
        HStack(spacing: 10) {
            Group {
                if let onTap {
                    Button(action: onTap) {
                        capabilityRowLabel(title: title, systemImage: systemImage, detailText: detailText)
                    }
                    .buttonStyle(.plain)
                } else {
                    capabilityRowLabel(title: title, systemImage: systemImage, detailText: detailText)
                }
            }

            if let toggle {
                Toggle("", isOn: toggle)
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
            }

            // 统一保留固定宽度箭头槽位，保证所有行的 Toggle 纵向对齐
            Group {
                if let onTap {
                    Button(action: onTap) {
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.white.opacity(0.82))
                    }
                    .buttonStyle(.plain)
                } else {
                    Color.clear
                }
            }
            .frame(width: 14, height: 14)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private func capabilityRowLabel(
        title: String,
        systemImage: String,
        detailText: String?
    ) -> some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 22)
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.white)
                .lineLimit(1)
            Spacer(minLength: 4)
            if let detailText {
                Text(detailText)
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.78))
                    .lineLimit(1)
            }
        }
        .contentShape(Rectangle())
    }

    private var dnsCapabilitySummary: String {
        let count = MergedTunnel.shared.dnsServers.count + MergedTunnel.shared.dnsEncryptedServers.count
        switch MergedTunnel.shared.dnsMode {
        case "system": return "系统"
        case "mixed": return "混合 · \(count)"
        default: return count == 0 ? "自定义" : "自定义 · \(count)"
        }
    }
}

// MARK: - 4. 延迟 (Latency)

private struct OverviewLatencyCard: View {
    @State private var latencyTooltip: OverviewLatencyTooltipState?
    @State private var showingLatencyDetail = false

    var body: some View {
        OverviewGlassCard(
            title: "延迟",
            systemImage: "speedometer",
            gradient: .teal,
            clipsContent: false
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    latencyTooltip = nil
                    OverviewProbeStore.shared.refreshLatencies()
                }
                OverviewGlassCapsuleButton(title: "详情") {
                    showingLatencyDetail = true
                }
            }
        } content: {
            LatencyCardContent(latencyTooltip: $latencyTooltip)
        }
        .sheet(isPresented: $showingLatencyDetail) {
            OverviewLatencyDetailSheet(probes: OverviewProbeStore.shared)
        }
    }
}

/// 卡片内容叶：测速期间逐轮采样只在这里刷新，玻璃外壳不参与重算。
private struct LatencyCardContent: View {
    private let probes = OverviewProbeStore.shared
    @Binding var latencyTooltip: OverviewLatencyTooltipState?

    var body: some View {
        let items = probes.selectedLatencyItems
        if items.isEmpty {
            Text("未选择延迟目标")
                .font(.caption)
                .foregroundStyle(.white.opacity(0.70))
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 12)
        }
        ZStack(alignment: .topLeading) {
            VStack(spacing: 0) {
                ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                    HStack(alignment: .center, spacing: 10) {
                        HStack(spacing: 6) {
                            OverviewServiceAssetIcon(assetName: item.assetName)
                            Text(item.name)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                        }
                        .frame(width: 82, alignment: .leading)

                        OverviewCardHelpers.latencyBoundText(item.statistics?.min)

                        OverviewLatencyRangeBar(
                            statistics: item.statistics,
                            itemID: item.id,
                            coordinateSpaceName: "overviewLatencyCard",
                            onHoverAverage: { id, next in
                                withAnimation(.easeInOut(duration: 0.15)) {
                                    if let next {
                                        latencyTooltip = next
                                    } else if latencyTooltip?.id == id {
                                        latencyTooltip = nil
                                    }
                                }
                            }
                        )
                        .frame(maxWidth: .infinity)

                        OverviewCardHelpers.latencyBoundText(item.statistics?.max)
                    }
                    .frame(height: 22)
                    if index < items.count - 1 {
                        Rectangle()
                            .fill(Color.white.opacity(0.18))
                            .frame(height: 0.5)
                            .padding(.vertical, 8)
                    }
                }
            }

            if let tip = latencyTooltip {
                OverviewLatencyTooltipView(value: tip.value)
                    .fixedSize()
                    .position(x: tip.position.x, y: tip.position.y)
                    .transition(.opacity.combined(with: .scale(scale: 0.96)))
                    .allowsHitTesting(false)
                    .zIndex(20)
            }
        }
        .coordinateSpace(name: "overviewLatencyCard")
    }
}

// MARK: - 5. 可用性 (Availability)

private struct OverviewAvailabilityCard: View {
    private let probes = OverviewProbeStore.shared
    @State private var showingAvailabilityDetail = false

    var body: some View {
        OverviewGlassCard(
            title: "可用性",
            systemImage: "checkmark.seal",
            gradient: .rose
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    probes.refreshAvailabilities()
                }
                OverviewGlassCapsuleButton(title: "详情") {
                    showingAvailabilityDetail = true
                }
            }
        } content: {
            AvailabilityContent()
        }
        .sheet(isPresented: $showingAvailabilityDetail) {
            OverviewAvailabilityDetailSheet(probes: probes)
        }
    }

}

private struct AvailabilityContent: View {
    private let probes = OverviewProbeStore.shared

    var body: some View {
            if probes.selectedAvailabilityItems.isEmpty {
                Text("未选择可用性目标")
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.70))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 12)
            }
            VStack(spacing: 0) {
                ForEach(Array(probes.selectedAvailabilityItems.enumerated()), id: \.element.id) { index, item in
                    HStack(alignment: .center, spacing: 8) {
                        HStack(spacing: 6) {
                            OverviewServiceAssetIcon(assetName: item.assetName)
                            Text(item.name)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                        }
                        // 名字列平时固定 96pt 保证逐行对齐；窗口压到最窄时整行最小
                        // 宽度会超过瀑布流列宽，这里允许它收缩，余下列宽不变。
                        .frame(minWidth: 0, idealWidth: 96, maxWidth: 96, alignment: .leading)

                        // 列间距先让位：极窄时收到 0，把宽度留给名字列。
                        Spacer(minLength: 0)

                        HStack(spacing: 6) {
                            Image(systemName: overviewAvailabilitySymbol(item.status))
                                .font(.system(size: 11.5, weight: .semibold))
                                .foregroundStyle(overviewAvailabilityCardTint(item.status))
                                .frame(width: 14, height: 14)
                            if item.testing {
                                OverviewAvailabilityTestingText(
                                    font: .subheadline.weight(.semibold),
                                    color: overviewAvailabilityCardTint(item.status)
                                )
                            } else {
                                Text(overviewAvailabilityLabel(item.status))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(overviewAvailabilityCardTint(item.status))
                                    .lineLimit(1)
                            }
                        }
                        .frame(width: 78, alignment: .leading)

                        Spacer(minLength: 0)

                        Text(overviewRegionFlag(item.regionCode))
                            .font(.callout)
                            .frame(width: 24)

                        OverviewCardHelpers.latencyBoundText(item.ms)
                    }
                    .frame(height: 22)
                    if index < probes.selectedAvailabilityItems.count - 1 {
                        Rectangle()
                            .fill(Color.white.opacity(0.18))
                            .frame(height: 0.5)
                            .padding(.vertical, 8)
                    }
                }
            }
        
    }
}


// MARK: - 6. 代理流量 (Proxy Traffic)

private struct OverviewProxyTrafficCard: View {
    var onNavigate: ((MainSection) -> Void)?

    var body: some View {
        OverviewGlassCard(
            title: "代理流量",
            systemImage: "paperplane",
            gradient: .orange
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    let sources = OverviewSubscriptionHelper.sources(from: ProfileStore.shared)
                    OverviewProbeStore.shared.refreshProviderTraffics(sources: sources, force: true)
                }
                OverviewGlassCapsuleButton(title: "代理") {
                    onNavigate?(.proxies)
                }
            }
        } content: {
            ProxyTrafficCardContent()
        }
    }
}

/// 卡片内容叶：订阅流量与配置切换的观察收敛于此，玻璃外壳不参与重算。
private struct ProxyTrafficCardContent: View {
    private let probes = OverviewProbeStore.shared
    @ObservedObject private var profileStore = ProfileStore.shared
    @State private var providerDetailsExpanded = true

    private var subscriptionSources: [(name: String, url: String)] {
        OverviewSubscriptionHelper.sources(from: profileStore)
    }

    var body: some View {
        let totalUsed = probes.providerTraffics.reduce(Int64(0)) { $0 + $1.used }
        let totalRemaining = probes.providerTraffics.reduce(Int64(0)) { $0 + $1.remaining }
        let totalBytes = probes.providerTraffics.reduce(Int64(0)) { $0 + $1.total }
        let totalPercentage: Double = totalBytes > 0
            ? (Double(totalUsed) / Double(totalBytes) * 10_000).rounded() / 100
            : 0
        let totalFmt = OverviewFormat.splitBytes(UInt64(max(0, totalBytes)))
        let usedFmt = OverviewFormat.splitBytes(UInt64(max(0, totalUsed)))
        let remFmt = OverviewFormat.splitBytes(UInt64(max(0, totalRemaining)))
        let usedTint: Color = .white

        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(alignment: .firstTextBaseline, spacing: 6) {
                            Text("总流量")
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.76))
                            OverviewNumericText(
                                text: totalFmt.value,
                                font: .title2.weight(.semibold),
                                color: .white
                            )
                            .equatable()
                            OverviewNumericText(
                                text: totalFmt.unit,
                                font: .subheadline.weight(.light),
                                color: .white.opacity(0.80)
                            )
                            .equatable()
                        }
                        OverviewNumericText(
                            text: String(format: "%.2f%% 已用", totalPercentage),
                            font: .caption.weight(.medium),
                            color: usedTint
                        )
                        .equatable()
                    }

                    Spacer(minLength: 12)

                    VStack(alignment: .trailing, spacing: 6) {
                        HStack(alignment: .firstTextBaseline, spacing: 5) {
                            Circle().fill(usedTint).frame(width: 7, height: 7)
                            OverviewNumericText(
                                text: usedFmt.value,
                                font: .subheadline.weight(.semibold),
                                color: .white
                            )
                            .equatable()
                            OverviewNumericText(
                                text: usedFmt.unit,
                                font: .caption.weight(.light),
                                color: .white.opacity(0.80)
                            )
                            .equatable()
                        }
                        HStack(alignment: .firstTextBaseline, spacing: 5) {
                            Circle().fill(Color.white.opacity(0.45)).frame(width: 7, height: 7)
                            OverviewNumericText(
                                text: remFmt.value,
                                font: .subheadline.weight(.semibold),
                                color: .white
                            )
                            .equatable()
                            OverviewNumericText(
                                text: remFmt.unit,
                                font: .caption.weight(.light),
                                color: .white.opacity(0.80)
                            )
                            .equatable()
                        }
                    }
                }

                OverviewPercentageUsageGrid(
                    percentage: totalPercentage,
                    unitPercentage: 1,
                    rows: 5,
                    usedTint: usedTint
                )
                .equatable()
            }
            .contentShape(Rectangle())
            .onTapGesture {
                guard !probes.providerTraffics.isEmpty else { return }
                withAnimation(.smooth(duration: 0.35)) {
                    providerDetailsExpanded.toggle()
                }
            }

            if providerDetailsExpanded && !probes.providerTraffics.isEmpty {
                Rectangle()
                    .fill(Color.white.opacity(0.20))
                    .frame(height: 0.5)

                ForEach(probes.providerTraffics) { summary in
                    let sUsed = OverviewFormat.splitBytes(UInt64(max(0, summary.used)))
                    let sRem = OverviewFormat.splitBytes(UInt64(max(0, summary.remaining)))
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(alignment: .firstTextBaseline) {
                            Text(summary.name)
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                                .truncationMode(.tail)

                            Spacer(minLength: 8)

                            HStack(alignment: .firstTextBaseline, spacing: 5) {
                                HStack(alignment: .firstTextBaseline, spacing: 2) {
                                    OverviewNumericText(
                                        text: sUsed.value,
                                        font: .subheadline.weight(.medium),
                                        color: .white
                                    )
                                    .equatable()
                                    OverviewNumericText(
                                        text: sUsed.unit,
                                        font: .caption2.weight(.light),
                                        color: .white.opacity(0.78)
                                    )
                                    .equatable()
                                }

                                Text("/")
                                    .font(.footnote)
                                    .foregroundStyle(.white.opacity(0.65))

                                HStack(alignment: .firstTextBaseline, spacing: 2) {
                                    OverviewNumericText(
                                        text: sRem.value,
                                        font: .subheadline.weight(.medium),
                                        color: .white
                                    )
                                    .equatable()
                                    OverviewNumericText(
                                        text: sRem.unit,
                                        font: .caption2.weight(.light),
                                        color: .white.opacity(0.78)
                                    )
                                    .equatable()
                                }
                            }
                            .fixedSize(horizontal: true, vertical: false)
                        }

                        OverviewPercentageUsageGrid(
                            percentage: summary.percentage,
                            unitPercentage: 5,
                            rows: 1,
                            usedTint: usedTint
                        )
                        .equatable()
                    }
                }
            } else if probes.providerTraffics.isEmpty {
                Text(
                    probes.refreshingProviders
                        ? "正在获取订阅流量…"
                        : (subscriptionSources.isEmpty ? "当前配置暂无订阅链接" : "订阅未返回流量信息，点击刷新重试")
                )
                .font(.caption)
                .foregroundStyle(.white.opacity(0.76))
            }
        }
        .onChange(of: profileStore.activeID) { _, _ in
            let sources = subscriptionSources
            probes.loadCachedProviderTraffics(sources: sources)
            if !sources.isEmpty {
                probes.refreshProviderTraffics(sources: sources)
            }
        }
    }
}

// MARK: - 7. 网络信息 (Network Info)

private struct OverviewNetworkInfoCard: View {
    private let probes = OverviewProbeStore.shared
    @State private var hidePrivateIP = false

    var body: some View {
        OverviewGlassCard(
            title: "网络信息",
            systemImage: "network",
            gradient: .indigo
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(
                    title: hidePrivateIP ? "显示" : "隐藏",
                    systemImage: hidePrivateIP ? "eye" : "eye.slash"
                ) {
                    hidePrivateIP.toggle()
                }
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    probes.refreshNetworkInfo()
                }
            }
        } content: {
            NetworkInfoContent(hidePrivateIP: hidePrivateIP)
        }
    }
}

/// 卡片内容叶：网络信息只在这里刷新。
private struct NetworkInfoContent: View {
    let hidePrivateIP: Bool
    private let probes = OverviewProbeStore.shared

    var body: some View {
        let infos = probes.networkInfos
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(infos.enumerated()), id: \.element.id) { index, info in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Image(systemName: info.symbolName)
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(.white)
                            Menu {
                                if info.id == "domestic" {
                                    ForEach(OverviewProbeStore.DomesticIPSource.allCases) { src in
                                        Button {
                                            probes.selectDomesticIPSource(src)
                                        } label: {
                                            if probes.domesticIPSource == src {
                                                Label(src.displayName, systemImage: "checkmark")
                                            } else {
                                                Text(src.displayName)
                                            }
                                        }
                                    }
                                } else {
                                    ForEach(OverviewProbeStore.GlobalIPSource.allCases) { src in
                                        Button {
                                            probes.selectGlobalIPSource(src)
                                        } label: {
                                            if probes.globalIPSource == src {
                                                Label(src.displayName, systemImage: "checkmark")
                                            } else {
                                                Text(src.displayName)
                                            }
                                        }
                                    }
                                }
                            } label: {
                                HStack(spacing: 4) {
                                    Text(info.source)
                                        .font(.subheadline.weight(.semibold))
                                        .lineLimit(1)
                                    Image(systemName: "chevron.down")
                                        .font(.system(size: 10, weight: .semibold))
                                        .foregroundStyle(.white.opacity(0.75))
                                }
                                .foregroundStyle(.white)
                                .contentShape(Rectangle())
                            }
                            .menuStyle(.button)
                            .buttonStyle(.plain)
                            .menuIndicator(.hidden)
                            .fixedSize()
                            Spacer(minLength: 8)
                            Text(info.title)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.white)
                                .frame(height: 22)
                                .overviewOutlinedCapsuleTag(tint: Color.white.opacity(0.82))
                        }

                        if info.loading {
                            Text("查询中…")
                                .font(.title3.weight(.bold))
                                .foregroundStyle(.white.opacity(0.75))
                        } else if info.failed || info.ip.isEmpty {
                            Text("获取失败")
                                .font(.title3.weight(.bold))
                                .foregroundStyle(.white.opacity(0.75))
                        } else {
                            Text(hidePrivateIP ? "•••.•••.•••.•••" : info.ip)
                                .font(.title3.weight(.bold))
                                .foregroundStyle(.white)
                                .monospacedDigit()
                                .lineLimit(1)
                                .minimumScaleFactor(0.75)
                                .textSelection(.enabled)
                        }

                        Text(info.location.isEmpty ? " " : info.location)
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.78))
                            .lineLimit(1)
                    }
                    if index < infos.count - 1 {
                        Rectangle()
                            .fill(Color.white.opacity(0.18))
                            .frame(height: 0.5)
                            .padding(.vertical, 12)
                    }
                }
            }
    }
}

// MARK: - 8. 连接流向 (Connection Flows)

private struct OverviewRouteFlowsCard: View {
    @State private var flowsPaused = false
    @State private var showingTopologyFullScreen = false

    var body: some View {
        OverviewGlassCard(
            title: "连接流向",
            systemImage: "water.waves",
            gradient: .slate,
            contentHorizontalPadding: 1,
            contentTopPadding: 0,
            contentBottomPadding: 1,
            clipsContent: true
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(
                    title: flowsPaused ? "继续" : "暂停",
                    systemImage: flowsPaused ? "play.fill" : "pause.fill"
                ) {
                    flowsPaused.toggle()
                }
                OverviewGlassCapsuleButton(
                    title: "全屏",
                    systemImage: "arrow.up.left.and.arrow.down.right"
                ) {
                    showingTopologyFullScreen = true
                }
            }
        } content: {
            RouteFlowsContent(paused: flowsPaused)
        }
        .sheet(isPresented: $showingTopologyFullScreen) {
            RouteFlowsFullScreenSheet(onClose: { showingTopologyFullScreen = false })
        }
    }

    /// 内容叶：请求流每秒变化，重算只发生在这里，玻璃外壳与头部不参与。
    private struct RouteFlowsContent: View {
        let paused: Bool
        @State private var cachedTopologyFlows: [OverviewRouteFlow] = []
        @State private var lastFlowsUpdatedAt: Date = .distantPast
        private let minRefreshInterval: TimeInterval = 1.5

        var body: some View {
            Group {
                if cachedTopologyFlows.isEmpty {
                    VStack(spacing: 8) {
                        Image(systemName: "apple.meditate")
                            .font(.title2)
                        Text("暂无连接流向数据，请稍候…")
                            .font(.footnote)
                    }
                    .foregroundStyle(.white.opacity(0.80))
                    .frame(maxWidth: .infinity, minHeight: 200)
                } else {
                    OverviewTopologyChart(flows: cachedTopologyFlows)
                        .equatable()
                        .frame(maxWidth: .infinity, minHeight: 220, maxHeight: 260)
                        .clipShape(
                            UnevenRoundedRectangle(
                                topLeadingRadius: 0,
                                bottomLeadingRadius: OverviewCardStyle.cornerRadius - 1,
                                bottomTrailingRadius: OverviewCardStyle.cornerRadius - 1,
                                topTrailingRadius: 0,
                                style: .continuous
                            )
                        )
                }
            }
            .onAppear {
                RequestsStore.shared.addObserver()
                refreshIfChanged(force: true)
            }
            .onDisappear {
                RequestsStore.shared.removeObserver()
            }
            .onReceive(RequestsStore.shared.$revision) { _ in
                guard !paused else { return }
                refreshIfChanged(force: false)
            }
            .onChange(of: paused) { _, isPaused in
                if !isPaused { refreshIfChanged(force: true) }
            }
        }

        private func refreshIfChanged(force: Bool) {
            guard !paused else { return }
            let now = Date()
            if !force, now.timeIntervalSince(lastFlowsUpdatedAt) < minRefreshInterval { return }
            lastFlowsUpdatedAt = now
            let next = OverviewCardHelpers.buildTopologyFlows(from: RequestsStore.shared.rows)
            if next != cachedTopologyFlows { cachedTopologyFlows = next }
        }
    }

    private struct RouteFlowsFullScreenSheet: View {
        var onClose: () -> Void
        @State private var flows: [OverviewRouteFlow] = []

        var body: some View {
            VStack(spacing: 12) {
                HStack {
                    Text("连接流向拓扑")
                        .font(.headline)
                    Spacer()
                    Button("关闭", action: onClose)
                }
                if flows.isEmpty {
                    Text("暂无连接流向数据")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    OverviewTopologyChart(
                        flows: flows,
                        exitLabelWidthRatio: 0.16,
                        labelFontSize: 8.5,
                        labelFontWeight: .regular,
                        usePrimaryLabelColor: true
                    )
                    .equatable()
                    .padding(4)
                }
            }
            .padding(18)
            .frame(minWidth: 1020, idealWidth: 1120, minHeight: 680, idealHeight: 740)
            .onAppear {
                flows = OverviewCardHelpers.buildTopologyFlows(from: RequestsStore.shared.rows)
            }
            .onReceive(RequestsStore.shared.$revision) { _ in
                let next = OverviewCardHelpers.buildTopologyFlows(from: RequestsStore.shared.rows)
                if next != flows { flows = next }
            }
        }
    }
}
