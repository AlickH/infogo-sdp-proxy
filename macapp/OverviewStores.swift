import SwiftUI
import FlameShared
import Combine
import Observation
import Darwin
import SystemConfiguration

// MARK: - 概览

/// 首页高频流量/连接数采样 store：只承接每秒刷新的速率、连接数与内存指标，
/// 与低频探测 store 彻底隔离，避免每秒刷新牵连整页卡片重排与玻璃重合成。
@MainActor
@Observable
final class OverviewTrafficStore {
    static let shared = OverviewTrafficStore()

    var trafficSamples: [OverviewTrafficSample] = []
    var connectionCounts: [Double] = Array(repeating: 0, count: 24)
    var sparklineFrameID: Date = Date()
    let sparklineSampleInterval: TimeInterval = 1.0
    var isVPNActive: Bool = false
    /// NE 隧道启动时间（与「实时统计」同源，用于统一概览卡片「已启动」计时起点）。
    var tunnelStartedAt: Date? = nil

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
    var memoryValue: String = "0.00"
    var memoryUnit: String = "B"

    @ObservationIgnored private var lastTotalUp: UInt64 = 0
    @ObservationIgnored private var lastTotalDown: UInt64 = 0
    @ObservationIgnored private var lastActiveTCP: Int = 0
    @ObservationIgnored private var lastActiveUDP: Int = 0
    @ObservationIgnored private var lastMemoryBytes: UInt64 = 0
    @ObservationIgnored private var lastUpBytes: UInt64?
    @ObservationIgnored private var lastDownBytes: UInt64?
    @ObservationIgnored private var lastSampleAt: Date?
    @ObservationIgnored private var lastStateUpdatedAt: Double = 0
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private var pollGeneration: UInt64 = 0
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

    /// 隧道从 connecting 真正进入 connected 时调用：刷新缓存的 NE 会话并确保轮询立刻启动。
    func onTunnelConnected() {
        if !isVPNActive { isVPNActive = true }
        MergedTunnel.invalidateLiveSessionCache()
        ensurePollingLoop()
    }

    func stopObserving() {
        stopSampling()
    }

    private func resetForDisconnect() {
        stopSampling()
        if tunnelStartedAt != nil { tunnelStartedAt = nil }
        if !trafficSamples.isEmpty { trafficSamples = [] }
        if upRateValue != "0.00" { upRateValue = "0.00" }
        if upRateUnit != "B/s" { upRateUnit = "B/s" }
        if downRateValue != "0.00" { downRateValue = "0.00" }
        if downRateUnit != "B/s" { downRateUnit = "B/s" }
        if memoryValue != "0.00" { memoryValue = "0.00" }
        if memoryUnit != "B" { memoryUnit = "B" }
        lastTotalUp = 0
        lastTotalDown = 0
        lastActiveTCP = 0
        lastActiveUDP = 0
        lastMemoryBytes = 0
        lastUpBytes = nil
        lastDownBytes = nil
        lastSampleAt = nil
        lastStateUpdatedAt = 0
        let zeros = Array(repeating: 0.0, count: maxSamples)
        if connectionCounts != zeros { connectionCounts = zeros }
        sparklineFrameID = Date()
    }

    private func ensurePollingLoop() {
        guard isVPNActive, pollTask == nil else { return }
        pollGeneration &+= 1
        let gen = pollGeneration
        pollTask = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.pollOnce()
            while !Task.isCancelled && self.pollGeneration == gen && self.isVPNActive {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled && self.pollGeneration == gen && self.isVPNActive else { break }
                await self.pollOnce()
            }
            if self.pollGeneration == gen {
                self.pollTask = nil
            }
        }
    }

    private func pollOnce() async {
        guard isVPNActive else { return }
        if let m = await MergedTunnel.fetchLiveMetrics() {
            if let neStart = m.startedAt {
                if tunnelStartedAt != neStart { tunnelStartedAt = neStart }
            } else if tunnelStartedAt == nil {
                // 兼容尚未重启的旧 NE：向 traffic-stats 取一次 startedAt 对齐起点。
                if let stats = await MergedTunnel.fetchTrafficStats() {
                    tunnelStartedAt = stats.startedAt
                }
            }
            applyLiveSample(
                up: m.up,
                down: m.down,
                activeTCP: m.activeTCP,
                activeUDP: m.activeUDP,
                memoryBytes: m.memoryBytes,
                activeRequestCount: m.activeRequestCount,
                timestamp: m.updatedAt
            )
            return
        }
        // IPC 暂不可用时（如刚启动瞬间）回退读 NEStateStore 内存快照；快照尚未加载时跳过，不塞假 0。
        let store = NEStateStore.shared
        let state = store.state
        guard !state.isEmpty else { return }
        let traffic = state["traffic"] as? [String: Any] ?? [:]
        let up = (traffic["up"] as? NSNumber)?.uint64Value ?? lastTotalUp
        let down = (traffic["down"] as? NSNumber)?.uint64Value ?? lastTotalDown
        let stream = state["stream"] as? [String: Any] ?? [:]
        let tcp = (stream["activeTcpConnections"] as? NSNumber)?.intValue ?? lastActiveTCP
        let udp = (stream["activeUDPFlows"] as? NSNumber)?.intValue ?? lastActiveUDP
        let mem = (state["memoryBytes"] as? NSNumber)?.uint64Value ?? lastMemoryBytes
        let ts = (state["updatedAt"] as? NSNumber)?.doubleValue ?? Date().timeIntervalSince1970
        applyLiveSample(
            up: up,
            down: down,
            activeTCP: tcp,
            activeUDP: udp,
            memoryBytes: mem,
            activeRequestCount: nil,
            timestamp: ts
        )
    }

    private func applyLiveSample(
        up: UInt64,
        down: UInt64,
        activeTCP tcp: Int,
        activeUDP udp: Int,
        memoryBytes mem: UInt64,
        activeRequestCount: Int?,
        timestamp: Double
    ) {
        if up != lastTotalUp || down != lastTotalDown {
            let upTot = OverviewFormat.splitBytes(up)
            if totalUpValue != upTot.value { totalUpValue = upTot.value }
            if totalUpUnit != upTot.unit { totalUpUnit = upTot.unit }
            let dnTot = OverviewFormat.splitBytes(down)
            if totalDownValue != dnTot.value { totalDownValue = dnTot.value }
            if totalDownUnit != dnTot.unit { totalDownUnit = dnTot.unit }
            let sumBytes = Double(up) + Double(down)
            let nextPermille = sumBytes > 0 ? Int((Double(up) / sumBytes * 1000.0).rounded()) : 500
            if ratioUpPermille != nextPermille { ratioUpPermille = nextPermille }
        }
        lastTotalUp = up
        lastTotalDown = down
        lastActiveTCP = tcp
        lastActiveUDP = udp
        // 统一「最近请求」卡片折线图与下方连接/活跃数的统计口径：优先使用 RequestsStore 实时活跃请求数。
        let requests = RequestsStore.shared
        let unifiedActive: Int
        if requests.hasObservers && requests.hasLoadedOnce {
            unifiedActive = requests.activeCount
        } else if let reqActive = activeRequestCount {
            unifiedActive = reqActive
        } else {
            unifiedActive = tcp + udp
        }
        if mem != lastMemoryBytes {
            lastMemoryBytes = mem
            let memFmt = OverviewFormat.splitBytes(mem)
            if memoryValue != memFmt.value { memoryValue = memFmt.value }
            if memoryUnit != memFmt.unit { memoryUnit = memFmt.unit }
        }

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

        connectionCounts.append(Double(unifiedActive))
        if connectionCounts.count > maxSamples {
            connectionCounts.removeFirst(connectionCounts.count - maxSamples)
        }
        sparklineFrameID = now
    }

    func stopSampling() {
        pollGeneration &+= 1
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
        let assetName: String
        let url: String
        var samples: [Int] = []
        var failed = false
        var testing = false

        var statistics: OverviewLatencyStatistics? {
            var minV = Int.max
            var maxV = Int.min
            var sum = 0
            var count = 0
            for v in samples where v > 0 {
                if v < minV { minV = v }
                if v > maxV { maxV = v }
                sum += v
                count += 1
            }
            guard count > 0 else { return nil }
            let avgV = Int((Double(sum) / Double(count)).rounded())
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

    struct LocalNetworkInfo: Equatable, Sendable {
        var interfaceName: String = ""
        var isWiFi: Bool = false
        var lanIPv4: String = ""
        var lanIPv6: String = ""
        var gatewayIPv4: String = ""
        var gatewayIPv6: String = ""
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
        var ipv6: String = ""
        var ipv6Loading = false
        var ipv6Failed = false
    }

    enum NATType: Equatable, Sendable {
        case openInternet
        case fullCone
        case restrictedCone
        case portRestrictedCone
        case symmetric
        case udpBlocked

        var shortTitle: String {
            switch self {
            case .openInternet: return "公网直连"
            case .fullCone: return "NAT1 · 完全锥形"
            case .restrictedCone: return "NAT2 · 地址受限"
            case .portRestrictedCone: return "NAT3 · 端口受限"
            case .symmetric: return "NAT4 · 对称型"
            case .udpBlocked: return "UDP 不可用"
            }
        }

        var detailHint: String {
            switch self {
            case .openInternet: return "本机直接拥有公网 IPv4，无 NAT 转换"
            case .fullCone: return "完全锥形 NAT（NAT1），P2P / 游戏联机穿透效果最好"
            case .restrictedCone: return "地址受限锥形 NAT（NAT2），大多数 P2P 可正常打洞"
            case .portRestrictedCone: return "端口受限锥形 NAT（NAT3），常规家用宽带常见类型"
            case .symmetric: return "对称型 NAT（NAT4），P2P 直连打洞困难，通常需要中继"
            case .udpBlocked: return "STUN UDP 探测无响应，当前链路或代理节点可能不支持 UDP"
            }
        }
    }

    var localNetworkInfo = LocalNetworkInfo()
    var natType: NATType? = nil
    var natProbing: Bool = false
    @ObservationIgnored private var natTask: Task<Void, Never>?
    @ObservationIgnored private var natGeneration = 0

    struct ProviderTrafficSummary: Identifiable, Equatable {
        let id: String
        let name: String
        let url: String
        let used: Int64
        let remaining: Int64
        let total: Int64
        let percentage: Double
    }

    var providerTraffics: [ProviderTrafficSummary] = []
    var refreshingProviders = false
    var latencyItems: [LatencyItem] = [
        .init(id: "baidu", name: "Baidu", assetName: "Baidu",
              url: "https://apps.bdimg.com/favicon.ico"),
        .init(id: "cloudflare", name: "Cloudflare", assetName: "Cloudflare",
              url: "https://www.cloudflare.com/favicon.ico"),
        .init(id: "apple", name: "Apple", assetName: "Apple",
              url: "http://captive.apple.com"),
        .init(id: "github", name: "GitHub", assetName: "GitHub",
              url: "https://github.githubassets.com/favicon.ico"),
        .init(id: "youtube", name: "YouTube", assetName: "YouTube",
              url: "https://yt3.ggpht.com/favicon.ico"),
        .init(id: "bytedance", name: "ByteDance", assetName: "ByteDance",
              url: "https://lf3-zlink-tos.ugurl.cn/obj/zebra-public/resource_lmmizj_1632398893.png"),
        .init(id: "bilibili", name: "Bilibili", assetName: "Bilibili",
              url: "https://i0.hdslb.com/bfs/face/member/noface.jpg@24w_24h_1c"),
        .init(id: "wechat", name: "WeChat", assetName: "WeChat",
              url: "https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico"),
        .init(id: "taobao", name: "Taobao", assetName: "Taobao",
              url: "https://img.alicdn.com/imgextra/i2/O1CN01qnQCrN1VkzAWiU4Hs_!!6000000002692-2-tps-33-33.png"),
        .init(id: "jsdelivr", name: "jsDelivr", assetName: "jsDelivr",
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
    @ObservationIgnored private var isProbingDomesticNetwork = false
    @ObservationIgnored private var isProbingGlobalNetwork = false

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
        localNetworkInfo = Self.detectLocalNetworkInfo()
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
        refreshLocalNetworkInfo()
        if force {
            WiFiName.shared.refresh()
        }
        refreshDomesticNetworkInfo(force: force)
        refreshGlobalNetworkInfo(force: force)
        refreshNATType(force: force)
    }

    func refreshLocalNetworkInfo() {
        let next = Self.detectLocalNetworkInfo()
        if localNetworkInfo != next {
            localNetworkInfo = next
        }
    }

    func refreshNATType(force: Bool = false) {
        if !force, natProbing { return }
        natTask?.cancel()
        natGeneration &+= 1
        let gen = natGeneration
        let localIPv4 = localNetworkInfo.lanIPv4
        natProbing = true
        natTask = Task.detached(priority: .utility) { [weak self] in
            let detected = STUNNATDetector.detect(localIPv4: localIPv4)
            await MainActor.run {
                guard let self, self.natGeneration == gen else { return }
                self.natType = detected
                self.natProbing = false
            }
        }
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
            networkInfos[0].ipv6Loading = true
            networkInfos[0].ipv6Failed = false
        }
        domesticNetworkTask = Task {
            async let v4Task = Self.fetchDomesticIP(source: source)
            async let v6Task = Self.fetchDomesticIPv6()
            let domRes = await v4Task
            if self.domesticNetworkGeneration == gen, !self.networkInfos.isEmpty {
                self.networkInfos[0].loading = false
                if let domRes {
                    self.networkInfos[0].ip = domRes.ip
                    self.networkInfos[0].location = domRes.location
                    self.networkInfos[0].failed = false
                } else {
                    self.networkInfos[0].failed = true
                }
            }
            let domV6 = await v6Task
            guard self.domesticNetworkGeneration == gen else { return }
            if !self.networkInfos.isEmpty {
                self.networkInfos[0].ipv6Loading = false
                if let domV6 {
                    self.networkInfos[0].ipv6 = domV6
                    self.networkInfos[0].ipv6Failed = false
                } else {
                    self.networkInfos[0].ipv6 = ""
                    self.networkInfos[0].ipv6Failed = true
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
            networkInfos[1].ipv6Loading = true
            networkInfos[1].ipv6Failed = false
        }
        globalNetworkTask = Task {
            async let v4Task = Self.fetchGlobalIP(source: source)
            async let v6Task = Self.fetchGlobalIPv6(source: source)
            let gloRes = await v4Task
            if self.globalNetworkGeneration == gen, self.networkInfos.count >= 2 {
                self.networkInfos[1].loading = false
                if let gloRes {
                    self.networkInfos[1].ip = gloRes.ip
                    self.networkInfos[1].location = gloRes.location
                    self.networkInfos[1].failed = false
                } else {
                    self.networkInfos[1].failed = true
                }
            }
            let gloV6 = await v6Task
            guard self.globalNetworkGeneration == gen else { return }
            if self.networkInfos.count >= 2 {
                self.networkInfos[1].ipv6Loading = false
                if let gloV6 {
                    self.networkInfos[1].ipv6 = gloV6
                    self.networkInfos[1].ipv6Failed = false
                } else {
                    self.networkInfos[1].ipv6 = ""
                    self.networkInfos[1].ipv6Failed = true
                }
            }
            self.isProbingGlobalNetwork = false
        }
    }

    private static func isValidIPv6(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.contains(":") else { return false }
        var addr = in6_addr()
        return trimmed.withCString { inet_pton(AF_INET6, $0, &addr) } == 1
    }

    private static func stripZoneID(_ ip: String) -> String {
        if let idx = ip.firstIndex(of: "%") {
            return String(ip[..<idx])
        }
        return ip
    }

    /// 读取本机物理网卡（en*）的内网 IPv4/IPv6 与路由器默认网关 IPv4/IPv6（即使 VPN 开启也绕开 utun 取真实物理网卡）。
    private static func detectLocalNetworkInfo() -> LocalNetworkInfo {
        var ipv4ByIface: [String: String] = [:]
        var ipv6ByIface: [String: [String]] = [:]

        var addrs: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&addrs) == 0, let first = addrs {
            defer { freeifaddrs(addrs) }
            var ptr: UnsafeMutablePointer<ifaddrs>? = first
            while let cur = ptr {
                defer { ptr = cur.pointee.ifa_next }
                guard let sa = cur.pointee.ifa_addr else { continue }
                let flags = Int32(cur.pointee.ifa_flags)
                guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0 else { continue }
                let name = String(cString: cur.pointee.ifa_name)
                guard name.hasPrefix("en") else { continue }
                let family = sa.pointee.sa_family
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if family == UInt8(AF_INET) {
                    if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = String(cString: host)
                        if !ip.hasPrefix("169.254."), ipv4ByIface[name] == nil {
                            ipv4ByIface[name] = ip
                        }
                    }
                } else if family == UInt8(AF_INET6) {
                    if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = stripZoneID(String(cString: host))
                        if ip != "::1" {
                            ipv6ByIface[name, default: []].append(ip)
                        }
                    }
                }
            }
        }

        let candidateIfaces = Set(ipv4ByIface.keys).union(ipv6ByIface.keys).sorted { lhs, rhs in
            let lHasV4 = ipv4ByIface[lhs] != nil
            let rHasV4 = ipv4ByIface[rhs] != nil
            if lHasV4 != rHasV4 { return lHasV4 }
            if lhs == "en0" { return true }
            if rhs == "en0" { return false }
            return lhs < rhs
        }
        let primaryIface = candidateIfaces.first ?? ""
        let lanIPv4 = ipv4ByIface[primaryIface] ?? ""

        let v6List = ipv6ByIface[primaryIface] ?? []
        let lanIPv6: String = {
            if let global = v6List.first(where: {
                let lower = $0.lowercased()
                return lower.hasPrefix("2") || lower.hasPrefix("3")
            }) { return global }
            if let ula = v6List.first(where: {
                let lower = $0.lowercased()
                return lower.hasPrefix("fc") || lower.hasPrefix("fd")
            }) { return ula }
            return v6List.first ?? ""
        }()

        var gatewayIPv4 = ""
        var gatewayIPv6 = ""
        if let store = SCDynamicStoreCreate(nil, "FlameOverviewNetInfo" as CFString, nil, nil) {
            func findRouter(proto: String, preferIface: String) -> String {
                var fallback = ""
                if let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/\(proto)" as CFString) as? [String] {
                    for key in keys {
                        guard let dict = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                              let routerRaw = dict["Router"] as? String,
                              !routerRaw.isEmpty else { continue }
                        let router = stripZoneID(routerRaw)
                        let iface = (dict["InterfaceName"] as? String) ?? ""
                        if !preferIface.isEmpty && iface == preferIface {
                            return router
                        }
                        if fallback.isEmpty && iface.hasPrefix("en") {
                            fallback = router
                        }
                    }
                }
                if !fallback.isEmpty { return fallback }
                if let global = SCDynamicStoreCopyValue(store, "State:/Network/Global/\(proto)" as CFString) as? [String: Any],
                   let routerRaw = global["Router"] as? String,
                   !routerRaw.isEmpty {
                    let iface = (global["PrimaryInterface"] as? String) ?? ""
                    if iface.hasPrefix("en") || iface.isEmpty {
                        return stripZoneID(routerRaw)
                    }
                }
                return ""
            }
            gatewayIPv4 = findRouter(proto: "IPv4", preferIface: primaryIface)
            gatewayIPv6 = findRouter(proto: "IPv6", preferIface: primaryIface)
        }

        var isWiFi = false
        if !primaryIface.isEmpty,
           let allIfaces = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] {
            isWiFi = allIfaces.contains { iface in
                (SCNetworkInterfaceGetBSDName(iface) as String?) == primaryIface
                    && SCNetworkInterfaceGetInterfaceType(iface) == kSCNetworkInterfaceTypeIEEE80211
            }
        }

        return LocalNetworkInfo(
            interfaceName: primaryIface,
            isWiFi: isWiFi,
            lanIPv4: lanIPv4,
            lanIPv6: lanIPv6,
            gatewayIPv4: gatewayIPv4,
            gatewayIPv6: gatewayIPv6
        )
    }

    private static func makeHTTPSURL(host: String, path: String = "/", queryItems: [URLQueryItem]? = nil) -> URL? {
        var comps = URLComponents()
        comps.scheme = "https"
        comps.host = host
        comps.path = path
        comps.queryItems = queryItems
        return comps.url
    }

    private static func fetchDomesticIPv6() async -> String? {
        let session = makeSession(timeout: 4)
        defer { session.finishTasksAndInvalidate() }
        let hosts = ["6.ipw.cn", "v6.ident.me"]
        for host in hosts {
            guard let url = makeHTTPSURL(host: host) else { continue }
            var req = URLRequest(url: url, timeoutInterval: 4)
            applyBrowserHeaders(to: &req)
            if let (data, resp) = try? await session.data(for: req),
               let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
               let text = String(data: data, encoding: .utf8) {
                let candidate = text.trimmingCharacters(in: .whitespacesAndNewlines)
                if isValidIPv6(candidate) { return candidate }
            }
        }
        return nil
    }

    private static func fetchGlobalIPv6(source: GlobalIPSource) async -> String? {
        let session = makeSession(timeout: 4)
        defer { session.finishTasksAndInvalidate() }

        func probeIPSB() async -> String? {
            let ts = "\(Int(Date().timeIntervalSince1970))"
            guard let url = makeHTTPSURL(host: "api-ipv6.ip.sb", path: "/geoip",
                                         queryItems: [URLQueryItem(name: "t", value: ts)]) else { return nil }
            let req = URLRequest(url: url, timeoutInterval: 4)
            guard let (data, resp) = try? await session.data(for: req),
                  let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let ip = (obj["ip"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  isValidIPv6(ip) else { return nil }
            return ip
        }

        func probeIPInfo() async -> String? {
            guard let url = makeHTTPSURL(host: "v6.ipinfo.io", path: "/json") else { return nil }
            let req = URLRequest(url: url, timeoutInterval: 4)
            guard let (data, resp) = try? await session.data(for: req),
                  let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let ip = (obj["ip"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  isValidIPv6(ip) else { return nil }
            return ip
        }

        switch source {
        case .ipInfo:
            if let ip = await probeIPInfo() { return ip }
            return await probeIPSB()
        case .ipSB, .cloudflare, .ipWhois, .ipAPI:
            if let ip = await probeIPSB() { return ip }
            return await probeIPInfo()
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

    private static let ip138IPRegex = try! NSRegularExpression(pattern: "您的IP地址是[：:]\\s*\\[?\\s*([0-9a-fA-F:.]+)")
    private static let ip138LocRegex = try! NSRegularExpression(pattern: "来自[：:]\\s*([^<\\n\\r]+)")
    private static let ipCNTicketRegex = try! NSRegularExpression(pattern: "var\\s+_ticket\\s*=\\s*\"([^\"]+)\"")

    private static func extractFirstMatch(_ regex: NSRegularExpression, in text: String) -> String {
        guard let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              match.numberOfRanges > 1,
              let range = Range(match.range(at: 1), in: text) else {
            return ""
        }
        return String(text[range]).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func cleanedLocation(_ raw: String) -> String {
        raw.split(whereSeparator: \.isWhitespace).joined(separator: " ")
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
            let ip = extractFirstMatch(Self.ip138IPRegex, in: html)
            let loc = cleanedLocation(extractFirstMatch(Self.ip138LocRegex, in: html))
            guard !ip.isEmpty else { return nil }
            return (ip, loc.isEmpty ? "国内" : loc)
        case .ipCN:
            guard let pageURL = URL(string: "https://www.ip.cn/") else { return nil }
            var pageReq = URLRequest(url: pageURL, timeoutInterval: 6)
            applyBrowserHeaders(to: &pageReq)
            guard let (pageData, pageResp) = try? await session.data(for: pageReq),
                  let pageHTTP = pageResp as? HTTPURLResponse, (200..<300).contains(pageHTTP.statusCode) else { return nil }
            let html = String(decoding: pageData, as: UTF8.self)
            let ticket = extractFirstMatch(Self.ipCNTicketRegex, in: html)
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
        let next: [ProviderTrafficSummary] = sources.compactMap { src in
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
                percentage: info.percentage
            )
        }
        if providerTraffics != next {
            providerTraffics = next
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
                        percentage: info.percentage
                    ))
                }
            }
            if (!next.isEmpty || self.providerTraffics.isEmpty) && self.providerTraffics != next {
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
    case lanProxy
    case lanGateway
    case dhcpServer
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
        case .lanProxy: return "局域网代理"
        case .lanGateway: return "局域网网关"
        case .dhcpServer: return "DHCP 服务"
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
        case .lanProxy: return "antenna.radiowaves.left.and.right"
        case .lanGateway: return "rectangle.connected.to.line.below"
        case .dhcpServer: return "wifi.router"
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

    func reorder(movingIDs: [OverviewCardID], before targetID: OverviewCardID?) {
        let moving = items.filter { movingIDs.contains($0.id) }
        guard !moving.isEmpty else { return }
        items.removeAll { movingIDs.contains($0.id) }
        if let targetID, let targetIdx = items.firstIndex(where: { $0.id == targetID }) {
            items.insert(contentsOf: moving, at: targetIdx)
        } else {
            items.append(contentsOf: moving)
        }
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
    @ObservedObject private var helperStore = HelperGatewayStore.shared

    private var availableItems: [OverviewCardLayoutStore.CardItem] {
        store.items.filter { item in
            switch item.id {
            case .lanGateway: return helperStore.supportsGateway
            case .dhcpServer: return helperStore.supportsDHCP
            default: return true
            }
        }
    }

    var body: some View {
        let displayed = availableItems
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
                ForEach(displayed) { item in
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
                    let movingIDs = source.map { displayed[$0].id }
                    let targetID = destination < displayed.count ? displayed[destination].id : nil
                    store.reorder(movingIDs: movingIDs, before: targetID)
                }
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .frame(height: min(380, CGFloat(displayed.count) * 34 + 8))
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

// MARK: - UDP STUN NAT 类型探测（RFC 3489 / RFC 5780）

private enum STUNNATDetector {
    private struct Endpoint: Equatable {
        let ip: String
        let port: UInt16
    }

    private struct BindingReply {
        let mapped: Endpoint
        let other: Endpoint?
    }

    /// 优先选用支持双 IP / 双端口 CHANGE-REQUEST 的公共 STUN 服务器。
    private static let servers: [(host: String, port: UInt16)] = [
        ("stun.miwifi.com", 3478),
        ("stun.chat.bilibili.com", 3478),
        ("stun.syncthing.net", 3478),
        ("stun.qq.com", 3478),
    ]

    static func detect(localIPv4: String) -> OverviewProbeStore.NATType {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return .udpBlocked }
        defer { Darwin.close(fd) }

        var localAddr = sockaddr_in()
        localAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        localAddr.sin_family = sa_family_t(AF_INET)
        localAddr.sin_port = 0
        localAddr.sin_addr.s_addr = INADDR_ANY.bigEndian
        let bindOK = withUnsafePointer(to: &localAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
        guard bindOK else { return .udpBlocked }

        for server in servers {
            guard let primaryIP = resolveIPv4(host: server.host) else { continue }
            let primary = Endpoint(ip: primaryIP, port: server.port)

            // Test 1：标准 Binding Request，拿到公网映射地址与 OTHER/CHANGED-ADDRESS
            guard let reply1 = sendBinding(fd: fd, to: primary, changeFlags: nil, attempts: 2, timeoutMs: 700) else {
                continue
            }

            if !localIPv4.isEmpty && reply1.mapped.ip == localIPv4 {
                return .openInternet
            }

            // Test 1B：要求服务器换 IP + 换端口回包（Full Cone 判定）
            if sendBinding(fd: fd, to: primary, changeFlags: 0x06, attempts: 2, timeoutMs: 650) != nil {
                return .fullCone
            }

            // Test 2：向备用 IP:Port（或另一台 STUN 服务器）发请求，比对映射端口是否变化（Symmetric 判定）
            let secondaryTarget: Endpoint? = reply1.other ?? fallbackSecondaryEndpoint(excluding: server.host)
            if let secondary = secondaryTarget,
               let reply2 = sendBinding(fd: fd, to: secondary, changeFlags: nil, attempts: 2, timeoutMs: 700) {
                if reply2.mapped != reply1.mapped {
                    return .symmetric
                }
            }

            // Test 3：要求服务器仅换端口回包（Restricted vs Port Restricted 判定）
            if sendBinding(fd: fd, to: primary, changeFlags: 0x02, attempts: 2, timeoutMs: 650) != nil {
                return .restrictedCone
            }
            return .portRestrictedCone
        }

        return .udpBlocked
    }

    private static func fallbackSecondaryEndpoint(excluding host: String) -> Endpoint? {
        for s in servers where s.host != host {
            if let ip = resolveIPv4(host: s.host) {
                return Endpoint(ip: ip, port: s.port)
            }
        }
        return nil
    }

    private static func resolveIPv4(host: String) -> String? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return nil }
        defer { freeaddrinfo(res) }
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur {
            defer { cur = info.pointee.ai_next }
            guard let sa = info.pointee.ai_addr, sa.pointee.sa_family == UInt8(AF_INET) else { continue }
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(sa, info.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                return String(cString: buf)
            }
        }
        return nil
    }

    private static func sendBinding(
        fd: Int32,
        to target: Endpoint,
        changeFlags: UInt32?,
        attempts: Int,
        timeoutMs: Int32
    ) -> BindingReply? {
        var dest = sockaddr_in()
        dest.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dest.sin_family = sa_family_t(AF_INET)
        dest.sin_port = target.port.bigEndian
        guard target.ip.withCString({ inet_pton(AF_INET, $0, &dest.sin_addr) }) == 1 else {
            return nil
        }

        var txID = [UInt8](repeating: 0, count: 12)
        for i in 0..<12 { txID[i] = UInt8.random(in: 0...255) }

        var packet: [UInt8] = [
            0x00, 0x01,                                 // Binding Request
            0x00, changeFlags == nil ? 0x00 : 0x08,     // Message Length
            0x21, 0x12, 0xA4, 0x42,                     // RFC 5389 Magic Cookie
        ]
        packet.append(contentsOf: txID)
        if let flags = changeFlags {
            packet.append(contentsOf: [0x00, 0x03, 0x00, 0x04]) // CHANGE-REQUEST
            packet.append(UInt8((flags >> 24) & 0xFF))
            packet.append(UInt8((flags >> 16) & 0xFF))
            packet.append(UInt8((flags >> 8) & 0xFF))
            packet.append(UInt8(flags & 0xFF))
        }

        var recvBuf = [UInt8](repeating: 0, count: 1024)
        for _ in 0..<attempts {
            let sent = packet.withUnsafeBytes { buf -> Int in
                withUnsafePointer(to: &dest) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.sendto(fd, buf.baseAddress, buf.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            guard sent == packet.count else { continue }

            let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(timeoutMs) * 1_000_000
            while true {
                let now = DispatchTime.now().uptimeNanoseconds
                if now >= deadline { break }
                let remainMs = Int32(max(1, (deadline - now) / 1_000_000))
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let ready = Darwin.poll(&pfd, 1, remainMs)
                if ready <= 0 { break }
                var from = sockaddr_storage()
                var fromLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n = recvBuf.withUnsafeMutableBytes { buf -> Int in
                    withUnsafeMutablePointer(to: &from) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            Darwin.recvfrom(fd, buf.baseAddress, buf.count, 0, sa, &fromLen)
                        }
                    }
                }
                guard n >= 20 else { continue }
                if let parsed = parseBindingResponse(Array(recvBuf[0..<n]), expectedTxID: txID) {
                    return parsed
                }
            }
        }
        return nil
    }

    private static func parseBindingResponse(_ data: [UInt8], expectedTxID: [UInt8]) -> BindingReply? {
        guard data.count >= 20 else { return nil }
        let msgType = (UInt16(data[0]) << 8) | UInt16(data[1])
        guard msgType == 0x0101 else { return nil } // Binding Success Response
        let msgLen = Int((UInt16(data[2]) << 8) | UInt16(data[3]))
        guard 20 + msgLen <= data.count else { return nil }
        for i in 0..<12 where data[8 + i] != expectedTxID[i] {
            return nil
        }

        var xorMapped: Endpoint?
        var mapped: Endpoint?
        var other: Endpoint?

        var offset = 20
        let end = 20 + msgLen
        while offset + 4 <= end {
            let attrType = (UInt16(data[offset]) << 8) | UInt16(data[offset + 1])
            let attrLen = Int((UInt16(data[offset + 2]) << 8) | UInt16(data[offset + 3]))
            offset += 4
            guard offset + attrLen <= end else { break }

            if attrLen >= 8 {
                let family = data[offset + 1]
                if family == 0x01 { // IPv4
                    let rawPort = (UInt16(data[offset + 2]) << 8) | UInt16(data[offset + 3])
                    let b0 = data[offset + 4]
                    let b1 = data[offset + 5]
                    let b2 = data[offset + 6]
                    let b3 = data[offset + 7]
                    switch attrType {
                    case 0x0020: // XOR-MAPPED-ADDRESS
                        let port = rawPort ^ 0x2112
                        let ip = "\(b0 ^ 0x21).\(b1 ^ 0x12).\(b2 ^ 0xA4).\(b3 ^ 0x42)"
                        xorMapped = Endpoint(ip: ip, port: port)
                    case 0x0001: // MAPPED-ADDRESS
                        let ip = "\(b0).\(b1).\(b2).\(b3)"
                        mapped = Endpoint(ip: ip, port: rawPort)
                    case 0x802B, 0x0005: // OTHER-ADDRESS / CHANGED-ADDRESS
                        let ip = "\(b0).\(b1).\(b2).\(b3)"
                        other = Endpoint(ip: ip, port: rawPort)
                    default:
                        break
                    }
                }
            }
            let padded = (attrLen + 3) & ~3
            offset += padded
        }

        guard let finalMapped = xorMapped ?? mapped else { return nil }
        return BindingReply(mapped: finalMapped, other: other)
    }
}

