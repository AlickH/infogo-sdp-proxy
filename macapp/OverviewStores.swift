import SwiftUI
import AppKit
import FlameShared
import Combine
import Observation

extension Notification.Name {
    static let appWindowVisibilityChanged = Notification.Name("com.alick.flame.windowVisibilityChanged")
}

/// 主窗口可见性追踪器：监听 App 隐藏、窗口最小化与系统遮挡（occlusionState），
/// 让高频轮询与计时器在窗口不可见时自动暂停、回到前台瞬间无缝恢复，零后台空转。
@MainActor
@Observable
final class AppWindowVisibility {
    static let shared = AppWindowVisibility()

    private(set) var isVisible: Bool = true

    @ObservationIgnored private weak var observedWindow: NSWindow?
    @ObservationIgnored private var hasSeenWindowVisible: Bool = false
    @ObservationIgnored private var appObservers: [NSObjectProtocol] = []
    @ObservationIgnored private var windowObservers: [NSObjectProtocol] = []

    private init() {
        let nc = NotificationCenter.default
        for name in [
            NSApplication.didFinishLaunchingNotification,
            NSApplication.didHideNotification,
            NSApplication.didUnhideNotification,
            NSApplication.didBecomeActiveNotification,
        ] {
            let obs = nc.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.recompute() }
            }
            appObservers.append(obs)
        }
    }

    func attach(window: NSWindow?) {
        guard window !== observedWindow else {
            recompute()
            return
        }
        let nc = NotificationCenter.default
        for obs in windowObservers { nc.removeObserver(obs) }
        windowObservers.removeAll()
        observedWindow = window
        hasSeenWindowVisible = window?.isVisible ?? false

        if let window {
            let names: [Notification.Name] = [
                NSWindow.didChangeOcclusionStateNotification,
                NSWindow.didMiniaturizeNotification,
                NSWindow.didDeminiaturizeNotification,
                NSWindow.didBecomeKeyNotification,
                NSWindow.didBecomeMainNotification,
                NSWindow.didExposeNotification,
            ]
            for name in names {
                let obs = nc.addObserver(forName: name, object: window, queue: .main) { [weak self] _ in
                    MainActor.assumeIsolated { self?.recompute() }
                }
                windowObservers.append(obs)
            }
            let closeObs = nc.addObserver(forName: NSWindow.willCloseNotification, object: window, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self else { return }
                    self.hasSeenWindowVisible = true
                    self.setVisible(false)
                }
            }
            windowObservers.append(closeObs)
        }
        recompute()
        // 首次启动时 viewDidMoveToWindow 早于 makeKeyAndOrderFront，NSWindow.isVisible 也不支持 KVO；
        // 在窗口完成上屏后再复核两次，确保状态与真实窗口可见性一致。
        if window != nil {
            DispatchQueue.main.async { [weak self] in
                MainActor.assumeIsolated { self?.recompute() }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { [weak self] in
                MainActor.assumeIsolated { self?.recompute() }
            }
        }
    }

    func recompute() {
        let next: Bool
        if NSApp.isHidden {
            next = false
        } else if let w = observedWindow {
            if w.isVisible {
                hasSeenWindowVisible = true
            }
            if w.isMiniaturized {
                next = false
            } else if hasSeenWindowVisible {
                next = w.isVisible && (w.occlusionState.contains(.visible) || w.isKeyWindow || w.isMainWindow)
            } else {
                // 窗口刚创建尚未 orderFront 前保持可见，避免首次启动瞬间把采样与请求轮询误判为后台暂停。
                next = true
            }
        } else {
            next = true
        }
        setVisible(next)
    }

    private func setVisible(_ next: Bool) {
        guard next != isVisible else { return }
        isVisible = next
        NotificationCenter.default.post(name: .appWindowVisibilityChanged, object: nil)
    }
}

/// 轻量级桥接视图：把当前 SwiftUI 窗口挂载给 `AppWindowVisibility`。
struct MainWindowVisibilityBridge: NSViewRepresentable {
    func makeNSView(context: Context) -> ObserverNSView {
        ObserverNSView()
    }

    func updateNSView(_ nsView: ObserverNSView, context: Context) {
        if let window = nsView.window {
            AppWindowVisibility.shared.attach(window: window)
        }
    }

    final class ObserverNSView: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            AppWindowVisibility.shared.attach(window: window)
        }
    }
}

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
    var memorySummaryText: String = "0.00 B"

    @ObservationIgnored private var isOverviewVisible: Bool = false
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
    @ObservationIgnored private var visibilityObserver: NSObjectProtocol?
    @ObservationIgnored private let maxSamples = 24

    private init() {
        visibilityObserver = NotificationCenter.default.addObserver(
            forName: .appWindowVisibilityChanged,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.syncPollingState()
            }
        }
    }

    func startObserving(vpnOn: Bool) {
        isOverviewVisible = true
        if isVPNActive != vpnOn { isVPNActive = vpnOn }
        if vpnOn {
            syncPollingState()
        } else {
            resetForDisconnect()
        }
    }

    func updateVPNState(_ vpnOn: Bool) {
        if isVPNActive != vpnOn { isVPNActive = vpnOn }
        if vpnOn {
            MergedTunnel.invalidateLiveSessionCache()
            syncPollingState()
        } else {
            resetForDisconnect()
        }
    }

    /// 隧道从 connecting 真正进入 connected 时调用：刷新缓存的 NE 会话并确保轮询立刻启动。
    func onTunnelConnected() {
        if !isVPNActive { isVPNActive = true }
        MergedTunnel.invalidateLiveSessionCache()
        AppWindowVisibility.shared.recompute()
        syncPollingState()
    }

    func stopObserving() {
        isOverviewVisible = false
        stopSampling()
    }

    private func syncPollingState() {
        if isVPNActive && isOverviewVisible && AppWindowVisibility.shared.isVisible {
            ensurePollingLoop()
        } else {
            stopSampling()
        }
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
        if memorySummaryText != "0.00 B" { memorySummaryText = "0.00 B" }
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
        guard isVPNActive, isOverviewVisible, AppWindowVisibility.shared.isVisible, pollTask == nil else { return }
        pollGeneration &+= 1
        let gen = pollGeneration
        pollTask = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.pollOnce()
            while !Task.isCancelled && self.pollGeneration == gen && self.isVPNActive && self.isOverviewVisible && AppWindowVisibility.shared.isVisible {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled && self.pollGeneration == gen && self.isVPNActive && self.isOverviewVisible && AppWindowVisibility.shared.isVisible else { break }
                await self.pollOnce()
            }
            if self.pollGeneration == gen {
                self.pollTask = nil
            }
        }
    }

    private func pollOnce() async {
        guard isVPNActive, isOverviewVisible, AppWindowVisibility.shared.isVisible else { return }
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
        lastTotalUp = up
        lastTotalDown = down
        lastActiveTCP = tcp
        lastActiveUDP = udp
        lastMemoryBytes = mem
        let upTot = OverviewFormat.splitBytes(up)
        if totalUpValue != upTot.value { totalUpValue = upTot.value }
        if totalUpUnit != upTot.unit { totalUpUnit = upTot.unit }
        let dnTot = OverviewFormat.splitBytes(down)
        if totalDownValue != dnTot.value { totalDownValue = dnTot.value }
        if totalDownUnit != dnTot.unit { totalDownUnit = dnTot.unit }
        let sumBytes = Double(up) + Double(down)
        let nextPermille = sumBytes > 0 ? Int((Double(up) / sumBytes * 1000.0).rounded()) : 500
        if ratioUpPermille != nextPermille { ratioUpPermille = nextPermille }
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

