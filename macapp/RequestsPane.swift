import SwiftUI

/// 最近请求：按连接展示「去了哪、依据哪条规则、走了哪个节点」。
///
/// 与「日志」页分开是刻意的。日志是给人读的排查材料——一行一条、混杂各模块
/// 中间状态，写成文本就不再被程序消费；请求记录是**结构化数据**，界面直接
/// 按字段展示，不需要从上万行文本里抽取。
///
/// 数据由 NE 产生并写进 `state.json`（NE 才是数据面的持有者），主 App 只读。
///
/// 用 `Table` 展示：列头、排序、行复用都由系统表格承载，形态与活动监视器
/// 一致。请求记录可能上百条，卡片式列表一次铺开所有内容既慢又难扫读。
extension Notification.Name {
    /// 手动刷新请求列表。
    static let reloadRequests = Notification.Name("flame.reloadRequests")
}

struct RequestsPane: View {
    /// 最近请求是运行时数据：由 RequestsStore 直接问 NE，
    /// 不再经过 `state.json`。
    @ObservedObject private var store = RequestsStore.shared

    @State private var search = ""
    /// 进行中 / 已完成。默认看进行中——排查「现在为什么连不上」时，
    /// 已完成的历史记录噪音太大。
    @State private var scope: Scope = .active
    @State private var selection = Set<RequestRow.ID>()
    /// 列显示状态。SwiftUI 的 Table 没有列显示/顺序的 API，由下面的
    /// RequestsTableConfigurator 配底层 NSTableView，表头右键切换可见列。
    @ObservedObject private var columns = RequestsColumns.shared
    /// 默认最新在前；点列头按列排序。
    @State private var sortOrder: [KeyPathComparator<RequestRow>] = [
        KeyPathComparator(\RequestRow.startedAt, order: .reverse),
    ]

    private enum Scope: String, CaseIterable {
        case active = "进行中"
        case completed = "已完成"
        case blocked = "拦截与失败"
        case all = "全部"
    }

    var body: some View {
        let rows = filtered.sorted(using: sortOrder)
        Group {
            if rows.isEmpty {
                emptyState
            } else {
                // 表格而不是卡片：请求记录可能上百条，Table 背后是 NSTableView，
                // 只为可见行建视图，列头和排序也是系统给的——与活动监视器同一种形态。
                Table(rows, selection: $selection, sortOrder: $sortOrder) {
                    TableColumn("目标", value: \.target) { targetCell($0) }
                        .width(min: 160, ideal: 240)
                    TableColumn("对端", value: \.remoteText) { remoteCell($0) }
                        .width(min: 100, ideal: 150)
                    TableColumn("协议", value: \.protoText) { protoCell($0) }
                        .width(min: 48, ideal: 64)
                    TableColumn("策略", value: \.policyText) { policyCell($0) }
                        .width(min: 80, ideal: 140)
                    TableColumn("下载速率", value: \.downloadRate) { downloadRateCell($0) }
                        .width(min: 62, ideal: 84)
                    TableColumn("上传速率", value: \.uploadRate) { uploadRateCell($0) }
                        .width(min: 62, ideal: 84)
                    TableColumn("已下载", value: \.bytesIn) { bytesInCell($0) }
                        .width(min: 60, ideal: 80)
                    TableColumn("已上传", value: \.bytesOut) { bytesOutCell($0) }
                        .width(min: 60, ideal: 80)
                    TableColumn("状态", value: \.state) { statusCell($0) }
                        .width(min: 62, ideal: 78)
                    TableColumn("耗时", value: \.duration) { durationCell($0) }
                        .width(min: 52, ideal: 70)
                }
                .background(RequestsTableConfigurator(hidden: columns.hidden))
            }
        }
        .navigationTitle("最近请求")
        .toolbar {
            // 作用域切换放工具栏：macOS 26 的工具栏分段控件就是这种胶囊
            // 外观，和列表内容分开后也不再占首屏高度。
            ToolbarItem(placement: .principal) {
                Picker("", selection: $scope) {
                    ForEach(Scope.allCases, id: \.self) { s in
                        Text("\(s.rawValue) (\(counts.value(for: s)))").tag(s)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
            }
        }
        .onAppear {
            store.addObserver()
        }
        .onDisappear {
            store.removeObserver()
        }
        .onReceive(NotificationCenter.default.publisher(for: .reloadRequests)) { _ in
            store.refresh()
        }
    }

    // MARK: - 单元格

    private func targetCell(_ row: RequestRow) -> some View {
        Text(row.target)
            .font(.system(size: 12, weight: .medium, design: .monospaced))
            .lineLimit(1)
            .truncationMode(.middle)
    }

    private func remoteCell(_ row: RequestRow) -> some View {
        Text(row.remoteText)
            .font(.system(size: 11, design: .monospaced))
            .foregroundStyle(.secondary)
            .lineLimit(1)
    }

    private func protoCell(_ row: RequestRow) -> some View {
        Text(row.protoText)
            .font(.system(size: 11, design: .monospaced))
            .foregroundStyle(.secondary)
            .lineLimit(1)
    }

    private func policyCell(_ row: RequestRow) -> some View {
        Text(row.policyText)
            .font(.system(size: 11))
            .lineLimit(1)
            .truncationMode(.tail)
    }

    private func kindCell(_ row: RequestRow) -> some View {
        Text(row.kindLabel)
            .font(.system(size: 11))
            .foregroundStyle(.secondary)
    }

    /// 数值列右对齐，个位/十位对齐后上下扫读更快。
    private func numberCell(_ text: String, tint: Color = .primary) -> some View {
        Text(text)
            .font(.system(size: 11))
            .monospacedDigit()
            .foregroundStyle(tint)
            .lineLimit(1)
            .frame(maxWidth: .infinity, alignment: .trailing)
    }

    private func downloadRateCell(_ row: RequestRow) -> some View {
        numberCell(row.downloadRateText)
    }

    private func uploadRateCell(_ row: RequestRow) -> some View {
        numberCell(row.uploadRateText)
    }

    private func bytesInCell(_ row: RequestRow) -> some View {
        numberCell(row.bytesInText)
    }

    private func bytesOutCell(_ row: RequestRow) -> some View {
        numberCell(row.bytesOutText)
    }

    private func statusCell(_ row: RequestRow) -> some View {
        let symbol: String
        let tint: Color
        let text: String
        switch row.state {
        case .active:
            symbol = "arrow.left.arrow.right.circle"; tint = .accentColor; text = "进行中"
        case .completed:
            symbol = "checkmark.circle"; tint = .green; text = "已完成"
        case .rejected:
            symbol = "nosign"; tint = .red; text = "已拒绝"
        case .blocked:
            symbol = "circle.slash"; tint = .orange; text = "已阻断"
        case .failed:
            symbol = "exclamationmark.triangle.fill"; tint = .red; text = "失败"
        }
        return HStack(spacing: 4) {
            Image(systemName: symbol)
                .font(.system(size: 10))
                .foregroundStyle(tint)
            Text(text)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
    }

    private func durationCell(_ row: RequestRow) -> some View {
        numberCell(row.durationText, tint: .secondary)
    }

    // MARK: - 顶部

    private struct ScopeCounts {
        let active: Int
        let completed: Int
        let blocked: Int
        let all: Int

        func value(for scope: Scope) -> Int {
            switch scope {
            case .active: return active
            case .completed: return completed
            case .blocked: return blocked
            case .all: return all
            }
        }
    }

    private var allRows: [RequestRow] { store.rows }


    private var counts: ScopeCounts {
        var active = 0
        var blocked = 0
        for row in allRows {
            switch row.state {
            case .active: active += 1
            case .rejected, .blocked, .failed: blocked += 1
            case .completed: break
            }
        }
        let total = allRows.count
        return ScopeCounts(active: active,
                           completed: total - active - blocked,
                           blocked: blocked,
                           all: total)
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            Spacer()
            Image(systemName: "list.bullet.rectangle")
                .font(.system(size: 28))
                .foregroundStyle(.tertiary)
            Text(search.isEmpty ? emptyTitle : "没有匹配的请求")
                .font(.callout)
                .foregroundStyle(.secondary)
            Text("连接建立时由扩展记录，随隧道运行累计")
                .font(.caption)
                .foregroundStyle(.tertiary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var emptyTitle: String {
        switch scope {
        case .active: return "当前没有进行中的连接"
        case .completed: return "暂无已完成的连接"
        case .blocked: return "没有被拦截或失败的连接"
        case .all: return "暂无请求"
        }
    }

    // MARK: - 过滤

    private var filtered: [RequestRow] {
        var list = allRows
        switch scope {
        case .active: list = list.filter { $0.state == .active }
        case .completed: list = list.filter { $0.state == .completed }
        case .blocked:
            list = list.filter {
                $0.state == .rejected || $0.state == .blocked || $0.state == .failed
            }
        case .all: break
        }
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return list }
        return list.filter { row in
            row.target.lowercased().contains(q)
                || row.remoteText.lowercased().contains(q)
                || row.policyText.lowercased().contains(q)
                || row.kindLabel.lowercased().contains(q)
        }
    }
}

/// 请求表的列显示状态。
///
/// 表头的右键菜单（AppKit）和 SwiftUI 页面共用这一份状态，存 UserDefaults。
@MainActor
final class RequestsColumns: ObservableObject {
    static let shared = RequestsColumns()

    @Published private(set) var hidden: Set<String>

    private static let key = "sdp.requests.hiddenColumns"

    private init() {
        let saved = UserDefaults.standard.string(forKey: Self.key) ?? ""
        hidden = Set(saved.split(separator: ",").map(String.init))
    }

    func setVisible(_ title: String, _ visible: Bool) {
        if visible { hidden.remove(title) } else { hidden.insert(title) }
        UserDefaults.standard.set(hidden.sorted().joined(separator: ","), forKey: Self.key)
    }

    func reset() {
        hidden = []
        UserDefaults.standard.set("", forKey: Self.key)
    }
}

/// 请求表可以显示/隐藏的列。顺序以表格里的列头顺序为准（用户可拖动），
/// 这里只用来生成菜单项。
enum RequestsColumn: String, CaseIterable {
    case target, remote, proto, policy, downloadRate, uploadRate, bytesIn, bytesOut, state, duration

    var title: String {
        switch self {
        case .target: return "目标"
        case .remote: return "对端"
        case .proto: return "协议"
        case .policy: return "策略"
        case .downloadRate: return "下载速率"
        case .uploadRate: return "上传速率"
        case .bytesIn: return "已下载"
        case .bytesOut: return "已上传"
        case .state: return "状态"
        case .duration: return "耗时"
        }
    }
}

/// 配置请求表的底层 `NSTableView`。
///
/// SwiftUI 的 `Table` 没有"列显示"的 API：`NSTableColumn.isHidden` 只在 AppKit
/// 那一层。这里挂一个占位视图，等它进入窗口后找到请求表，给表头挂右键菜单
/// 并同步列的可见性。
///
/// 为什么用 `viewDidMoveToWindow` + 重试：`Table` 的表格视图是在 SwiftUI 布局
/// 阶段才创建的，占位视图的 `updateNSView` 第一次跑时它还不存在，而且之后
/// 不一定会再被调用（视图值没变）。
///
/// 关于列顺序：**拖不动是 SwiftUI 的限制**——它每次更新 `Table` 都会按代码
/// 里的声明顺序重置列顺序（实测：数据每秒刷新时被重置）。所以这里不启用
/// 列拖动，避免拖完下一秒被弹回。
private struct RequestsTableConfigurator: NSViewRepresentable {
    let hidden: Set<String>

    private final class HostView: NSView {
        var onMovedToWindow: (() -> Void)?
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if window != nil { onMovedToWindow?() }
        }
    }

    @MainActor
    final class Coordinator: NSObject {
        weak var table: NSTableView?
        var retries = 0

        @objc func toggleColumn(_ sender: NSMenuItem) {
            guard let title = sender.representedObject as? String else { return }
            RequestsColumns.shared.setVisible(title, sender.state == .off)
        }

        @objc func resetColumns(_ sender: NSMenuItem) {
            RequestsColumns.shared.reset()
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSView {
        let host = HostView(frame: .zero)
        host.onMovedToWindow = { [weak host] in
            guard let host else { return }
            MainActor.assumeIsolated { schedule(host, context.coordinator) }
        }
        return host
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        MainActor.assumeIsolated { apply(context.coordinator) }
    }

    @MainActor
    private func schedule(_ host: NSView, _ coordinator: Coordinator) {
        guard coordinator.table == nil, coordinator.retries < 40 else { return }
        coordinator.retries += 1
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { [weak host] in
            guard let host else { return }
            MainActor.assumeIsolated {
                apply(coordinator)
                if coordinator.table == nil { schedule(host, coordinator) }
            }
        }
    }

    @MainActor
    private func apply(_ coordinator: Coordinator) {
        let table = coordinator.table ?? Self.findTable()
        guard let table else { return }
        coordinator.table = table
        table.allowsColumnReordering = false
        table.headerView?.menu = makeHeaderMenu(coordinator: coordinator)
        for column in table.tableColumns {
            column.isHidden = hidden.contains(column.title)
        }
    }

    @MainActor
    private func makeHeaderMenu(coordinator: Coordinator) -> NSMenu {
        let menu = NSMenu()
        for column in RequestsColumn.allCases {
            let item = NSMenuItem(title: column.title,
                                  action: #selector(Coordinator.toggleColumn(_:)),
                                  keyEquivalent: "")
            item.target = coordinator
            item.representedObject = column.title
            item.state = hidden.contains(column.title) ? .off : .on
            menu.addItem(item)
        }
        menu.addItem(.separator())
        let reset = NSMenuItem(title: "恢复默认列",
                               action: #selector(Coordinator.resetColumns(_:)),
                               keyEquivalent: "")
        reset.target = coordinator
        menu.addItem(reset)
        return menu
    }

    /// 窗口里还有侧边栏那个 List（也是 NSTableView），按"列标题里有目标列"筛出请求表。
    @MainActor
    private static func findTable() -> NSTableView? {
        let windows = NSApp.windows.filter { $0.isVisible }
        let ordered = ([NSApp.keyWindow, NSApp.mainWindow].compactMap { $0 }) + windows
        for window in ordered {
            guard let root = window.contentView else { continue }
            if let table = search(root) { return table }
        }
        return nil
    }

    @MainActor
    private static func search(_ view: NSView) -> NSTableView? {
        if let table = view as? NSTableView, !(table is NSOutlineView),
           table.tableColumns.contains(where: { $0.title == "目标" }) {
            return table
        }
        for subview in view.subviews {
            if let table = search(subview) { return table }
        }
        return nil
    }
}

/// 最近请求的单一数据源：按需轮询 NE 内存里的请求记录。
///
/// 请求记录是运行时数据——进程重启即消失，不该写进 `state.json` 当持久化
/// 状态。这里直接走 `sendProviderMessage`，顺带拿到 NE 现算的瞬时上下行
/// 速率；引用计数保证没人看页面时零轮询。
@MainActor
final class RequestsStore: ObservableObject {
    static let shared = RequestsStore()

    @Published private(set) var rows: [RequestRow] = []
    /// 内容真的变了才自增，供「连接流向」这类派生视图决定要不要重算。
    @Published private(set) var revision: UInt64 = 0

    private var observerCount = 0
    private var timer: Timer?
    private var inFlight = false

    func addObserver() {
        observerCount += 1
        if observerCount == 1 { start() }
        refresh()
    }

    func removeObserver() {
        observerCount = max(0, observerCount - 1)
        if observerCount == 0 { stop() }
    }

    func refresh() {
        guard !inFlight else { return }
        inFlight = true
        MergedTunnel.fetchRequests { [weak self] list in
            guard let self else { return }
            self.inFlight = false
            // nil = 隧道没连（问不到），保留上一次的内容。
            guard let list else { return }
            let next = list.compactMap(RequestRow.init)
            guard next != self.rows else { return }
            self.rows = next
            self.revision &+= 1
        }
    }

    /// 1 秒一次。计时器放 `.default` 模式：滚动跟踪期间不插入主线程工作。
    private func start() {
        guard timer == nil else { return }
        let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.refresh() }
        }
        RunLoop.main.add(timer, forMode: .default)
        self.timer = timer
    }

    private func stop() {
        timer?.invalidate()
        timer = nil
    }
}

/// 一条请求记录的展示模型。
///
/// state.json 里是 `[String: Any]`：直接拿去渲染的话，每列都要重复做类型
/// 转换，也没法按列排序。先解析成值类型，表格才能按列比较、按 id 复用行。
struct RequestRow: Identifiable, Equatable {
    let id: String
    /// 域名（非 443 端口带端口号）
    let target: String
    /// 旗帜 + 对端地址
    let remoteText: String
    /// 策略：组 → 节点，或 DIRECT / REJECT
    let policyText: String
    let kindLabel: String
    /// 连接层协议：TCP / UDP / HTTP / HTTPS / QUIC / STUN / DNS
    let protoText: String
    /// 平均速率（字节/秒），用于按列排序
    let downloadRate: Double
    let uploadRate: Double
    let bytesIn: UInt64
    let bytesOut: UInt64
    let downloadRateText: String
    let uploadRateText: String
    let bytesInText: String
    let bytesOutText: String
    /// 一行最终的归类：决定状态列与「拦截与失败」页签
    enum State: Int, Comparable {
        case active, completed, rejected, blocked, failed

        static func < (lhs: State, rhs: State) -> Bool { lhs.rawValue < rhs.rawValue }
    }
    let state: State
    /// 连接存续时长（秒），用于按列排序
    let duration: TimeInterval
    let durationText: String
    let ended: Bool
    let startedAt: Double
    let error: String?
    /// 源地址（本地 IP:端口），连接流向卡片按来源分组
    let localAddress: String?
    /// 命中的规则原文
    let rule: String?
    /// 规则指向的策略组
    let group: String?
    /// 最终出口：节点名或 DIRECT / REJECT
    let exit: String

    init?(_ r: [String: Any]) {
        guard let host = r["host"] as? String else { return nil }
        let port = r["port"] as? Int ?? 0
        let started = r["startedAt"] as? Double ?? 0
        let endedAt = r["endedAt"] as? Double
        let ended = endedAt != nil
        let duration = max(0, (endedAt ?? Date().timeIntervalSince1970) - started)
        let bytesIn = (r["bytesIn"] as? NSNumber)?.uint64Value ?? 0
        let bytesOut = (r["bytesOut"] as? NSNumber)?.uint64Value ?? 0
        let kind = r["kind"] as? String ?? ""
        let policy = r["policy"] as? String
        let group = r["group"] as? String

        self.id = "\(started)|\(host)|\(port)"
        self.target = port == 443 ? host : "\(host):\(port)"
        self.remoteText = Self.remoteText(remote: r["remoteAddress"] as? String,
                                          country: r["country"] as? String)
        self.policyText = Self.policyText(policy: policy, group: group, kind: kind)
        self.kindLabel = Self.kindLabel(kind)
        let proto = (r["proto"] as? String) ?? ""
        self.protoText = proto.isEmpty ? "—" : proto
        // 进行中的连接用 NE 现算的瞬时速率；已结束的连接没有"当前速度"，
        // 显示「累计字节 / 存续时间」的平均值更有意义。
        let averageIn: Double = duration > 0.2 ? Double(bytesIn) / duration : 0
        let averageOut: Double = duration > 0.2 ? Double(bytesOut) / duration : 0
        let rateIn: Double = ended
            ? averageIn
            : ((r["rateIn"] as? NSNumber)?.doubleValue ?? averageIn)
        let rateOut: Double = ended
            ? averageOut
            : ((r["rateOut"] as? NSNumber)?.doubleValue ?? averageOut)
        self.downloadRate = rateIn
        self.uploadRate = rateOut
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.downloadRateText = Self.rateText(rateIn)
        self.uploadRateText = Self.rateText(rateOut)
        self.bytesInText = Self.human(bytesIn)
        self.bytesOutText = Self.human(bytesOut)
        let errorText = r["error"] as? String
        let state: State
        if kind == "reject" {
            state = .rejected
        } else if kind == "block" {
            state = .blocked
        } else if ended {
            state = errorText == nil ? .completed : .failed
        } else {
            state = .active
        }
        self.state = state
        self.duration = duration
        self.durationText = (state == .rejected || state == .blocked)
            ? "—"
            : Self.short(duration)
        self.ended = ended
        self.startedAt = started
        self.error = errorText
        self.localAddress = r["localAddress"] as? String
        let rule = r["rule"] as? String
        self.rule = (rule?.isEmpty ?? true) ? nil : rule
        self.group = group
        self.exit = (policy?.isEmpty == false ? policy! : kind)
    }

    private static func remoteText(remote: String?, country: String?) -> String {
        guard let remote else { return "" }
        if let country, !country.isEmpty { return "\(flag(country)) \(remote)" }
        return remote
    }

    /// 国家代码 → 旗帜 emoji。用区域指示符拼，不需要图片资源。
    private static func flag(_ code: String) -> String {
        let base: UInt32 = 0x1F1E6
        guard code.count == 2 else { return "" }
        var out = ""
        for scalar in code.uppercased().unicodeScalars {
            guard let v = UnicodeScalar(base + scalar.value - 65) else { return "" }
            out.unicodeScalars.append(v)
        }
        return out
    }

    private static func policyText(policy: String?, group: String?, kind: String) -> String {
        if let policy, !policy.isEmpty {
            // 组与节点不同时，显示「组 → 节点」，一眼看出是自动选择的。
            if let group, !group.isEmpty, group != policy { return "\(group) → \(policy)" }
            return policy
        }
        return kindLabel(kind)
    }

    private static func kindLabel(_ kind: String) -> String {
        switch kind {
        case "direct": return "DIRECT"
        case "reject": return "REJECT"
        case "stream": return "PROXY"
        case "tunnel": return "TUNNEL"
        case "block": return "BLOCK"
        default: return kind.uppercased()
        }
    }

    private static func rateText(_ bytesPerSecond: Double) -> String {
        guard bytesPerSecond > 0 else { return "—" }
        if bytesPerSecond >= 1024 * 1024 {
            return String(format: "%.1f MB/s", bytesPerSecond / 1024 / 1024)
        }
        if bytesPerSecond >= 1024 {
            return String(format: "%.1f KB/s", bytesPerSecond / 1024)
        }
        return String(format: "%.0f B/s", bytesPerSecond)
    }

    private static func human(_ bytes: UInt64) -> String {
        let units = ["B", "K", "M", "G"]
        var v = Double(bytes)
        var i = 0
        while v >= 1024 && i < units.count - 1 { v /= 1024; i += 1 }
        return i == 0 ? "\(bytes) B" : String(format: "%.1f %@", v, units[i])
    }

    private static func short(_ s: Double) -> String {
        if s < 1 { return "\(Int(s * 1000))ms" }
        let total = Int(s.rounded())
        if total < 60 { return "\(total)s" }
        if total < 3600 { return "\(total / 60)m\(total % 60)s" }
        return "\(total / 3600)h\((total % 3600) / 60)m"
    }
}

/// 数据面诊断面板：直接读 NE 写的 state.json，不经过主 App 猜测。
struct DiagnosticsPane: View {
    @ObservedObject private var stateStore = NEStateStore.shared
    private var state: [String: Any] { stateStore.state }
    @State private var cacheRows: [CacheRow] = []
    @State private var pendingDelete: CacheRow?
    @State private var cacheMessage = ""

    private var metrics: [String: Any] { state["metrics"] as? [String: Any] ?? [:] }
    private var dns: [String: Any] { state["dns"] as? [String: Any] ?? [:] }
    private var stream: [String: Any] { state["stream"] as? [String: Any] ?? [:] }
    private var providers: [String: Any] { state["providers"] as? [String: Any] ?? [:] }

    private struct CacheRow: Identifiable, Sendable {
        let id = UUID()
        let kind: String
        let source: String
        let updated: String
        let sha: String
        let bytes: Int
        let cacheURL: URL
        let metaURL: URL
        let hasPrevious: Bool
    }

    var body: some View {
        Form {
            Section("运行状态") {
                LabeledContent("引擎", value: "\(state["engines"] as? [[String: Any]] ?? [])")
                LabeledContent("资源规则", value: "\(state["resourceCount"] ?? "-")")
                LabeledContent("资源路由", value: "\(state["resourceRoutes"] ?? "-")")
                LabeledContent("网络设置 generation", value: "\(state["networkGeneration"] ?? "-")")
                LabeledContent("代理接管生效", value: state["proxyTakeoverApplied"] as? Bool == true ? "是" : "否")
            }
            Section("数据面") {
                LabeledContent("fake-IP 池", value: "\(metrics["fakeIPCount"] ?? "-")")
                LabeledContent("fakeNAT 表", value: "\(metrics["fakeNATCount"] ?? "-")")
                LabeledContent("入站包", value: "\(metrics["inboundPackets"] ?? "-")")
                LabeledContent("出站包", value: "\(metrics["outboundPackets"] ?? "-")")
                LabeledContent("活跃 TCP", value: "\(stream["activeTcpConnections"] ?? "-")")
                LabeledContent("活跃 UDP", value: "\(stream["activeUDPFlows"] ?? "-")")
            }
            Section("DNS") {
                LabeledContent("上游", value: (dns["upstreams"] as? [String] ?? []).joined(separator: ", "))
                LabeledContent("健康", value: (dns["healthy"] as? [String] ?? []).joined(separator: ", "))
                LabeledContent("刷新中", value: "\(dns["refreshing"] ?? "-")")
                let cooling = dns["cooling"] as? [[String: Any]] ?? []
                if !cooling.isEmpty {
                    LabeledContent("冷却", value: cooling.map {
                        "\($0["server"] as? String ?? "?") (\($0["failures"] ?? "?") 次, \($0["retryIn"] ?? "?")s)"
                    }.joined(separator: "；"))
                }
            }
            Section("订阅刷新") {
                LabeledContent("最近刷新", value: "\(providers["lastRefresh"] ?? "-")")
                LabeledContent("刷新数量", value: "\(providers["refreshedCount"] ?? "-")")
            }
            Section("Provider 缓存") {
                if !cacheMessage.isEmpty {
                    Text(cacheMessage).font(.caption).foregroundStyle(.orange)
                }
                if cacheRows.isEmpty {
                    Text("暂无缓存元数据").foregroundStyle(.secondary)
                } else {
                    ForEach(cacheRows) { r in
                        HStack(alignment: .top) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(r.kind)  \(r.source)").font(.callout).lineLimit(1)
                                Text("\(r.updated)  \(r.bytes) B  \(r.sha.prefix(12))…")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("刷新") { refresh(r) }
                                .buttonStyle(.borderless)
                            if r.hasPrevious {
                                Button("回滚") { rollback(r) }
                                    .buttonStyle(.borderless)
                            }
                            Button("删除") { pendingDelete = r }
                                .buttonStyle(.borderless)
                                .foregroundStyle(.red)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("诊断")
        .onAppear {
            stateStore.addObserver()
            reloadCacheRows()
        }
        .onDisappear {
            stateStore.removeObserver()
        }
        .confirmationDialog("删除缓存？", isPresented: Binding(
            get: { pendingDelete != nil },
            set: { if !$0 { pendingDelete = nil } })) {
            Button("删除", role: .destructive) {
                if let r = pendingDelete { delete(r) }
                pendingDelete = nil
            }
            Button("取消", role: .cancel) { pendingDelete = nil }
        } message: {
            Text("订阅/规则集缓存会被删除，下次刷新重新下载。")
        }
    }

    private func refresh(_ row: CacheRow) {
        DispatchQueue.global(qos: .utility).async {
            if row.kind == "订阅" {
                _ = ProxyProviderLoader.refresh(name: row.source, url: row.source)
            } else {
                _ = RuleSetLoader.load(source: row.source)
            }
            DispatchQueue.main.async { reload() }
        }
    }

    private func rollback(_ row: CacheRow) {
        let prev = URL(fileURLWithPath: row.cacheURL.path + ".prev")
        guard FileManager.default.fileExists(atPath: prev.path) else { return }
        try? FileManager.default.removeItem(at: row.cacheURL)
        try? FileManager.default.moveItem(at: prev, to: row.cacheURL)
        try? FileManager.default.removeItem(at: row.metaURL)
        cacheMessage = "已回滚到上一版缓存"
        reload()
    }

    private func delete(_ row: CacheRow) {
        let profile = ProfileStore.shared.profile
        let referenced = profile.proxyProviders.values.contains { $0.url == row.source }
            || profile.ruleProviders.values.contains { $0.url == row.source }
        if referenced {
            cacheMessage = "缓存仍被当前配置引用，先移除 proxy-providers/rule-providers 中的引用再删除。"
            return
        }
        cacheMessage = ""
        try? FileManager.default.removeItem(at: row.cacheURL)
        try? FileManager.default.removeItem(at: row.metaURL)
        reload()
    }

    private func reload() {
        stateStore.refresh(force: true)
        reloadCacheRows()
    }

    private func reloadCacheRows() {
        DispatchQueue.global(qos: .utility).async {
            let rows = Self.loadCacheRows()
            DispatchQueue.main.async {
                cacheRows = rows
            }
        }
    }

    nonisolated private static func loadCacheRows() -> [CacheRow] {
        guard let base = SharedStore.dataDirectory else { return [] }
        let fmt = DateFormatter()
        fmt.dateFormat = "MM-dd HH:mm"
        var rows: [CacheRow] = []
        for (dir, kind, ext) in [("providers", "订阅", "yaml"), ("rulesets", "规则集", "txt")] {
            let folder = base.appendingPathComponent(dir, isDirectory: true)
            guard let files = try? FileManager.default.contentsOfDirectory(at: folder,
                                                                          includingPropertiesForKeys: nil)
            else { continue }
            for file in files where file.pathExtension == ext {
                let metaURL = URL(fileURLWithPath: file.path + ".meta.json")
                guard let data = try? Data(contentsOf: metaURL),
                      let meta = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
                else { continue }
                let ts = (meta["updatedAt"] as? Double) ?? 0
                let updated = ts > 0 ? fmt.string(from: Date(timeIntervalSince1970: ts)) : "-"
                rows.append(CacheRow(kind: kind,
                                     source: (meta["source"] as? String) ?? file.lastPathComponent,
                                     updated: updated,
                                     sha: (meta["sha256"] as? String) ?? "-",
                                     bytes: (meta["bytes"] as? Int) ?? 0,
                                     cacheURL: file,
                                     metaURL: metaURL,
                                     hasPrevious: FileManager.default.fileExists(
                                        atPath: file.path + ".prev")))
            }
        }
        return rows.sorted { $0.updated > $1.updated }
    }
}
