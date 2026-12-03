import SwiftUI
import FlameShared
import AppKit
import Combine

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
struct RequestsPane: View {
    /// 最近请求是运行时数据：由 RequestsStore 直接问 NE，
    /// 不再经过 `state.json`。
    @ObservedObject private var store = RequestsStore.shared
    @ObservedObject private var attribution = AppAttributionStore.shared

    /// 搜索词与搜索框展开状态。系统 .searchable 在工具栏上只显示一个
    /// 搜索图标，点击后由系统接管展开与聚焦。
    @State private var search = ""
    @State private var searchOpen = false
    /// 进行中 / 已完成。默认看进行中——排查「现在为什么连不上」时，
    /// 已完成的历史记录噪音太大。
    @State private var scope: Scope = .active
    @State private var selection = Set<RequestRow.ID>()
    /// 列的显示与顺序，持久化到 UserDefaults（关窗重开与重启均保留）。
    private static let columnCustomizationKey = "sdp.requests.columnCustomization"
    private static let appColumnExplicitKey = "sdp.requests.appColumnExplicit"
    @State private var columnCustomization = TableCustomizationStorage.load(
        RequestRow.self, key: RequestsPane.columnCustomizationKey
    )
    /// 默认最新在前；点列头按列排序，持久化到 UserDefaults。
    @State private var sortOrder: [KeyPathComparator<RequestRow>] = RequestSortStorage.load()

    private var columnCustomizationBinding: Binding<TableColumnCustomization<RequestRow>> {
        Binding(
            get: { columnCustomization },
            set: { newValue in
                if attribution.isAvailable,
                   newValue[visibility: "app"] != columnCustomization[visibility: "app"] {
                    UserDefaults.standard.set(true, forKey: Self.appColumnExplicitKey)
                }
                columnCustomization = newValue
                TableCustomizationStorage.save(newValue, key: Self.columnCustomizationKey)
            }
        )
    }

    private var sortOrderBinding: Binding<[KeyPathComparator<RequestRow>]> {
        Binding(
            get: { sortOrder },
            set: { newValue in
                sortOrder = newValue
                RequestSortStorage.save(newValue)
            }
        )
    }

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
                Table(rows, selection: $selection, sortOrder: sortOrderBinding,
                      columnCustomization: columnCustomizationBinding) {
                    requestColumns
                }
                .contextMenu(forSelectionType: RequestRow.ID.self) { ids in
                    if let id = ids.first,
                       let row = store.rows.first(where: { $0.id == id }) {
                        rowMenu(row)
                    }
                }
            }
        }
        .navigationTitle("最近请求")
        .searchable(text: $search,
                    isPresented: $searchOpen,
                    placement: .toolbar,
                    prompt: "搜索目标 / 地址 / 策略")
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
            attribution.addObserver()
            applyAppColumnVisibility()
        }
        .onDisappear {
            store.removeObserver()
            attribution.removeObserver()
            search = ""
            searchOpen = false
            FaviconStore.shared.clearMemoryCache()
            AppIconCache.clear()
        }
        // 只有 helper 写出映射表时才显示「应用程序」列。
        .onChange(of: attribution.isAvailable) { _, _ in
            applyAppColumnVisibility()
        }
        // 图标按列表内容预取：表格只为滚进视口的行建视图，等 onAppear 才拉
        // 的话首屏必然是占位图标，数据到了再替换一次。
        .onChange(of: store.revision) { _, _ in
            FaviconStore.shared.prefetch(Array(filtered.prefix(60).map(\.host)))
        }
        // 收起搜索就清空关键字，否则框收起了过滤还在悄悄生效。
        .onChange(of: searchOpen) { _, open in
            if !open { search = "" }
        }
    }

    /// 「应用程序」列的显隐：没有 mapping.json 时整列不出现；helper 可用时仅在用户未手动隐藏时自动显示。
    private func applyAppColumnVisibility() {
        if !attribution.isAvailable {
            columnCustomization[visibility: "app"] = .hidden
        } else if !UserDefaults.standard.bool(forKey: Self.appColumnExplicitKey) {
            columnCustomization[visibility: "app"] = .visible
        }
    }

    /// 列定义拆成几个小组：`TableColumnBuilder` 一次最多 10 列，
    /// 拆开后嵌套的每一组都算一个元素。
    @TableColumnBuilder<RequestRow, KeyPathComparator<RequestRow>>
    private var requestColumns: some TableColumnContent<RequestRow, KeyPathComparator<RequestRow>> {
        TableColumn("目标", value: \.target) { targetCell($0) }
            .width(min: 160, ideal: 240).customizationID(RequestsColumn.target.rawValue)
        TableColumn("端口", value: \.port) { portCell($0) }
            .width(min: 44, ideal: 56).customizationID(RequestsColumn.port.rawValue)
        TableColumn("应用程序") { appCell($0) }
            .width(min: 90, ideal: 120)
            .customizationID("app")
        TableColumn("对端", value: \.remoteText) { remoteCell($0) }
            .width(min: 100, ideal: 150).customizationID(RequestsColumn.remote.rawValue)
        TableColumn("国家/地区", value: \.countryText) { countryCell($0) }
            .width(min: 84, ideal: 112).customizationID(RequestsColumn.country.rawValue)
        TableColumn("协议", value: \.protoText) { protoCell($0) }
            .width(min: 48, ideal: 64).customizationID(RequestsColumn.proto.rawValue)
        TableColumn("策略", value: \.policyText) { policyCell($0) }
            .width(min: 80, ideal: 140).customizationID(RequestsColumn.policy.rawValue)
        rateColumns
        byteColumns
        metaColumns
    }

    @TableColumnBuilder<RequestRow, KeyPathComparator<RequestRow>>
    private var rateColumns: some TableColumnContent<RequestRow, KeyPathComparator<RequestRow>> {
        TableColumn("下载速率", value: \.downloadRate) { downloadRateCell($0) }
            .width(min: 62, ideal: 84).customizationID(RequestsColumn.downloadRate.rawValue)
        TableColumn("上传速率", value: \.uploadRate) { uploadRateCell($0) }
            .width(min: 62, ideal: 84).customizationID(RequestsColumn.uploadRate.rawValue)
    }

    @TableColumnBuilder<RequestRow, KeyPathComparator<RequestRow>>
    private var byteColumns: some TableColumnContent<RequestRow, KeyPathComparator<RequestRow>> {
        TableColumn("已下载", value: \.bytesIn) { bytesInCell($0) }
            .width(min: 60, ideal: 80).customizationID(RequestsColumn.bytesIn.rawValue)
        TableColumn("已上传", value: \.bytesOut) { bytesOutCell($0) }
            .width(min: 60, ideal: 80).customizationID(RequestsColumn.bytesOut.rawValue)
    }

    @TableColumnBuilder<RequestRow, KeyPathComparator<RequestRow>>
    private var metaColumns: some TableColumnContent<RequestRow, KeyPathComparator<RequestRow>> {
        TableColumn("状态", value: \.state) { statusCell($0) }
            .width(min: 62, ideal: 78).customizationID(RequestsColumn.state.rawValue)
        TableColumn("耗时", value: \.duration) { durationCell($0) }
            .width(min: 52, ideal: 70).customizationID(RequestsColumn.duration.rawValue)
    }

    // MARK: - 行右键菜单

    /// 菜单按"当前这条记录具备什么"拼接：每个动作自己声明可用条件，
    /// 不可用的直接不出现（而不是显示成灰项）。
    ///
    /// 这样连接级动作（打断、加规则、开 MitM、复制 URL）和以后请求级动作
    /// （cURL、重放、HAR）能共用同一套机制：只要上下文里多一个事务对象，
    /// 需要事务的动作就自动出现，不需要的照旧。
    private func rowMenu(_ row: RequestRow) -> some View {
        let context = RequestActionContext(
            host: row.host,
            port: row.port,
            url: row.url,
            exit: row.exit,
            relayID: row.relayID,
            state: row.state,
            method: nil
        )
        return menu(for: context)
    }

    @ViewBuilder
    private func menu(for context: RequestActionContext) -> some View {
        let actions = RequestAction.allCases.filter { $0.isAvailable(context) }
        ForEach(Array(actions.enumerated()), id: \.element) { index, action in
            if index > 0, actions[index - 1].group != action.group {
                Divider()
            }
            Button(role: action.role) {
                action.perform(context, environment)
            } label: {
                Label(action.title(context), systemImage: action.systemImage)
            }
        }
    }

    /// 动作需要的副作用统一从这里拿，动作本身只读上下文。
    private var environment: RequestActionEnvironment {
        RequestActionEnvironment(
            refresh: { store.refresh() },
            close: { relayID in
                MergedTunnel.closeConnection(relayID: relayID) { _ in store.refresh() }
            },
            addRule: { host, exit in
                Self.addRule(host: host, exit: exit)
            },
            enableMITM: { host in
                MITMSettings.addHostname(host)
                MergedTunnel.shared.syncSharedConfig()
            },
            copyText: { text in
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
            },
            openInSafari: { url in
                NSWorkspace.shared.open(url)
            }
        )
    }

    /// 把某个目标加成一条本地规则，放在本地规则最前面（优先级最高）。
    ///
    /// 出口沿用这条连接当时用的出口：加规则的目的通常是"以后也走这条"。
    private static func addRule(host: String, exit: String) {
        let policy = exit.isEmpty ? "DIRECT" : exit
        let line = PublicDNS.isIPv4(host)
            ? "IP-CIDR,\(host)/32,\(policy)"
            : "DOMAIN-SUFFIX,\(host),\(policy)"
        let profile = ProfileStore.shared
        var rules = profile.profile.rules
        guard !rules.contains(line) else { return }
        rules.insert(line, at: 0)
        profile.setRules(rules)
        MergedVPN.shared.applyConfigLive()
    }

    // MARK: - 单元格

    /// 隧道/过滤扩展自身持有的回环连接会被映射到这些进程，展示时按未知处理。
    private static func isRelayProcess(_ app: AppAttribution) -> Bool {
        let name = app.name ?? ""
        let path = app.path ?? ""
        return name == "FlameNE" || name == "Flame" || name == "FlameHelper"
            || path.contains("Flame.app/Contents")
    }

    @ViewBuilder
    private func appCell(_ row: RequestRow) -> some View {
        if let port = row.localPort, let app = attribution.ports[port],
           !Self.isRelayProcess(app) {
            HStack(spacing: 6) {
                AppIconView(path: app.path)
                Text(app.name ?? app.bundleID ?? "未知应用")
                    .font(.system(size: 11))
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
        } else {
            Text("—")
                .font(.system(size: 11))
                .foregroundStyle(.tertiary)
        }
    }

    private func targetCell(_ row: RequestRow) -> some View {
        HStack(spacing: 6) {
            HostIcon(host: row.host)
            Text(row.target)
                .font(.system(size: 12, weight: .medium, design: .monospaced))
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    /// 端口单独成列：混在目标里时 `host:port` 随域名长短跳动，扫读时对不齐。
    private func portCell(_ row: RequestRow) -> some View {
        Text("\(row.port)")
            .font(.system(size: 11, design: .monospaced))
            .lineLimit(1)
            .frame(maxWidth: .infinity, alignment: .trailing)
    }

    private func remoteCell(_ row: RequestRow) -> some View {
        Text(row.remoteText)
            .font(.system(size: 11, design: .monospaced))
            .lineLimit(1)
    }

    /// 国家单独成列：旗帜挤在对端地址前面时，地址本身反而看不出属于哪个国家。
    /// 查不到归属（任播段缺失、私网、假 IP）时显示「—」，不猜。
    private func countryCell(_ row: RequestRow) -> some View {
        HStack(spacing: 5) {
            if let flag = row.flagText {
                Text(flag).font(.system(size: 11))
            }
            if row.countryCode == nil {
                Text(row.countryText)
                    .font(.system(size: 11))
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
            } else {
                Text(row.countryText)
                    .font(.system(size: 11))
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
        }
    }

    private func protoCell(_ row: RequestRow) -> some View {
        Text(row.protoText)
            .font(.system(size: 11, design: .monospaced))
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
                .lineLimit(1)
        }
    }

    private func durationCell(_ row: RequestRow) -> some View {
        numberCell(row.durationText)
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
                || "\(row.port)".contains(q)
                || row.countryText.lowercased().contains(q)
                || (row.countryCode?.lowercased().contains(q) ?? false)
                || row.remoteText.lowercased().contains(q)
                || row.policyText.lowercased().contains(q)
                || row.protoText.lowercased().contains(q)
                || row.kindLabel.lowercased().contains(q)
                || (row.error?.lowercased().contains(q) ?? false)
        }
    }
}

/// 「最近请求保留条数」的用户设置。
///
/// 真实容量在 NE 里（环形缓冲），主 App 只负责存偏好并写进共享配置；
/// NE 在启动和热更新时读取，改完不需要断开隧道。
enum RequestsLimit {
    static let key = "sdp.requests.limit"
    static let `default` = 200
    static let range = 50...2000

    static var value: Int {
        get {
            let stored = UserDefaults.standard.integer(forKey: key)
            return stored == 0 ? `default` : min(range.upperBound, max(range.lowerBound, stored))
        }
        set {
            UserDefaults.standard.set(min(range.upperBound, max(range.lowerBound, newValue)),
                                      forKey: key)
        }
    }
}

/// 列的稳定标识：`TableColumnCustomization` 靠它把用户调整过的顺序/可见性
/// 对应回具体列，改了名字等于丢配置。
enum RequestsColumn: String, CaseIterable {
    case target, port, remote, country, proto, policy, downloadRate, uploadRate, bytesIn, bytesOut,
         state, duration
}

/// 请求表格排序状态持久化（按列名 + 升降序存入 UserDefaults）。
private enum RequestSortStorage {
    private static let columnKey = "sdp.requests.sortColumn"
    private static let ascendingKey = "sdp.requests.sortAscending"

    static func load() -> [KeyPathComparator<RequestRow>] {
        let col = UserDefaults.standard.string(forKey: columnKey) ?? "startedAt"
        let asc = UserDefaults.standard.object(forKey: ascendingKey) as? Bool ?? false
        let order: SortOrder = asc ? .forward : .reverse
        switch col {
        case "target": return [KeyPathComparator(\RequestRow.target, order: order)]
        case "port": return [KeyPathComparator(\RequestRow.port, order: order)]
        case "remote": return [KeyPathComparator(\RequestRow.remoteText, order: order)]
        case "country": return [KeyPathComparator(\RequestRow.countryText, order: order)]
        case "proto": return [KeyPathComparator(\RequestRow.protoText, order: order)]
        case "policy": return [KeyPathComparator(\RequestRow.policyText, order: order)]
        case "downloadRate": return [KeyPathComparator(\RequestRow.downloadRate, order: order)]
        case "uploadRate": return [KeyPathComparator(\RequestRow.uploadRate, order: order)]
        case "bytesIn": return [KeyPathComparator(\RequestRow.bytesIn, order: order)]
        case "bytesOut": return [KeyPathComparator(\RequestRow.bytesOut, order: order)]
        case "state": return [KeyPathComparator(\RequestRow.state, order: order)]
        case "duration": return [KeyPathComparator(\RequestRow.duration, order: order)]
        default: return [KeyPathComparator(\RequestRow.startedAt, order: order)]
        }
    }

    static func save(_ comparators: [KeyPathComparator<RequestRow>]) {
        guard let first = comparators.first else { return }
        let col: String
        switch first.keyPath {
        case \RequestRow.target: col = "target"
        case \RequestRow.port: col = "port"
        case \RequestRow.remoteText: col = "remote"
        case \RequestRow.countryText: col = "country"
        case \RequestRow.protoText: col = "proto"
        case \RequestRow.policyText: col = "policy"
        case \RequestRow.downloadRate: col = "downloadRate"
        case \RequestRow.uploadRate: col = "uploadRate"
        case \RequestRow.bytesIn: col = "bytesIn"
        case \RequestRow.bytesOut: col = "bytesOut"
        case \RequestRow.state: col = "state"
        case \RequestRow.duration: col = "duration"
        default: col = "startedAt"
        }
        UserDefaults.standard.set(col, forKey: columnKey)
        UserDefaults.standard.set(first.order == .forward, forKey: ascendingKey)
    }
}

// MARK: - 连接归属

/// 一条连接归属到的 App。
struct AppAttribution: Decodable, Equatable {
    let pid: Int?
    let bundleID: String?
    let name: String?
    let path: String?
}

/// Helper 暴露的「本地端口 → App」映射。
///
/// Flame 是沙箱进程，自己查不到别的进程；helper 在沙箱外扫描，通过
/// 127.0.0.1 的只读接口提供数据。文件不走，是因为非沙箱进程写 App Group
/// 容器会被容器保护拒绝（除非拿到完全磁盘访问），而 App 有网络客户端权限。
@MainActor
final class AppAttributionStore: ObservableObject {
    static let shared = AppAttributionStore()

    @Published private(set) var ports: [UInt16: AppAttribution] = [:]

    private var timer: Timer?
    private var observerCount = 0
    private var inFlight = false

    private static let endpoint = URL(string: "http://127.0.0.1:19517/mapping")!

    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 3
        config.timeoutIntervalForResource = 4
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return URLSession(configuration: config)
    }()

    var isAvailable: Bool { !ports.isEmpty }

    func addObserver() {
        observerCount += 1
        guard timer == nil else { return }
        reload()
        let timer = Timer(timeInterval: 1, repeats: true) { _ in
            Task { @MainActor in AppAttributionStore.shared.reload() }
        }
        RunLoop.main.add(timer, forMode: .default)
        self.timer = timer
    }

    func removeObserver() {
        observerCount = max(0, observerCount - 1)
        guard observerCount == 0 else { return }
        timer?.invalidate()
        timer = nil
    }

    func reload() {
        guard !inFlight else { return }
        inFlight = true
        let task = session.dataTask(with: Self.endpoint) { [weak self] data, _, _ in
            let parsed: [UInt16: AppAttribution]? = data.flatMap { data in
                guard let decoded = try? JSONDecoder().decode(Mapping.self, from: data) else { return nil }
                var next: [UInt16: AppAttribution] = [:]
                for (key, app) in decoded.ports {
                    if let port = UInt16(key) { next[port] = app }
                }
                return next
            }
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    guard let self else { return }
                    self.inFlight = false
                    if let parsed, parsed != self.ports {
                        self.ports = parsed
                    } else if parsed == nil, !self.ports.isEmpty {
                        self.ports = [:]
                    }
                }
            }
        }
        task.resume()
    }

    private struct Mapping: Decodable {
        let ports: [String: AppAttribution]
    }
}

// MARK: - 网站图标

/// 站点图标的缓存与调度：抓取逻辑在 `FaviconFetcher`，这里只管内存 / 磁盘
/// 缓存、去重与"哪个域名刚拿到图标"的定向通知。
///
/// 图标落盘在 App Group 容器里：重启 App 不用重拉。条数超上限按最近使用
/// 时间淘汰，不再整体清空。IP 字面量与同一次运行内已失败的域名不重复拉。
@MainActor
final class FaviconStore {
    static let shared = FaviconStore()

    /// 小容量内存热缓存（上限 64 张）：只兜底当前视口与上下滚屏，避免滚动时重复同步磁盘解码；
    /// 系统内存紧张时自动回收，离开请求页或关主窗口时主动清空，磁盘缓存保留 500 张。
    private let memoryCache: NSCache<NSString, NSImage> = {
        let c = NSCache<NSString, NSImage>()
        c.countLimit = 64
        return c
    }()
    /// 按域名定向推送，避免任意站点图标加载完成时广播给表格中所有可见行重绘。
    let updatedHost = PassthroughSubject<String, Never>()

    private var requested: Set<String> = []
    private var failed: Set<String> = []
    /// 查明"这个域名在 443 上根本没有网页"的集合：CDN、调度、邮件这类基础
    /// 设施域名。它们没有图标是必然的，和"有网页但没做 favicon"不是一回事。
    private var infrastructureHosts: Set<String> = []
    private static let maxEntries = 500

    private nonisolated let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 6
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: config)
    }()

    private let cacheDirectory: URL? = FaviconStore.makeCacheDirectory()

    private init() {}

    func icon(for host: String) -> NSImage? {
        let key = Self.key(host)
        if let image = memoryCache.object(forKey: key as NSString) {
            return image
        }
        guard let url = fileURL(for: key),
              let image = NSImage(contentsOf: url), image.size.width > 0 else { return nil }
        memoryCache.setObject(image, forKey: key as NSString)
        return image
    }

    /// 待处理的域名。整站探测按可注册主域名合并，见 `domainProbe`。
    private var pendingHosts: [String] = []
    /// 表格里滚进视口、马上要显示的行排在这些前面。
    private var urgentHosts: [String] = []
    /// 正在进行的抓取数。无上限时几百个域名同时发，单个域名会从 0.3s 劣化
    /// 到超时；限得太死又会让整列图标排队（实测 76 个域名：限 4 → 12s，
    /// 限 12 → 3.2s）。
    private static let maxConcurrentLoads = 12
    private var activeLoads = 0

    /// 拉一次；已请求过、已失败、IP 字面量直接返回。
    ///
    /// `urgent` 为 true 时插到预取队列前面：可见行的图标不能排在几百个
    /// 还没滚进视口的域名后面。
    func request(_ host: String, urgent: Bool = false) {
        let key = Self.key(host)
        guard !key.isEmpty,
              !requested.contains(key),
              !failed.contains(key),
              !PublicDNS.isIPv4(key),
              URL(string: "https://\(key)/") != nil else { return }
        requested.insert(key)
        if urgent {
            urgentHosts.append(key)
        } else {
            pendingHosts.append(key)
        }
        pumpLoads()
    }

    /// 预取：表格只为滚进视口的行建视图，不预取的话首屏一定是占位图标。
    ///
    /// 只排最近若干条：更远的行等滚到再抓，抢在前面只会挤占可见行的时间。
    func prefetch(_ hosts: [String]) {
        for host in hosts where icon(for: host) == nil && !requested.contains(Self.key(host)) {
            request(host)
        }
    }

    private func pumpLoads() {
        while activeLoads < Self.maxConcurrentLoads {
            guard let host = nextPendingHost() else { return }
            activeLoads += 1
            Task { @MainActor in
                await load(host: host)
                activeLoads -= 1
                pumpLoads()
            }
        }
    }

    private func nextPendingHost() -> String? {
        if !urgentHosts.isEmpty { return urgentHosts.removeFirst() }
        guard !pendingHosts.isEmpty else { return nil }
        return pendingHosts.removeFirst()
    }

    private func load(host: String) async {
        // 一级：这个域名自己的图标（两个请求）。带图标的子域名在这里命中。
        if let data = await FaviconFetcher.ownIconData(for: host, session: session),
           let image = NSImage(data: data), image.size.width > 0 {
            store(image, data: data, for: host)
            return
        }
        // 二级：所属站点的图标，按可注册主域名共享，同一站点只查一次。
        // 本身就是主域名（tencent.com）时没有"所属站点"，它自己就是——不能
        // 跳过二级，否则 `www.` 与聚合兜底这条路对裸域名整个失效。
        let domain = FaviconFetcher.registrableDomain(of: host) ?? host
        switch await domainProbe(domain) {
        case .icon(let data):
            guard let image = NSImage(data: data), image.size.width > 0 else {
                failed.insert(host)
                return
            }
            store(image, data: data, for: domain)
            if domain != host { store(image, data: data, for: host) }
        case .siteWithoutIcon:
            failed.insert(host)
            updatedHost.send(Self.key(host))
        case .infrastructure:
            failed.insert(host)
            infrastructureHosts.insert(Self.key(host))
            updatedHost.send(Self.key(host))
        }
    }

    /// 同站点的多个域名共用一次整站探测：先到的那个发起，其余等它的结果。
    private var domainTasks: [String: Task<FaviconFetcher.Nature, Never>] = [:]

    private func domainProbe(_ domain: String) async -> FaviconFetcher.Nature {
        if let running = domainTasks[domain] { return await running.value }
        let task = Task { await FaviconFetcher.domainProbe(domain: domain, session: session) }
        domainTasks[domain] = task
        let result = await task.value
        domainTasks.removeValue(forKey: domain)
        return result
    }

    /// 这个域名是纯粹的基础设施（没有网页），还是"有网页但没做 favicon"。
    /// 前者没有图标是必然的，界面不该显示成"没拉到"。
    func isInfrastructure(_ host: String) -> Bool {
        infrastructureHosts.contains(Self.key(host))
    }

    // MARK: 缓存

    private static func key(_ host: String) -> String { host.lowercased() }

    /// `data` 是站点原始字节（PNG / ICO），直接落盘，不重新编码。
    private func store(_ image: NSImage, data: Data, for host: String) {
        let key = Self.key(host)
        memoryCache.setObject(image, forKey: key as NSString)
        writeToDisk(data, host: key)
        updatedHost.send(key)
    }

    /// 离开请求页或主窗口关闭时释放内存中的图标缓存（磁盘缓存保留，重开可秒读）。
    func clearMemoryCache() {
        memoryCache.removeAllObjects()
    }

    private static func makeCacheDirectory() -> URL? {
        guard let base = SharedStore.dataDirectory else { return nil }
        let dir = base.appendingPathComponent("favicons")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func fileURL(for key: String) -> URL? {
        // 域名里只有字母数字、点和连字符，可以直接当文件名。
        cacheDirectory?.appendingPathComponent(key + ".img")
    }

    private func writeToDisk(_ data: Data, host: String) {
        guard let url = fileURL(for: host) else { return }
        try? data.write(to: url, options: .atomic)
        evictDiskIfNeeded()
    }

    private func evictDiskIfNeeded() {
        guard let dir = cacheDirectory,
              let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path)
        else { return }
        let images = names.filter { $0.hasSuffix(".img") }
        guard images.count > Self.maxEntries else { return }
        let dated = images.compactMap { name -> (String, Date)? in
            let path = dir.appendingPathComponent(name).path
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
                  let modified = attrs[.modificationDate] as? Date else { return nil }
            return (path, modified)
        }.sorted { $0.1 < $1.1 }
        for (path, _) in dated.prefix(images.count - Self.maxEntries) {
            try? FileManager.default.removeItem(atPath: path)
        }
    }
}

/// 目标前面的站点图标。
///
/// 底和侧边栏的 `IconTile` 是同一套画法（20×20、圆角 6、continuous）：
/// 上下渐变底 + 顶部高光 + 0.5pt 边缘亮边 + 一点投影；亮暗色各自一套底色，
/// 透明 favicon 不会在暗色下变成一块灰板。favicon 自己按这个圆角矩形裁切。
private struct HostIcon: View {
    let host: String
    @State private var image: NSImage?

    /// 缓存按域名小写索引，定向推送也用它比对。
    private var key: String { host.lowercased() }

    @Environment(\.colorScheme) private var colorScheme

    private static let size: CGFloat = 20
    private static let cornerRadius: CGFloat = 6

    init(host: String) {
        self.host = host
        self._image = State(initialValue: FaviconStore.shared.icon(for: host))
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: Self.cornerRadius, style: .continuous)
        return shape
            .fill(LinearGradient(colors: base, startPoint: .top, endPoint: .bottom))
            .overlay {
                shape.fill(LinearGradient(
                    colors: [.white.opacity(glossOpacity), .clear],
                    startPoint: .top,
                    endPoint: .bottom
                ))
            }
            .overlay {
                if let image {
                    Image(nsImage: image)
                        .resizable()
                        .interpolation(.high)
                        .scaledToFill()
                } else {
                    Image(systemName: placeholderSymbol)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(glyph)
                }
            }
            .frame(width: Self.size, height: Self.size)
            .clipShape(shape)
            .overlay {
                shape.strokeBorder(
                    LinearGradient(
                        colors: [.white.opacity(rimTop), .white.opacity(rimBottom)],
                        startPoint: .top,
                        endPoint: .bottom
                    ),
                    lineWidth: 0.5
                )
            }
            .shadow(color: .black.opacity(usesDarkStyle ? 0.30 : 0.12), radius: 1, y: 0.6)
            .onAppear {
                if let cached = FaviconStore.shared.icon(for: host) {
                    image = cached
                } else {
                    FaviconStore.shared.request(host, urgent: true)
                }
            }
            .onChange(of: host) { _, newHost in
                image = FaviconStore.shared.icon(for: newHost)
                if image == nil {
                    FaviconStore.shared.request(newHost, urgent: true)
                }
            }
            .onReceive(FaviconStore.shared.updatedHost.filter { $0 == key }) { _ in
                image = FaviconStore.shared.icon(for: host)
            }
    }

    private var usesDarkStyle: Bool { colorScheme == .dark }

    private var hasIcon: Bool { image != nil }

    /// 没有网页的域名（CDN / 调度 / 邮件）用服务器图标，有网页但没做 favicon
    /// 的站点用地球。两者都不显示图标，但含义完全不同——前者本来就没有。
    private var isInfrastructure: Bool {
        image == nil && FaviconStore.shared.isInfrastructure(host)
    }

    private var placeholderSymbol: String {
        isInfrastructure ? "server.rack" : "globe"
    }

    /// 有 favicon 的行用中性底色（亮色浅灰、暗色近黑），只当图标有透明
    /// 区域时露出来；没有 favicon 的占位块在亮色下用蓝色，和侧边栏蓝色
    /// 图标同一组色相。基础设施域名不用强调色，它们是背景噪音而不是内容。
    private var base: [Color] {
        if usesDarkStyle { return [Color(white: 0.13), Color(white: 0.06)] }
        if hasIcon { return [Color(white: 0.93), Color(white: 0.84)] }
        if isInfrastructure { return [Color(white: 0.88), Color(white: 0.78)] }
        return [Color(hue: 0.58, saturation: 0.52, brightness: 0.96),
                Color(hue: 0.60, saturation: 0.62, brightness: 0.82)]
    }

    private var glossOpacity: Double { usesDarkStyle ? 0.06 : 0.10 }
    private var rimTop: Double { usesDarkStyle ? 0.16 : 0.32 }
    private var rimBottom: Double { usesDarkStyle ? 0.02 : 0.04 }
    private var glyph: Color {
        usesDarkStyle ? .white.opacity(0.62) : .white.opacity(0.95)
    }
}

/// 应用图标：按可执行路径取系统图标，缓存一份。
@MainActor
enum AppIconCache {
    static var icons: [String: NSImage] = [:]

    static func clear() {
        icons.removeAll()
    }

    static func icon(for path: String) -> NSImage? {
        if let cached = icons[path] { return cached }
        let target: String
        if let bundle = bundlePath(forExecutable: path) {
            target = bundle
        } else if FileManager.default.fileExists(atPath: path) {
            target = path
        } else {
            return nil
        }
        if icons.count >= 200 { icons.removeAll() }
        let icon = NSWorkspace.shared.icon(forFile: target)
        icons[path] = icon
        return icon
    }

    /// `/Applications/Safari.app/Contents/MacOS/Safari` → `/Applications/Safari.app`。
    static func bundlePath(forExecutable path: String) -> String? {
        guard let range = path.range(of: ".app/") else { return nil }
        let bundle = String(path[..<range.lowerBound]) + ".app"
        return FileManager.default.fileExists(atPath: bundle) ? bundle : nil
    }
}

private struct AppIconView: View {
    let path: String?

    var body: some View {
        Group {
            if let path, let icon = AppIconCache.icon(for: path) {
                Image(nsImage: icon)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 14, height: 14)
            } else {
                Image(systemName: "app.dashed")
                    .font(.system(size: 11))
                    .foregroundStyle(.tertiary)
                    .frame(width: 14, height: 14)
            }
        }
    }
}

// MARK: - 行动作

/// 一条记录当前具备的上下文。请求级动作需要的字段（method、headers…）
/// 在连接级为 nil，动作据此决定是否出现。
struct RequestActionContext {
    let host: String
    let port: UInt16
    let url: URL?
    let exit: String
    let relayID: String?
    let state: RequestRow.State
    /// 只有 HTTP 事务才有方法名；连接级记录没有。
    let method: String?

    /// 可复制的地址：网页端口给 URL，其它端口给 host:port。
    var copyText: String {
        url?.absoluteString ?? "\(host):\(port)"
    }
}

/// 动作可以用到的副作用（刷新、断开、加规则…）。动作本身不碰 UI 和存储。
struct RequestActionEnvironment {
    let refresh: () -> Void
    let close: (String) -> Void
    let addRule: (_ host: String, _ exit: String) -> Void
    let enableMITM: (String) -> Void
    let copyText: (String) -> Void
    let openInSafari: (URL) -> Void
}

/// 记录上可执行的动作。
///
/// 每个 case 声明：能不能用（`isAvailable`）、属于哪一组（分组之间画分隔线）、
/// 菜单文字与图标、点了做什么。菜单只负责把可用的动作按组拼起来。
enum RequestAction: CaseIterable {
    case closeConnection
    case addRule
    case enableMITM
    case copyURL
    case openInSafari

    enum Group { case connection, rule, web }

    var group: Group {
        switch self {
        case .closeConnection: return .connection
        case .addRule, .enableMITM: return .rule
        case .copyURL, .openInSafari: return .web
        }
    }

    var systemImage: String {
        switch self {
        case .closeConnection: return "nosign"
        case .addRule: return "plus.square"
        case .enableMITM: return "lock.open"
        case .copyURL: return "doc.on.doc"
        case .openInSafari: return "safari"
        }
    }

    var role: ButtonRole? {
        self == .closeConnection ? .destructive : nil
    }

    func title(_ context: RequestActionContext) -> String {
        switch self {
        case .closeConnection: return "打断连接"
        case .addRule: return "增加代理规则"
        case .enableMITM: return "开启 MitM：\(context.host)"
        case .copyURL: return "复制 URL"
        case .openInSafari: return "在 Safari 中打开"
        }
    }

    func isAvailable(_ context: RequestActionContext) -> Bool {
        switch self {
        case .closeConnection:
            // 三层隧道没有 relay，断不了。
            return context.state == .active && context.relayID != nil
        case .addRule:
            return !context.host.isEmpty
        case .enableMITM:
            return !context.host.isEmpty && !PublicDNS.isIPv4(context.host)
        case .copyURL:
            return !context.host.isEmpty
        case .openInSafari:
            return context.url != nil
        }
    }

    func perform(_ context: RequestActionContext, _ env: RequestActionEnvironment) {
        switch self {
        case .closeConnection:
            if let relayID = context.relayID { env.close(relayID) }
        case .addRule:
            env.addRule(context.host, context.exit)
        case .enableMITM:
            env.enableMITM(context.host)
        case .copyURL:
            env.copyText(context.copyText)
        case .openInSafari:
            if let url = context.url { env.openInSafari(url) }
        }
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

    func clearMemoryCache() {
        guard observerCount == 0 else { return }
        if !rows.isEmpty { rows.removeAll() }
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
    /// 原始主机名（不含端口），右键菜单按它加规则/开 MitM/复制 URL
    let host: String
    let port: UInt16
    /// 承载这条连接的 relay id；三层隧道路由不到 relay，为空
    let relayID: String?
    /// 域名（端口在独立的「端口」列）
    let target: String
    /// 对端地址（原样，不带装饰）
    let remoteText: String
    /// 国家代码（ISO 3166-1 alpha-2），查不到为空
    let countryCode: String?
    /// 国家名的本地化文本；查不到时是「—」
    let countryText: String
    /// 国家代码拼出的旗帜 emoji；查不到为空
    let flagText: String?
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
    /// 本地端口：用来和 helper 的映射表 join（`localAddress` 的端口部分）。
    let localPort: UInt16?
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
        self.host = host
        self.port = UInt16(clamping: port)
        self.relayID = (r["relayID"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        self.target = host
        let remote = r["remoteAddress"] as? String
        let country = r["country"] as? String
        self.remoteText = remote ?? ""
        let normalizedCountry = (country?.isEmpty == false) ? country!.uppercased() : nil
        self.countryCode = normalizedCountry
        self.countryText = normalizedCountry
            .flatMap { Self.countryLocale.localizedString(forRegionCode: $0) } ?? "—"
        self.flagText = normalizedCountry.map(Self.flag)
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
        self.localPort = Self.port(from: r["localAddress"] as? String)
        let rule = r["rule"] as? String
        self.rule = (rule?.isEmpty ?? true) ? nil : rule
        self.group = group
        self.exit = (policy?.isEmpty == false ? policy! : kind)
    }

    /// 连接对应的 URL：有 scheme 语义的端口才拼（80 → http，443 → https），
    /// 其它端口按 `host:port` 处理，不假装成网页地址。
    var url: URL? {
        let scheme: String?
        switch port {
        case 80: scheme = "http"
        case 443: scheme = "https"
        default: scheme = nil
        }
        guard let scheme else { return nil }
        return URL(string: "\(scheme)://\(host)")
    }

    /// `10.0.0.3:54321` / `[fd00::1]:54321` → 54321。
    static func port(from address: String?) -> UInt16? {
        guard let address, let colon = address.lastIndex(of: ":") else { return nil }
        return UInt16(address[address.index(after: colon)...])
    }

    /// 国家名固定用中文。界面文案本身全是中文，跟随系统语言会出现中英混排
    /// ——本机系统语言是 en-US，界面却是中文。
    private static let countryLocale = Locale(identifier: "zh_Hans")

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
