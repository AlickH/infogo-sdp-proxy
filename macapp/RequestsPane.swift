import SwiftUI
import FlameShared
import AppKit
import Combine
import UniformTypeIdentifiers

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
private enum RequestsScope: String, CaseIterable {
    case active = "活跃"
    case completed = "完成"
    case blocked = "拦截"
    case failed = "失败"
    case all = "全部"
}

@MainActor
private final class RequestsScopeModel: ObservableObject {
    @Published var scope: RequestsScope = .active
}

/// 选中请求的轻量状态模型：仅由底部详情叶视图观察，与高频表格刷新完全隔离。
@MainActor
private final class RequestsSelectionModel: ObservableObject {
    @Published var selectedRow: RequestRow? = nil
    @Published var composerDraft: ReplayRequestDraft? = nil
    @Published var ruleDraft: RuleDraft? = nil
}

/// 请求来源设备选项（用于表格「来源设备」列与右上角筛选菜单）。
private struct RequestDeviceOption: Identifiable, Equatable, Hashable {
    let id: String      // "__self__" 代表本机，其余为来源 IP
    let name: String
    let symbol: String
    let isLocal: Bool
}

/// 统一的请求来源设备与本机应用解析器。
@MainActor
private enum RequestDeviceResolver {
    static let selfID = "__self__"
    static let selfOption = RequestDeviceOption(
        id: selfID,
        name: "本机",
        symbol: "laptopcomputer",
        isLocal: true
    )

    static func currentSelfLANIPs() -> Set<String> {
        var set = Set(GatewayPane.detectAllLANIPv4s().map(\.ip))
        set.formUnion(VirtualBridgeDetector.hostIPs())
        let gwIP = HelperGatewayStore.shared.gatewayStatus.lanIP
        if !gwIP.isEmpty { set.insert(gwIP) }
        return set
    }

    static func normalizedIP(_ raw: String?) -> String? {
        guard var ip = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty else { return nil }
        if let pct = ip.firstIndex(of: "%") { ip = String(ip[..<pct]) }
        if ip.lowercased().hasPrefix("::ffff:") { ip = String(ip.dropFirst(7)) }
        return ip.isEmpty ? nil : ip
    }

    static func isLocalIP(_ raw: String?, selfLANIPs: Set<String>) -> Bool {
        guard let ip = normalizedIP(raw) else { return true }
        let lower = ip.lowercased()
        if lower == "127.0.0.1" || lower == "::1" || lower == "localhost" || lower.hasPrefix("127.") {
            return true
        }
        if lower.hasPrefix("10.0.0.") || lower.hasPrefix("198.18.") || lower.hasPrefix("198.19.") {
            return true
        }
        if lower.hasPrefix("fc") || lower.hasPrefix("fd") || lower.hasPrefix("fe80:") {
            return true
        }
        return selfLANIPs.contains(ip)
    }

    static func isRelayProcess(_ app: AppAttribution) -> Bool {
        let name = app.name ?? ""
        let path = app.path ?? ""
        return name == "FlameNE" || name == "FlameHelper" || path.contains("FlameNE.appex")
    }

    /// 条目活动窗口 [firstSeen, lastSeen] 与请求起止时间是否重叠。
    /// 周期扫描会持续刷新 lastSeen，已结束的短事务（底层连接仍存活时）不能只看 lastSeen，
    /// 否则会被误判为端口复用；firstSeen 在换 PID 时重置，能识别真正的复用。
    static func isWindowValid(_ app: AppAttribution, row: RequestRow) -> Bool {
        if let first = app.firstSeen ?? app.lastSeen {
            if row.endedAt > 0, Double(first) > row.endedAt + 5 { return false }
        }
        if let last = app.lastSeen, Double(last) < row.startedAt - 10 { return false }
        return true
    }

    /// 端口映射是「当前扫描快照」，短连接端口复用后旧请求会被标成后来占用
    /// 该端口的进程。用 helper 条目的活动窗口与请求起止时间做重叠校验。
    static func attribution(for row: RequestRow) -> AppAttribution? {
        if let name = row.processName, !name.isEmpty {
            let snapshot = AppAttribution(pid: row.processPid.map(Int.init),
                                          bundleID: nil,
                                          name: name,
                                          path: row.processPath,
                                          lastSeen: nil,
                                          firstSeen: nil)
            if !isRelayProcess(snapshot), !snapshot.displayName.isEmpty {
                return snapshot
            }
        }
        guard let port = row.localPort,
              let app = AppAttributionStore.shared.lookup(port: port, proto: row.protoText),
              !isRelayProcess(app),
              !app.displayName.isEmpty,
              isWindowValid(app, row: row) else {
            return nil
        }
        return app
    }

    static func virtualMachineIP(for app: AppAttribution) -> String? {
        guard let path = app.path, path.hasPrefix("vm://") else { return nil }
        let ip = String(path.dropFirst(5)).trimmingCharacters(in: .whitespacesAndNewlines)
        return ip.isEmpty ? nil : ip
    }

    static func appDisplayName(for row: RequestRow) -> String? {
        guard let app = attribution(for: row) else { return nil }
        if virtualMachineIP(for: app) != nil { return nil }
        return app.displayName
    }

    /// 请求页自己抓 favicon / 更新检查也会走隧道，这些行属于客户端自身，
    /// 混进用户请求列表只会显示成 Flame。按 helper 的完整路径识别并排除。
    static func isClientOwnedRow(_ row: RequestRow) -> Bool {
        guard let app = attribution(for: row) else { return false }
        let path = app.path ?? ""
        return path == "/Applications/Flame.app/Contents/MacOS/Flame"
            || app.name == "Flame"
    }

    static func deviceID(for row: RequestRow, selfLANIPs: Set<String>) -> String {
        if let app = attribution(for: row) {
            if let vmIP = virtualMachineIP(for: app) {
                return vmIP
            }
            return selfID
        }
        guard let ip = normalizedIP(row.localIP), !isLocalIP(ip, selfLANIPs: selfLANIPs) else {
            return selfID
        }
        return ip
    }

    static func resolveDevice(for row: RequestRow, selfLANIPs: Set<String>) -> RequestDeviceOption {
        let id = deviceID(for: row, selfLANIPs: selfLANIPs)
        if id == selfID { return selfOption }
        let resolved = GatewayPane.resolveExternalDeviceDisplay(forIP: id)
        return RequestDeviceOption(id: id, name: resolved.name, symbol: resolved.symbol, isLocal: false)
    }

    static func ipv4SortKey(_ ip: String) -> UInt32 {
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return UInt32.max }
        var val: UInt32 = 0
        for p in parts {
            guard let b = UInt32(p), b <= 255 else { return UInt32.max }
            val = (val << 8) | b
        }
        return val
    }
}

/// 请求页内存捕获过滤器模式（与关键字组合生效）。
private enum RequestsCaptureFilterMode: String, CaseIterable, Identifiable, Equatable {
    case off
    case containsKeyword
    case excludesKeyword
    case pattern

    var id: String { rawValue }

    var title: String {
        switch self {
        case .off: return "关闭"
        case .containsKeyword: return "含关键字"
        case .excludesKeyword: return "不含关键字"
        case .pattern: return "模式匹配"
        }
    }

    var placeholder: String {
        switch self {
        case .off: return "选择过滤器类型后输入关键字"
        case .containsKeyword: return "输入关键字，多个用逗号分隔"
        case .excludesKeyword: return "输入要排除的关键字，多个用逗号分隔"
        case .pattern: return "例如：-google, *"
        }
    }
}

/// 请求页过滤配置（已保存值）。设置 Sheet 内编辑的是草稿副本，
/// 只有点击保存后才写入 UserDefaults 并成为生效配置、驱动列表过滤。
private struct RequestsCaptureFilterSettings: Equatable {
    var hideFlameSelf: Bool = true
    var hideApple: Bool = false
    var hideCrashReporters: Bool = true
    var onlyHTTPHTTPS: Bool = false
    var hideUDP: Bool = false
    var filterMode: RequestsCaptureFilterMode = .off
    var filterKeyword: String = ""

    static let defaults = RequestsCaptureFilterSettings()

    private enum Keys {
        static let hideFlameSelf = "flame.requests.captureFilter.hideFlameSelf"
        static let hideApple = "flame.requests.captureFilter.hideApple"
        static let hideCrashReporters = "flame.requests.captureFilter.hideCrashReporters"
        static let onlyHTTPHTTPS = "flame.requests.captureFilter.onlyHTTPHTTPS"
        static let hideUDP = "flame.requests.captureFilter.hideUDP"
        static let filterMode = "flame.requests.captureFilter.mode"
        static let filterKeyword = "flame.requests.captureFilter.keyword"
    }

    static func load() -> RequestsCaptureFilterSettings {
        let ud = UserDefaults.standard
        var s = RequestsCaptureFilterSettings()
        if ud.object(forKey: Keys.hideFlameSelf) != nil {
            s.hideFlameSelf = ud.bool(forKey: Keys.hideFlameSelf)
        }
        if ud.object(forKey: Keys.hideApple) != nil {
            s.hideApple = ud.bool(forKey: Keys.hideApple)
        }
        if ud.object(forKey: Keys.hideCrashReporters) != nil {
            s.hideCrashReporters = ud.bool(forKey: Keys.hideCrashReporters)
        }
        if ud.object(forKey: Keys.onlyHTTPHTTPS) != nil {
            s.onlyHTTPHTTPS = ud.bool(forKey: Keys.onlyHTTPHTTPS)
        }
        if ud.object(forKey: Keys.hideUDP) != nil {
            s.hideUDP = ud.bool(forKey: Keys.hideUDP)
        }
        if let rawMode = ud.string(forKey: Keys.filterMode),
           let mode = RequestsCaptureFilterMode(rawValue: rawMode) {
            s.filterMode = mode
        }
        if let kw = ud.string(forKey: Keys.filterKeyword) {
            s.filterKeyword = kw
        }
        return s
    }

    func save() {
        let ud = UserDefaults.standard
        ud.set(hideFlameSelf, forKey: Keys.hideFlameSelf)
        ud.set(hideApple, forKey: Keys.hideApple)
        ud.set(hideCrashReporters, forKey: Keys.hideCrashReporters)
        ud.set(onlyHTTPHTTPS, forKey: Keys.onlyHTTPHTTPS)
        ud.set(hideUDP, forKey: Keys.hideUDP)
        ud.set(filterMode.rawValue, forKey: Keys.filterMode)
        ud.set(filterKeyword, forKey: Keys.filterKeyword)
    }

    var parsedTokens: [String] {
        filterKeyword
            .split(whereSeparator: { $0 == "," || $0 == "，" || $0 == "\n" || $0 == "\r" })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    var hasActiveKeywordRule: Bool {
        filterMode != .off && !parsedTokens.isEmpty
    }

    /// 是否有主动收窄列表的过滤开关/模式（用于工具栏图标高亮与状态栏胶囊）。
    var hasActiveNarrowingFilter: Bool {
        hideApple || onlyHTTPHTTPS || hideUDP || hasActiveKeywordRule
    }

    /// 是否有任意显示过滤规则在起作用（含崩溃追踪器隐藏）。
    var hasAnyDisplayFilter: Bool {
        hasActiveNarrowingFilter || hideCrashReporters
    }

    var isDefault: Bool {
        self == Self.defaults
    }

    var activeSummaryParts: [String] {
        var parts: [String] = []
        if hideFlameSelf { parts.append("隐藏 Flame 自身") }
        if hideApple { parts.append("隐藏 Apple") }
        if hideCrashReporters { parts.append("隐藏崩溃追踪器") }
        if onlyHTTPHTTPS { parts.append("仅 HTTP/HTTPS") }
        if hideUDP { parts.append("隐藏 UDP") }
        if hasActiveKeywordRule {
            parts.append("\(filterMode.title)：\(filterKeyword.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        return parts
    }

    func matchesDisplayRow(_ row: RequestRow) -> Bool {
        if hideApple, CaptureFilter.isAppleHost(row.host) {
            return false
        }
        if hideCrashReporters, CaptureFilter.isCrashReporter(row.host) {
            return false
        }
        if onlyHTTPHTTPS, !row.isHTTPOrHTTPSRequest {
            return false
        }
        if hideUDP, row.isUDPSession {
            return false
        }
        guard filterMode != .off else { return true }
        let tokens = parsedTokens
        guard !tokens.isEmpty else { return true }

        let urlText = row.fullURL ?? row.target
        let hostText = row.host
        let urlLower = urlText.lowercased()
        let hostLower = hostText.lowercased()

        switch filterMode {
        case .off:
            return true
        case .containsKeyword:
            return tokens.contains { tok in
                let needle = tok.lowercased()
                return urlLower.contains(needle) || hostLower.contains(needle)
            }
        case .excludesKeyword:
            return !tokens.contains { tok in
                let needle = tok.lowercased()
                return urlLower.contains(needle) || hostLower.contains(needle)
            }
        case .pattern:
            var includes: [String] = []
            var excludes: [String] = []
            for tok in tokens {
                if tok.hasPrefix("-") {
                    let body = String(tok.dropFirst()).trimmingCharacters(in: .whitespacesAndNewlines)
                    if !body.isEmpty { excludes.append(body) }
                } else {
                    includes.append(tok)
                }
            }
            for pat in excludes {
                if Self.patternMatches(pat, url: urlText, host: hostText, urlLower: urlLower, hostLower: hostLower) {
                    return false
                }
            }
            if includes.isEmpty { return true }
            return includes.contains { pat in
                Self.patternMatches(pat, url: urlText, host: hostText, urlLower: urlLower, hostLower: hostLower)
            }
        }
    }

    private static func patternMatches(
        _ pattern: String,
        url: String,
        host: String,
        urlLower: String,
        hostLower: String
    ) -> Bool {
        if pattern.contains("*") || pattern.contains("?") {
            return WildcardMatch.matches(pattern, url, caseSensitive: false)
                || WildcardMatch.matches(pattern, host, caseSensitive: false)
        }
        let needle = pattern.lowercased()
        return hostLower.contains(needle) || urlLower.contains(needle)
    }
}

/// 过滤状态模型（HTTP/MITM + 设备来源 + Helper 应用来源 + 内存捕获过滤器），由表格容器、工具栏菜单叶视图与底部状态栏共享。
@MainActor
private final class RequestsFilterModel: ObservableObject {
    @Published var onlyInspectableHTTP = false
    @Published var selectedDeviceID: String? = nil
    @Published var selectedAppName: String? = nil
    /// 当前应用的保存过滤器表达式（抓包页保存、请求页应用，同一判定口径）。
    @Published var appliedExpression: CaptureFilter? = nil
    @Published var appliedSavedFilterName: String? = nil
    /// 已保存并生效的过滤配置。仅在设置 Sheet 点击保存（或状态栏胶囊一键清除）时变更，
    /// 赋值同时落盘并触发列表按新配置重建；Sheet 草稿修改不经过这里。
    @Published private(set) var captureFilter: RequestsCaptureFilterSettings = RequestsCaptureFilterSettings.load()
    @Published private(set) var availableDevices: [RequestDeviceOption] = [RequestDeviceResolver.selfOption]
    @Published private(set) var availableApps: [String] = []
    @Published private(set) var helperAvailable: Bool = false

    var hasActiveSourceFilter: Bool {
        selectedDeviceID != nil || selectedAppName != nil || appliedExpression != nil
    }

    var hasAnyActiveFilter: Bool {
        hasActiveSourceFilter || captureFilter.hasActiveNarrowingFilter
    }

    var selectedDeviceOption: RequestDeviceOption? {
        guard let id = selectedDeviceID else { return nil }
        return availableDevices.first(where: { $0.id == id })
            ?? (id == RequestDeviceResolver.selfID
                ? RequestDeviceResolver.selfOption
                : RequestDeviceOption(id: id, name: id, symbol: "desktopcomputer", isLocal: false))
    }

    func clearSourceFilters() {
        selectedDeviceID = nil
        selectedAppName = nil
        appliedExpression = nil
        appliedSavedFilterName = nil
    }

    /// 保存设置 Sheet 的草稿为生效配置：先落盘再赋值，列表只在保存后按新配置过滤。
    func applyCaptureFilter(_ settings: RequestsCaptureFilterSettings) {
        guard settings != captureFilter else { return }
        settings.save()
        captureFilter = settings
    }

    /// 关闭收窄类过滤（状态栏胶囊）：保留与「隐藏 Flame 自身请求」等常规开关的状态，
    /// 仅清掉会收窄列表的规则并立即持久化。
    func clearCaptureFilterNarrowing() {
        var f = captureFilter
        f.hideApple = false
        f.onlyHTTPHTTPS = false
        f.hideUDP = false
        f.filterMode = .off
        f.filterKeyword = ""
        applyCaptureFilter(f)
    }

    func clearAllFilters() {
        clearSourceFilters()
        onlyInspectableHTTP = false
        var f = captureFilter
        f.hideApple = false
        f.hideCrashReporters = false
        f.onlyHTTPHTTPS = false
        f.hideUDP = false
        f.filterMode = .off
        f.filterKeyword = ""
        applyCaptureFilter(f)
    }

    func updateOptions(
        devices: [RequestDeviceOption],
        apps: [String],
        helperAvailable: Bool
    ) {
        if self.availableDevices != devices { self.availableDevices = devices }
        if self.availableApps != apps { self.availableApps = apps }
        if self.helperAvailable != helperAvailable {
            self.helperAvailable = helperAvailable
        }
    }
}

/// 底部状态栏统计模型：由表格容器在重算分桶时更新，仅在计数变化时触发状态栏重绘。
@MainActor
private final class RequestsStatusBarModel: ObservableObject {
    @Published var counts: RequestsScopeCounts = .empty
    @Published var visibleCount: Int = 0
    @Published var hasInspectableInCurrentScope: Bool = false
    @Published var isSearchActive: Bool = false

    func update(
        counts: RequestsScopeCounts,
        visibleCount: Int,
        hasInspectableInCurrentScope: Bool,
        isSearchActive: Bool
    ) {
        if self.counts != counts { self.counts = counts }
        if self.visibleCount != visibleCount { self.visibleCount = visibleCount }
        if self.hasInspectableInCurrentScope != hasInspectableInCurrentScope {
            self.hasInspectableInCurrentScope = hasInspectableInCurrentScope
        }
        if self.isSearchActive != isSearchActive { self.isSearchActive = isSearchActive }
    }
}

/// 工具栏「过滤」按钮叶视图：打开设置 Sheet 编辑过滤配置草稿，
/// 点击保存后才持久化并应用到请求列表；取消丢弃草稿，列表不实时变化。
private struct RequestsCaptureFilterToolbarLeaf: View {
    @ObservedObject var filterModel: RequestsFilterModel
    @State private var isPresented = false
    @State private var draft = RequestsCaptureFilterSettings.defaults

    private var isHighlighted: Bool {
        filterModel.captureFilter.hasActiveNarrowingFilter
    }

    private var helpText: String {
        let parts = filterModel.captureFilter.activeSummaryParts
        return parts.isEmpty
            ? "请求过滤设置（未启用任何过滤）"
            : "请求过滤：\(parts.joined(separator: " · "))"
    }

    var body: some View {
        Button {
            draft = filterModel.captureFilter
            isPresented = true
        } label: {
            Label(
                "过滤",
                systemImage: "slider.horizontal.3"
            )
            .foregroundStyle(isHighlighted ? Color.accentColor : Color.primary)
        }
        .help(helpText)
        .sheet(isPresented: $isPresented) {
            RequestsCaptureFilterSheet(filterModel: filterModel, draft: $draft)
        }
        .transaction { $0.animation = nil }
    }
}

/// 过滤设置 Sheet：只编辑草稿副本。保存 → 落盘并生效；取消 → 丢弃。恢复默认只改草稿。
private struct RequestsCaptureFilterSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var filterModel: RequestsFilterModel
    @Binding var draft: RequestsCaptureFilterSettings

    private var isDirty: Bool {
        draft != filterModel.captureFilter
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center) {
                Text("过滤设置")
                    .font(.headline)
                Spacer()
                Button("恢复默认") {
                    draft = .defaults
                }
                .buttonStyle(.borderless)
                .font(.caption)
                .foregroundStyle(draft.isDefault ? Color.secondary : Color.accentColor)
                .disabled(draft.isDefault)
            }

            // 常规隐藏开关
            VStack(alignment: .leading, spacing: 10) {
                toggleRow(
                    title: "隐藏 Flame 自身请求",
                    description: "隐藏 Flame 客户端自身发起的请求（如站点图标抓取、更新检查与公网 IP 探测）。",
                    isOn: $draft.hideFlameSelf
                )

                Divider()

                toggleRow(
                    title: "隐藏 Apple 请求",
                    description: "隐藏所有发往 *.apple.com 和 *.icloud.com 等 Apple 域名的请求。该选项仅在列表中隐藏显示，请求依然会受规则和出站模式影响。",
                    isOn: $draft.hideApple
                )

                Divider()

                toggleRow(
                    title: "隐藏崩溃追踪器请求",
                    description: "隐藏常见的崩溃追踪器请求（如 Firebase、Bugsnag、Crashlytics、Sentry），避免过多请求占据列表。",
                    isOn: $draft.hideCrashReporters
                )
            }
            .padding(10)
            .background(.quaternary.opacity(0.32), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.5)
            }

            // 请求类型
            VStack(alignment: .leading, spacing: 6) {
                Text("请求类型")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 2)

                VStack(alignment: .leading, spacing: 8) {
                    compactToggleRow(title: "仅 HTTP/HTTPS 请求", isOn: $draft.onlyHTTPHTTPS)

                    Divider()

                    compactToggleRow(title: "隐藏 UDP 会话", isOn: $draft.hideUDP)
                }
                .padding(10)
                .background(.quaternary.opacity(0.32), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.5)
                }
            }

            // 捕获过滤器（关键字 / 模式匹配）
            VStack(alignment: .leading, spacing: 6) {
                Text("捕获过滤器")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 2)

                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("过滤器类型")
                            .font(.callout)
                        Spacer()
                        Picker("", selection: $draft.filterMode) {
                            ForEach(RequestsCaptureFilterMode.allCases) { mode in
                                Text(mode.title).tag(mode)
                            }
                        }
                        .pickerStyle(.menu)
                        .labelsHidden()
                        .fixedSize()
                    }

                    Divider()

                    HStack(spacing: 6) {
                        TextField(
                            draft.filterMode.placeholder,
                            text: $draft.filterKeyword
                        )
                        .textFieldStyle(.roundedBorder)
                        .font(.callout)
                        .disabled(draft.filterMode == .off)

                        if !draft.filterKeyword.isEmpty && draft.filterMode != .off {
                            Button {
                                draft.filterKeyword = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                            .help("清空关键字")
                        }
                    }
                    .opacity(draft.filterMode == .off ? 0.5 : 1.0)
                }
                .padding(10)
                .background(.quaternary.opacity(0.32), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.5)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text("• 含关键字：只显示 URL 或目标中含有指定关键字的请求。")
                    Text("• 不含关键字：只显示 URL 或目标中不含指定关键字的请求。")
                    Text("• 模式匹配：支持通配符 * 和 ?，使用前缀 - 排除主机名。例如设置 '-google, *' 获取除 google 外的所有请求。")
                }
                .font(.caption2)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 2)
            }
                }
                .padding(14)
        }
        .sheetChrome(
            confirmTitle: "保存",
            onCancel: { dismiss() },
            confirmDisabled: !isDirty,
            onConfirm: {
                filterModel.applyCaptureFilter(draft)
                dismiss()
            }
        )
        .standardSheetFrame()
    }

    private func compactToggleRow(title: String, isOn: Binding<Bool>) -> some View {
        HStack(alignment: .center) {
            Text(title)
                .font(.callout)
            Spacer(minLength: 8)
            Toggle("", isOn: isOn)
                .toggleStyle(.switch)
                .labelsHidden()
                .controlSize(.small)
        }
    }

    private func toggleRow(title: String, description: String, isOn: Binding<Bool>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .center) {
                Text(title)
                    .font(.callout)
                Spacer(minLength: 8)
                Toggle("", isOn: isOn)
                    .toggleStyle(.switch)
                    .labelsHidden()
                    .controlSize(.small)
            }
            Text(description)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// 工具栏右上角筛选菜单叶视图：保留 SwiftUI 工具栏按钮原生外观，弹出原生 `NSMenu`
/// 以获得左侧预留对勾列（`NSMenuItem.state`）与设备/应用 SF Symbol 图标对齐展示。
private struct RequestsFilterToolbarLeaf: View {
    @ObservedObject var filterModel: RequestsFilterModel
    @StateObject private var presenter = RequestsFilterMenuPresenter()

    private var helpText: String {
        var parts: [String] = []
        if let dev = filterModel.selectedDeviceOption {
            parts.append("设备：\(dev.name)")
        }
        if let app = filterModel.selectedAppName {
            parts.append("应用：\(app)")
        }
        if let name = filterModel.appliedSavedFilterName {
            parts.append("过滤器：\(name)")
        }
        return parts.isEmpty ? "按来源设备或应用筛选请求" : "当前筛选：\(parts.joined(separator: " · "))"
    }

    var body: some View {
        Button {
            presenter.present(filterModel: filterModel)
        } label: {
            Label(
                "筛选",
                systemImage: filterModel.hasActiveSourceFilter
                    ? "line.3.horizontal.decrease.circle.fill"
                    : "line.3.horizontal.decrease.circle"
            )
            .foregroundStyle(filterModel.hasActiveSourceFilter ? Color.accentColor : Color.primary)
        }
        .background(RequestsFilterMenuAnchor(presenter: presenter))
        .help(helpText)
        .transaction { $0.animation = nil }
    }
}

private struct RequestsFilterMenuAnchor: NSViewRepresentable {
    let presenter: RequestsFilterMenuPresenter

    func makeNSView(context: Context) -> NSView {
        let view = NSView(frame: .zero)
        presenter.anchorView = view
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        presenter.anchorView = nsView
    }
}

@MainActor
private final class RequestsFilterMenuPresenter: NSObject, ObservableObject {
    weak var anchorView: NSView?
    private weak var activeFilterModel: RequestsFilterModel?

    private static let symbolConfig = NSImage.SymbolConfiguration(pointSize: 12.5, weight: .regular)

    /// 生成固定宽度且适配当前明暗外观（`NSColor.labelColor`）的图标：
    /// `NSTextAttachment` 不会像 `NSMenuItem.image` 那样自动反色模板图，必须按当前外观显式着色。
    private static func fixedWidthMenuIcon(_ symbolName: String, appearance: NSAppearance) -> NSImage? {
        guard let raw = (NSImage(systemSymbolName: symbolName, accessibilityDescription: nil)
            ?? NSImage(systemSymbolName: "desktopcomputer", accessibilityDescription: nil))?
            .withSymbolConfiguration(symbolConfig) else { return nil }
        let canvasSize = NSSize(width: 18, height: 14)
        let img = NSImage(size: canvasSize)
        img.lockFocus()
        appearance.performAsCurrentDrawingAppearance {
            let s = raw.size
            let scale = min(canvasSize.width / max(s.width, 1), canvasSize.height / max(s.height, 1), 1.0)
            let drawW = s.width * scale
            let drawH = s.height * scale
            let drawRect = NSRect(
                x: (canvasSize.width - drawW) / 2,
                y: (canvasSize.height - drawH) / 2,
                width: drawW,
                height: drawH
            )
            raw.draw(in: drawRect, from: .zero, operation: .sourceOver, fraction: 1.0)
            NSColor.labelColor.setFill()
            NSRect(origin: .zero, size: canvasSize).fill(using: .sourceAtop)
        }
        img.unlockFocus()
        img.isTemplate = false
        return img
    }

    /// 用 `NSTextAttachment` 将图标嵌入 `attributedTitle`，避免 macOS 26 `NSMenu`
    /// 在启用左侧对勾列（`showsStateColumn`）时隐藏 `NSMenuItem.image`。
    private static func attributedMenuTitle(
        _ title: String,
        symbol: String,
        appearance: NSAppearance
    ) -> NSAttributedString {
        let font = NSFont.menuFont(ofSize: 0)
        let result = NSMutableAttributedString()
        if let icon = fixedWidthMenuIcon(symbol, appearance: appearance) {
            let attachment = NSTextAttachment()
            attachment.image = icon
            let yOffset = round((font.capHeight - icon.size.height) / 2.0)
            attachment.bounds = NSRect(x: 0, y: yOffset, width: icon.size.width, height: icon.size.height)
            result.append(NSAttributedString(attachment: attachment))
            result.append(NSAttributedString(string: "  ", attributes: [.font: font]))
        }
        result.append(NSAttributedString(string: title, attributes: [.font: font]))
        return result
    }

    private func makeMenuItem(
        title: String,
        symbol: String,
        appearance: NSAppearance,
        action: Selector,
        representedObject: Any? = nil,
        selected: Bool = false
    ) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
        item.target = self
        item.representedObject = representedObject
        item.state = selected ? .on : .off
        item.attributedTitle = Self.attributedMenuTitle(title, symbol: symbol, appearance: appearance)
        return item
    }

    func present(filterModel: RequestsFilterModel) {
        guard let anchor = anchorView else { return }
        activeFilterModel = filterModel
        let appearance = anchor.effectiveAppearance

        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.showsStateColumn = true

        if filterModel.hasActiveSourceFilter {
            menu.addItem(makeMenuItem(
                title: "清除筛选",
                symbol: "xmark.circle",
                appearance: appearance,
                action: #selector(clearAll)
            ))
            menu.addItem(.separator())
        }

        menu.addItem(NSMenuItem.sectionHeader(title: "设备来源"))
        menu.addItem(makeMenuItem(
            title: "全部设备",
            symbol: "rectangle.grid.2x2",
            appearance: appearance,
            action: #selector(selectDevice(_:)),
            representedObject: nil,
            selected: filterModel.selectedDeviceID == nil
        ))

        for dev in filterModel.availableDevices {
            let title = (!dev.isLocal && dev.name != dev.id) ? "\(dev.name) (\(dev.id))" : dev.name
            menu.addItem(makeMenuItem(
                title: title,
                symbol: dev.symbol,
                appearance: appearance,
                action: #selector(selectDevice(_:)),
                representedObject: dev.id,
                selected: filterModel.selectedDeviceID == dev.id
            ))
        }

        if filterModel.helperAvailable || !filterModel.availableApps.isEmpty {
            menu.addItem(.separator())
            menu.addItem(NSMenuItem.sectionHeader(title: "应用来源"))
            menu.addItem(makeMenuItem(
                title: "全部应用",
                symbol: "square.grid.2x2",
                appearance: appearance,
                action: #selector(selectApp(_:)),
                representedObject: nil,
                selected: filterModel.selectedAppName == nil
            ))

            if filterModel.availableApps.isEmpty {
                let emptyItem = NSMenuItem(title: "暂无可识别应用", action: nil, keyEquivalent: "")
                emptyItem.isEnabled = false
                menu.addItem(emptyItem)
            } else {
                for appName in filterModel.availableApps {
                    menu.addItem(makeMenuItem(
                        title: appName,
                        symbol: "app",
                        appearance: appearance,
                        action: #selector(selectApp(_:)),
                        representedObject: appName,
                        selected: filterModel.selectedAppName == appName
                    ))
                }
            }
        }

        let savedFilters = MITMSettings.savedCaptureFilters
        menu.addItem(.separator())
        menu.addItem(NSMenuItem.sectionHeader(title: "保存的过滤器"))
        if savedFilters.isEmpty {
            let emptyItem = NSMenuItem(title: "暂无（在抓包页筛选栏保存）", action: nil, keyEquivalent: "")
            emptyItem.isEnabled = false
            menu.addItem(emptyItem)
        } else {
            for saved in savedFilters {
                menu.addItem(makeMenuItem(
                    title: saved.name,
                    symbol: "line.3.horizontal.decrease.circle",
                    appearance: appearance,
                    action: #selector(selectSavedFilter(_:)),
                    representedObject: saved.id,
                    selected: filterModel.appliedSavedFilterName == saved.name
                ))
            }
            if filterModel.appliedExpression != nil {
                menu.addItem(makeMenuItem(
                    title: "清除已应用过滤器",
                    symbol: "xmark.circle",
                    appearance: appearance,
                    action: #selector(clearSavedFilter(_:)),
                    representedObject: nil,
                    selected: false
                ))
            }
        }

        let origin = NSPoint(x: 0, y: anchor.bounds.height + 6)
        menu.popUp(positioning: nil, at: origin, in: anchor)
    }

    @objc private func clearAll() {
        activeFilterModel?.clearSourceFilters()
    }

    @objc private func selectDevice(_ sender: NSMenuItem) {
        guard let filterModel = activeFilterModel else { return }
        let targetID = sender.representedObject as? String
        if let targetID {
            filterModel.selectedDeviceID = (filterModel.selectedDeviceID == targetID) ? nil : targetID
        } else {
            filterModel.selectedDeviceID = nil
        }
    }

    @objc private func selectSavedFilter(_ sender: NSMenuItem) {
        guard let filterModel = activeFilterModel,
              let savedID = sender.representedObject as? String,
              let saved = MITMSettings.savedCaptureFilters.first(where: { $0.id == savedID }) else { return }
        if filterModel.appliedSavedFilterName == saved.name {
            filterModel.appliedExpression = nil
            filterModel.appliedSavedFilterName = nil
        } else {
            var expression = saved.filter
            expression.hideApple = false
            expression.hideCrashReporters = false
            filterModel.appliedExpression = expression
            filterModel.appliedSavedFilterName = saved.name
        }
    }

    @objc private func clearSavedFilter(_ sender: NSMenuItem) {
        guard let filterModel = activeFilterModel else { return }
        filterModel.appliedExpression = nil
        filterModel.appliedSavedFilterName = nil
    }

    @objc private func selectApp(_ sender: NSMenuItem) {
        guard let filterModel = activeFilterModel else { return }
        let targetApp = sender.representedObject as? String
        if let targetApp {
            filterModel.selectedAppName = (filterModel.selectedAppName == targetApp) ? nil : targetApp
        } else {
            filterModel.selectedAppName = nil
        }
    }
}

/// 断点挂起列表轮询：引用计数启停 1 秒定时器，与 NE 的列表拉取兼作心跳。
@MainActor
final class BreakpointStore: ObservableObject {
    static let shared = BreakpointStore()

    @Published private(set) var pending: [BreakpointPendingInfo] = []
    @Published private(set) var hasEnabledRules: Bool = MITMSettings.breakpointEntries.contains(where: \.enabled)

    var shouldShowToolbarButton: Bool {
        hasEnabledRules || !pending.isEmpty
    }

    func syncEnabledRules() {
        let enabled = MITMSettings.breakpointEntries.contains(where: \.enabled)
        if hasEnabledRules != enabled {
            hasEnabledRules = enabled
        }
        if enabled { refresh() }
    }

    private var timer: Timer?
    private var observerCount = 0
    private var inFlight = false

    private struct Reply: Decodable {
        let items: [BreakpointPendingInfo]
    }

    private init() {}

    func acquire() {
        observerCount += 1
        guard timer == nil else { return }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    func release() {
        observerCount = max(0, observerCount - 1)
        guard observerCount == 0 else { return }
        timer?.invalidate()
        timer = nil
    }

    func refresh() {
        let enabled = MITMSettings.breakpointEntries.contains(where: \.enabled)
        if hasEnabledRules != enabled {
            hasEnabledRules = enabled
        }
        // 无启用断点规则且无挂起时不空轮询（1 秒定时器本身仅做本地检查）。
        guard enabled || !pending.isEmpty else { return }
        guard !inFlight else { return }
        inFlight = true
        MergedTunnel.fetchMITMBreakpoints { [weak self] data in
            Task { @MainActor in
                guard let self else { return }
                self.inFlight = false
                guard let data, let reply = try? JSONDecoder().decode(Reply.self, from: data) else { return }
                if reply.items != self.pending {
                    self.pending = reply.items
                }
            }
        }
    }

    func resolve(_ decision: BreakpointDecisionPayload) {
        MergedTunnel.resolveMITMBreakpoint(decision: decision) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }
}

/// 按需挂载抓包页断点工具栏按钮：仅在启用了断点规则或存在挂起断点时才插入抓包页工具栏，
/// 平时不占工具栏槽位，也不触发父视图重绘。
struct BreakpointToolbarModifier: ViewModifier {
    @ObservedObject private var store = BreakpointStore.shared

    func body(content: Content) -> some View {
        content.toolbar {
            if store.shouldShowToolbarButton {
                ToolbarItem(placement: .primaryAction) {
                    BreakpointToolbarLeaf()
                }
            }
        }
    }
}

/// 顶部工具栏断点叶视图：计数徽章 + 挂起列表面板（叶子隔离，不随表格刷新重估）。
struct BreakpointToolbarLeaf: View {
    @ObservedObject private var store = BreakpointStore.shared
    @State private var showPanel = false
    @State private var editing: BreakpointPendingInfo?

    var body: some View {
        Button {
            showPanel = true
        } label: {
            Label(
                store.pending.isEmpty ? "断点" : "断点 (\(store.pending.count))",
                systemImage: store.pending.isEmpty ? "pause.circle" : "pause.circle.fill"
            )
            .foregroundStyle(store.pending.isEmpty ? Color.primary : Color.orange)
        }
        .help(store.pending.isEmpty ? "当前没有挂起的断点" : "\(store.pending.count) 条请求/响应挂起中，点击处理")
        .onAppear { store.acquire() }
        .onDisappear { store.release() }
        .sheet(isPresented: $showPanel) {
            breakpointPanel
        }
        .sheet(item: $editing) { info in
            BreakpointEditorSheet(info: info)
        }
        .transaction { $0.animation = nil }
    }

    private var breakpointPanel: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("挂起的断点")
                    .font(.system(size: 13, weight: .semibold))
                Text("\(store.pending.count)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
                Spacer()
                Button("关闭") { showPanel = false }
            }
            Divider()
            if store.pending.isEmpty {
                Text("当前没有挂起的断点。命中规则的请求/响应将在这里出现，可编辑后放行或中止。")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(store.pending) { info in
                            HStack(spacing: 8) {
                                Text(info.kind == "request" ? "请求" : "响应")
                                    .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 2)
                                    .background(Color.orange.opacity(0.16), in: RoundedRectangle(cornerRadius: 4))
                                    .foregroundStyle(.orange)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(info.method.isEmpty ? info.url : "\(info.method) \(info.url)")
                                        .font(.system(size: 11, design: .monospaced))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Text(info.ruleID)
                                        .font(.system(size: 9.5, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if info.headersOnly {
                                    Text("仅头")
                                        .font(.system(size: 9.5, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                Button("编辑…") {
                                    editing = info
                                }
                                .buttonStyle(.borderless)
                                .font(.system(size: 11))
                            }
                            .padding(8)
                            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }
                .frame(maxHeight: 320)
            }
        }
        .padding(16)
        .frame(width: 520)
    }
}

/// 断点实时编辑器：改方法/URL/状态码/头/正文后放行，或直接中止。
private struct BreakpointEditorSheet: View {
    let info: BreakpointPendingInfo
    @Environment(\.dismiss) private var dismiss

    @State private var method: String
    @State private var url: String
    @State private var statusText: String
    @State private var headerRows: [BreakpointHeaderRow]
    @State private var bodyText: String

    private struct BreakpointHeaderRow: Identifiable {
        let id = UUID()
        var name: String
        var value: String
    }

    init(info: BreakpointPendingInfo) {
        self.info = info
        _method = State(initialValue: info.method)
        _url = State(initialValue: info.url)
        _statusText = State(initialValue: info.status.map(String.init) ?? "")
        _headerRows = State(initialValue: info.headers.map { BreakpointHeaderRow(name: $0.name, value: $0.value) })
        let body: String = info.bodyBase64.flatMap { Data(base64Encoded: $0) }
            .flatMap { String(data: $0, encoding: .utf8) } ?? ""
        _bodyText = State(initialValue: body)
    }

    private var isResponse: Bool { info.kind == "response" }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Text(isResponse ? "响应断点" : "请求断点")
                    .font(.system(size: 13, weight: .semibold))
                Text(info.ruleID)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
                Spacer()
                Button("取消") { dismiss() }
            }
            if isResponse {
                HStack(spacing: 8) {
                    Text("状态码")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    TextField("", text: $statusText, prompt: Text("200"))
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(width: 90)
                }
            } else {
                HStack(spacing: 8) {
                    TextField("方法", text: $method)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(width: 110)
                        .help("请求方法")
                    TextField("", text: $url, prompt: Text("完整 URL（可改 host/路径）"))
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 11, design: .monospaced))
                }
            }
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(isResponse ? "响应头" : "请求头")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("加一行") {
                        headerRows.append(BreakpointHeaderRow(name: "", value: ""))
                    }
                    .buttonStyle(.borderless)
                    .font(.system(size: 10.5))
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach($headerRows) { $row in
                            HStack(spacing: 6) {
                                TextField("Name", text: $row.name)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .frame(width: 180)
                                Text(":")
                                    .foregroundStyle(.secondary)
                                TextField("Value", text: $row.value)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(size: 10.5, design: .monospaced))
                                Button {
                                    headerRows.removeAll { $0.id == row.id }
                                } label: {
                                    Image(systemName: "minus.circle")
                                }
                                .buttonStyle(.borderless)
                            }
                        }
                    }
                }
                .frame(maxHeight: 160)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(isResponse ? "响应正文" : "请求正文")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.secondary)
                if info.headersOnly {
                    Text(info.bodyBase64 == nil
                         ? "正文超出可编辑上限或为流式响应，本断点仅可编辑状态码与响应头。"
                         : "仅可编辑状态码与响应头。")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                } else {
                    TextEditor(text: $bodyText)
                        .font(.system(size: 10.5, design: .monospaced))
                        .frame(minHeight: 120)
                        .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.25)))
                }
            }
            HStack(spacing: 10) {
                Button("中止请求", role: .destructive) {
                    resolve(action: "abort")
                }
                Spacer()
                Button("原样放行") {
                    resolve(action: "pass", applyEdits: false)
                }
                Button("编辑后放行") {
                    resolve(action: "pass", applyEdits: true)
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 560)
    }

    private func resolve(action: String, applyEdits: Bool = true) {
        var decision = BreakpointDecisionPayload(
            id: info.id, action: action, method: nil, url: nil,
            status: nil, headers: nil, bodyBase64: nil)
        if applyEdits {
            if !isResponse {
                decision.method = method.trimmingCharacters(in: .whitespacesAndNewlines)
                decision.url = url.trimmingCharacters(in: .whitespacesAndNewlines)
            } else {
                decision.status = Int(statusText.trimmingCharacters(in: .whitespaces))
            }
            decision.headers = headerRows.compactMap { row in
                let name = row.name.trimmingCharacters(in: .whitespaces)
                guard !name.isEmpty else { return nil }
                return BreakpointHeader(name: name, value: row.value)
            }
            if info.bodyBase64 != nil {
                decision.bodyBase64 = Data(bodyText.utf8).base64EncodedString()
            }
        }
        BreakpointStore.shared.resolve(decision)
        dismiss()
    }
}

/// 请求页外壳：不观察 RequestsScopeModel / RequestsStore / AppAttributionStore / RequestsSelectionModel，
/// 切 Tab 与每秒数据刷新均不会触发 .toolbar / .searchable / .navigationTitle 重估，
/// 彻底避免 SwiftUI 干扰 macOS 26 工具栏 NSSegmentedControl 的液态玻璃滑动动画。
struct RequestsPane: View {
    @State private var search = ""
    @State private var searchOpen = false
    /// 仅在窄窗口（< 960pt）展开搜索时才收拢 5 段式分段控件，
    /// 正常/宽窗口展开收起搜索不拆装 .principal 控件，避免打断系统搜索框液态玻璃动画。
    @State private var isNarrowWindow = false
    @State private var compactScopeToolbar = false
    @State private var expandScopeTask: Task<Void, Never>?
    @State private var scopeModel = RequestsScopeModel()
    @State private var selection = RequestsSelectionModel()
    @State private var filterModel = RequestsFilterModel()
    @State private var statusModel = RequestsStatusBarModel()

    var body: some View {
        VStack(spacing: 0) {
            RequestsTableContainer(
                scopeModel: scopeModel,
                selection: selection,
                filterModel: filterModel,
                statusModel: statusModel,
                search: search
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            RequestsInspectorLeaf(selection: selection)

            RequestsStatusBarLeaf(
                statusModel: statusModel,
                scopeModel: scopeModel,
                filterModel: filterModel
            )
        }
        .clipped()
        .onGeometryChange(for: Bool.self) { proxy in
            proxy.size.width < 960
        } action: { narrow in
            guard isNarrowWindow != narrow else { return }
            isNarrowWindow = narrow
            if !narrow && compactScopeToolbar {
                expandScopeTask?.cancel()
                compactScopeToolbar = false
            } else if narrow && searchOpen && !compactScopeToolbar {
                expandScopeTask?.cancel()
                compactScopeToolbar = true
            }
        }
        .navigationTitle("最近请求")
        .searchable(text: $search,
                    isPresented: $searchOpen,
                    placement: .toolbar,
                    prompt: "搜索目标 / 设备 / 应用 / URL / 策略")
        .toolbar {
            ToolbarItem(placement: .principal) {
                if compactScopeToolbar {
                    // 窄窗口展开搜索栏时，5 段式 NSSegmentedControl 会被压缩进溢出菜单并触发来回震荡，
                    // 此时自动收拢为紧凑的下拉菜单样式，保证搜索栏、筛选按钮与状态切换互不挤压。
                    RequestsScopeMenuLeaf(model: scopeModel)
                } else {
                    RequestsScopeSegmentedControl(model: scopeModel)
                }
            }
            if #available(macOS 26.0, *) {
                ToolbarSpacer(.flexible)
            }
            ToolbarItem(placement: .primaryAction) {
                RequestsCaptureFilterToolbarLeaf(filterModel: filterModel)
            }
            ToolbarItem(placement: .primaryAction) {
                RequestsFilterToolbarLeaf(filterModel: filterModel)
            }
        }
        .onChange(of: searchOpen) { _, open in
            expandScopeTask?.cancel()
            if open {
                if isNarrowWindow {
                    compactScopeToolbar = true
                }
            } else {
                if !search.isEmpty { search = "" }
                if compactScopeToolbar {
                    expandScopeTask = Task { @MainActor in
                        try? await Task.sleep(for: .milliseconds(260))
                        guard !Task.isCancelled, !searchOpen else { return }
                        compactScopeToolbar = false
                    }
                }
            }
        }
        .onDisappear {
            expandScopeTask?.cancel()
            expandScopeTask = nil
            search = ""
            searchOpen = false
            compactScopeToolbar = false
            selection.selectedRow = nil
            selection.composerDraft = nil
        }
    }
}

/// 叶视图隔离的请求详情底栏与重放弹窗：不订阅 RequestsStore，避免每秒请求轮询触发详情区重绘。
private struct RequestsInspectorLeaf: View {
    @ObservedObject var selection: RequestsSelectionModel
    @State private var inspectorHeight: CGFloat = 260
    @State private var dragStartHeight: CGFloat? = nil
    @State private var isHoveringDivider = false

    var body: some View {
        Group {
            if let row = selection.selectedRow {
                VStack(spacing: 0) {
                    ZStack {
                        Capsule()
                            .fill(Color.primary.opacity((isHoveringDivider || dragStartHeight != nil) ? 0.55 : 0.30))
                            .frame(width: 32, height: 3.5)
                    }
                    .frame(height: 10)
                    .frame(maxWidth: .infinity)
                    .background(.quaternary.opacity(0.2))
                    .overlay(alignment: .top) {
                        Rectangle().fill(Color.primary.opacity(0.08)).frame(height: 0.5)
                    }
                    .overlay(alignment: .bottom) {
                        Rectangle().fill(Color.primary.opacity(0.08)).frame(height: 0.5)
                    }
                    .contentShape(Rectangle())
                    .onHover { inside in
                        if inside && !isHoveringDivider {
                            isHoveringDivider = true
                            NSCursor.resizeUpDown.push()
                        } else if !inside && isHoveringDivider {
                            isHoveringDivider = false
                            NSCursor.pop()
                        }
                    }
                    .onDisappear {
                        if isHoveringDivider {
                            isHoveringDivider = false
                            NSCursor.pop()
                        }
                    }
                    .gesture(
                        DragGesture(coordinateSpace: .global)
                            .onChanged { value in
                                if dragStartHeight == nil {
                                    dragStartHeight = inspectorHeight
                                }
                                let base = dragStartHeight ?? inspectorHeight
                                inspectorHeight = min(480, max(160, base - value.translation.height))
                            }
                            .onEnded { _ in
                                dragStartHeight = nil
                            }
                    )

                    RequestDetailInspectorView(
                        row: row,
                        onClose: { selection.selectedRow = nil },
                        onCopyText: { text in
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(text, forType: .string)
                        },
                        onAddRule: { host, exit in
                            selection.ruleDraft = RequestsTableContainer.makeRuleDraft(host: host, exit: exit)
                        },
                        onEnableMITM: { host in
                            MITMSettings.addHostname(host)
                            MergedTunnel.shared.syncSharedConfig()
                            MergedVPN.shared.applyConfigLive()
                        },
                        onCloseConnection: { relayID in
                            MergedTunnel.closeConnection(relayID: relayID) { _ in
                                RequestsStore.shared.refresh()
                            }
                        }
                    )
                    .frame(maxWidth: .infinity)
                    .frame(height: inspectorHeight)
                    .clipped()
                }
            }
        }
        .sheet(item: $selection.composerDraft) { draft in
            RequestComposerSheet(draft: draft)
        }
        .sheet(item: $selection.ruleDraft) { draft in
            RuleEditSheet(
                draft: draft,
                policyChoices: RulePolicyChoices.current(),
                onSave: { saved in
                    RequestsTableContainer.insertRule(saved)
                    selection.ruleDraft = nil
                },
                onCancel: { selection.ruleDraft = nil }
            )
        }
    }
}

/// 始终固定在窗口最底部的状态与筛选栏（位于详情底栏下方）。
private struct RequestsStatusBarLeaf: View {
    @ObservedObject var statusModel: RequestsStatusBarModel
    @ObservedObject var scopeModel: RequestsScopeModel
    @ObservedObject var filterModel: RequestsFilterModel

    var body: some View {
        let c = statusModel.counts
        let onlyHTTP = filterModel.onlyInspectableHTTP
        HStack(spacing: 10) {
            HStack(spacing: 10) {
                countText("活跃", c.active, .accentColor)
                countText("完成", c.completed, .green)
                countText("拦截", c.blocked, .orange)
                countText("失败", c.failed, .red)
            }
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            Divider().frame(height: 10)
            Button {
                let next = !onlyHTTP
                filterModel.onlyInspectableHTTP = next
                if next && scopeModel.scope != .all && !statusModel.hasInspectableInCurrentScope && c.inspectable > 0 {
                    DispatchQueue.main.async { [weak scopeModel] in
                        guard let scopeModel, scopeModel.scope != .all else { return }
                        scopeModel.scope = .all
                    }
                }
            } label: {
                HStack(spacing: 4) {
                    Circle().fill(onlyHTTP ? Color.white : Color.purple).frame(width: 5, height: 5)
                    Text("HTTP / MITM")
                    Text("\(c.inspectable)")
                }
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(
                    onlyHTTP ? Color.accentColor : Color.purple.opacity(0.12),
                    in: Capsule()
                )
                .foregroundStyle(onlyHTTP ? Color.white : Color.primary)
            }
            .buttonStyle(.plain)
            .help("仅显示可查看请求/响应内容的 HTTP / MITM 条目")
            if let dev = filterModel.selectedDeviceOption {
                Button {
                    filterModel.selectedDeviceID = nil
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: dev.symbol)
                            .font(.system(size: 9.5, weight: .semibold))
                        Text(dev.name)
                        Image(systemName: "xmark")
                            .font(.system(size: 8, weight: .bold))
                            .opacity(0.75)
                    }
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.teal.opacity(0.18), in: Capsule())
                    .foregroundStyle(Color.teal)
                }
                .buttonStyle(.plain)
                .help("点击取消按设备「\(dev.name)」筛选")
            }
            if let appName = filterModel.selectedAppName {
                Button {
                    filterModel.selectedAppName = nil
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "app")
                            .font(.system(size: 9.5, weight: .semibold))
                        Text(appName)
                        Image(systemName: "xmark")
                            .font(.system(size: 8, weight: .bold))
                            .opacity(0.75)
                    }
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.accentColor.opacity(0.16), in: Capsule())
                    .foregroundStyle(Color.accentColor)
                }
                .buttonStyle(.plain)
                .help("点击取消按应用「\(appName)」筛选")
            }
            if filterModel.captureFilter.hasActiveNarrowingFilter {
                Button {
                    filterModel.clearCaptureFilterNarrowing()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "slider.horizontal.3")
                            .font(.system(size: 9.5, weight: .semibold))
                        Text(captureFilterChipTitle)
                        Image(systemName: "xmark")
                            .font(.system(size: 8, weight: .bold))
                            .opacity(0.75)
                    }
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.orange.opacity(0.16), in: Capsule())
                    .foregroundStyle(Color.orange)
                }
                .buttonStyle(.plain)
                .help("点击关闭当前请求过滤条件")
            }
            Spacer(minLength: 6)
            Text((onlyHTTP || statusModel.isSearchActive || filterModel.hasAnyActiveFilter || statusModel.visibleCount != c.all) ? "显示 \(statusModel.visibleCount) / 共 \(c.all) 条" : "共 \(c.all) 条")
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .foregroundStyle(.secondary)
        }
        .font(.system(size: 10.5, weight: .medium))
        .monospacedDigit()
        .padding(.horizontal, 12)
        .padding(.vertical, 5)
        .background(.quaternary.opacity(0.25))
        .overlay(alignment: .top) {
            Rectangle().fill(Color.primary.opacity(0.08)).frame(height: 0.5)
        }
    }

    private var captureFilterChipTitle: String {
        let f = filterModel.captureFilter
        var tags: [String] = []
        if f.hideApple { tags.append("无 Apple") }
        if f.onlyHTTPHTTPS { tags.append("仅 HTTP/HTTPS") }
        if f.hideUDP { tags.append("无 UDP") }
        if f.hasActiveKeywordRule {
            let kw = f.filterKeyword.trimmingCharacters(in: .whitespacesAndNewlines)
            let short = kw.count > 14 ? String(kw.prefix(14)) + "…" : kw
            tags.append("\(f.filterMode.title): \(short)")
        }
        return tags.joined(separator: " · ")
    }

    private func countText(_ label: String, _ value: Int, _ tint: Color) -> some View {
        HStack(spacing: 4) {
            Circle().fill(tint).frame(width: 5, height: 5)
            Text(label).foregroundStyle(.secondary)
            Text("\(value)").foregroundStyle(.primary)
        }
    }
}

private struct RequestsScopeMenuLeaf: View {
    @ObservedObject var model: RequestsScopeModel

    var body: some View {
        Picker("", selection: $model.scope) {
            ForEach(RequestsScope.allCases, id: \.self) { scope in
                Text(scope.rawValue).tag(scope)
            }
        }
        .pickerStyle(.menu)
        .labelsHidden()
        .fixedSize()
    }
}

private struct RequestsScopeSegmentedControl: NSViewRepresentable {
    let model: RequestsScopeModel

    func makeCoordinator() -> Coordinator {
        Coordinator(model: model)
    }

    func makeNSView(context: Context) -> NSSegmentedControl {
        let labels = RequestsScope.allCases.map(\.rawValue)
        let control = NSSegmentedControl(
            labels: labels,
            trackingMode: .selectOne,
            target: context.coordinator,
            action: #selector(Coordinator.changed(_:))
        )
        control.segmentStyle = .automatic
        control.selectedSegment = RequestsScope.allCases.firstIndex(of: model.scope) ?? 0
        control.setContentHuggingPriority(.required, for: .horizontal)
        control.setContentCompressionResistancePriority(.required, for: .horizontal)
        context.coordinator.bind(control: control, model: model)
        return control
    }

    func updateNSView(_ nsView: NSSegmentedControl, context: Context) {
        context.coordinator.bind(control: nsView, model: model)
    }

    @MainActor
    final class Coordinator: NSObject {
        var model: RequestsScopeModel
        private weak var control: NSSegmentedControl?
        private var cancellable: AnyCancellable?

        init(model: RequestsScopeModel) {
            self.model = model
        }

        func bind(control: NSSegmentedControl, model: RequestsScopeModel) {
            let modelChanged = (self.model !== model)
            let controlChanged = (self.control !== control)
            self.control = control
            guard modelChanged || controlChanged || cancellable == nil else { return }
            self.model = model
            cancellable = model.$scope
                .receive(on: DispatchQueue.main)
                .sink { [weak control] scope in
                    guard let control else { return }
                    let idx = RequestsScope.allCases.firstIndex(of: scope) ?? 0
                    if control.selectedSegment != idx {
                        control.selectedSegment = idx
                    }
                }
        }

        @objc func changed(_ sender: NSSegmentedControl) {
            let idx = sender.selectedSegment
            guard idx >= 0, idx < RequestsScope.allCases.count else { return }
            let next = RequestsScope.allCases[idx]
            guard model.scope != next else { return }
            // 推迟到下一轮 RunLoop 再更新表格，让 NSSegmentedControl 的液态玻璃滑块动画先顺利起步。
            DispatchQueue.main.async { [weak model] in
                guard let model, model.scope != next else { return }
                model.scope = next
            }
        }
    }
}

private struct RequestsScopeCounts: Equatable {
    let active: Int
    let completed: Int
    let inspectable: Int
    let blocked: Int
    let failed: Int
    let all: Int

    static let empty = RequestsScopeCounts(active: 0, completed: 0, inspectable: 0, blocked: 0, failed: 0, all: 0)
}

private struct RequestsScopeBuckets {
    let active: [RequestRow]
    let completed: [RequestRow]
    let blocked: [RequestRow]
    let failed: [RequestRow]
    let all: [RequestRow]
    let counts: RequestsScopeCounts

    static let empty = RequestsScopeBuckets(
        active: [], completed: [], blocked: [], failed: [], all: [], counts: .empty
    )

    func rows(for scope: RequestsScope) -> [RequestRow] {
        switch scope {
        case .active: return active
        case .completed: return completed
        case .blocked: return blocked
        case .failed: return failed
        case .all: return all
        }
    }
}

private struct RequestsTableContainer: View {
    @ObservedObject var scopeModel: RequestsScopeModel
    let selection: RequestsSelectionModel
    @ObservedObject var filterModel: RequestsFilterModel
    let statusModel: RequestsStatusBarModel
    let search: String

    @ObservedObject private var store = RequestsStore.shared
    @State private var buckets = RequestsScopeBuckets.empty
    @State private var loadTask: Task<Void, Never>?
    @State private var prefetchTask: Task<Void, Never>?
    @State private var sortOrder: [KeyPathComparator<RequestRow>] = RequestSortStorage.load()
    @State private var selfLANIPs: Set<String> = RequestDeviceResolver.currentSelfLANIPs()
    @State private var startedLANDiscovery = false

    private var scope: RequestsScope { scopeModel.scope }
    private var onlyInspectableHTTP: Bool { filterModel.onlyInspectableHTTP }

    var body: some View {
        let currentScope = scope
        let rows = buckets.rows(for: currentScope)
        RequestsNativeTableView(
            buckets: buckets,
            scope: currentScope,
            sortOrder: sortOrder,
            selfLANIPs: selfLANIPs,
            onSortChange: { nextOrder in
                sortOrder = nextOrder
                RequestSortStorage.save(nextOrder)
                rebuildBuckets()
            },
            onSelectRow: { row in
                selection.selectedRow = row
            },
            actionEnvironment: environment
        )
        .overlay {
            if rows.isEmpty {
                emptyState
            }
        }
        .onAppear {
            selfLANIPs = RequestDeviceResolver.currentSelfLANIPs()
            if MergedTunnel.shared.localProxyConfig.allowLAN && !startedLANDiscovery {
                LANProxyDeviceDiscovery.shared.start()
                startedLANDiscovery = true
            }
            rebuildBuckets()
            loadTask = Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(180))
                guard !Task.isCancelled else { return }
                store.addObserver()
                store.addMITMObserver()
                AppAttributionStore.shared.addObserver()
            }
        }
        .onDisappear {
            loadTask?.cancel()
            loadTask = nil
            prefetchTask?.cancel()
            prefetchTask = nil
            if startedLANDiscovery {
                LANProxyDeviceDiscovery.shared.stop()
                startedLANDiscovery = false
            }
            store.removeMITMObserver()
            store.removeObserver()
            AppAttributionStore.shared.removeObserver()
        }
        .onChange(of: store.revision) { _, _ in
            rebuildBuckets()
            FaviconStore.shared.prefetch(Array(buckets.rows(for: scope).prefix(60).map(\.host)))
        }
        .onChange(of: search) { _, _ in
            rebuildBuckets()
        }
        .onChange(of: filterModel.onlyInspectableHTTP) { _, _ in
            rebuildBuckets()
        }
        .onChange(of: filterModel.selectedDeviceID) { _, _ in
            rebuildBuckets()
        }
        .onChange(of: filterModel.selectedAppName) { _, _ in
            rebuildBuckets()
        }
        .onChange(of: filterModel.appliedExpression) { _, _ in
            rebuildBuckets()
        }
        .onChange(of: filterModel.captureFilter) { _, _ in
            rebuildBuckets()
        }
        .onReceive(AppAttributionStore.shared.$ports.map { !$0.isEmpty }.removeDuplicates()) { _ in
            rebuildBuckets()
        }
        .onReceive(LANProxyDeviceDiscovery.shared.$infoByIP) { _ in
            rebuildBuckets()
        }
        .onReceive(GatewayDeviceIconStore.shared.$icons) { _ in
            rebuildBuckets()
        }
        .onReceive(HelperGatewayStore.shared.$gatewayStatus.removeDuplicates()) { _ in
            selfLANIPs = RequestDeviceResolver.currentSelfLANIPs()
            rebuildBuckets()
        }
        // 切 Tab 后延后 250ms 再触发后台预取，避免在 200ms 液态玻璃滑动动画期间密集回主线程刷新图标。
        .onChange(of: scopeModel.scope) { _, newScope in
            syncStatusModel()
            prefetchTask?.cancel()
            prefetchTask = Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(250))
                guard !Task.isCancelled else { return }
                FaviconStore.shared.prefetch(Array(buckets.rows(for: newScope).prefix(60).map(\.host)))
            }
        }
    }

    private nonisolated static let detailDecoder = JSONDecoder()

    private var environment: RequestActionEnvironment {
        let selectionModel = selection
        return RequestActionEnvironment(
            close: { relayID in
                MergedTunnel.closeConnection(relayID: relayID) { _ in store.refresh() }
            },
            addRule: { host, exit in
                selectionModel.ruleDraft = Self.makeRuleDraft(host: host, exit: exit)
            },
            addSrcIPRule: { ip, exit in
                selectionModel.ruleDraft = Self.makeSrcIPRuleDraft(ip: ip, exit: exit)
            },
            enableMITM: { host in
                MITMSettings.addHostname(host)
                MergedTunnel.shared.syncSharedConfig()
                MergedVPN.shared.applyConfigLive()
            },
            copyText: { text in
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
            },
            openInSafari: { url in
                NSWorkspace.shared.open(url)
            },
            copyResponseBody: { txID in
                MergedTunnel.fetchMITMTransactionDetail(id: txID) { data in
                    guard let data else { return }
                    Task.detached(priority: .userInitiated) {
                        guard let detail = try? Self.detailDecoder.decode(MITMTransactionDetailPayload.self, from: data),
                              let raw = detail.responseBodyData, !raw.isEmpty else { return }
                        let formatted = HTTPBodyDecoder.format(
                            raw,
                            contentType: detail.responseContentType ?? detail.contentType,
                            transferEncoding: detail.responseChunked == true ? "chunked" : nil,
                            contentEncoding: detail.responseContentEncoding,
                            isChunkedHint: detail.responseChunked == true
                        )
                        if case .image = formatted.kind { return }
                        guard let text = formatted.formattedText ?? formatted.rawText,
                              !text.isEmpty else { return }
                        await MainActor.run {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(text, forType: .string)
                        }
                    }
                }
            },
            copyAsCURL: { txID in
                MergedTunnel.fetchMITMTransactionDetail(id: txID) { data in
                    guard let data else { return }
                    Task.detached(priority: .userInitiated) {
                        guard let detail = try? Self.detailDecoder.decode(MITMTransactionDetailPayload.self, from: data) else { return }
                        let curl = HTTPBodyDecoder.buildCURL(
                            method: detail.method,
                            url: detail.fullURL,
                            headers: (detail.requestHeaders ?? []).map { ($0.name, $0.value) },
                            body: detail.requestBodyData,
                            transferEncoding: detail.requestChunked == true ? "chunked" : nil,
                            contentEncoding: detail.requestContentEncoding
                        )
                        await MainActor.run {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(curl, forType: .string)
                        }
                    }
                }
            },
            replayRequest: { txID, autoSend in
                MergedTunnel.fetchMITMTransactionDetail(id: txID) { data in
                    guard let data else { return }
                    Task.detached(priority: .userInitiated) {
                        guard let detail = try? Self.detailDecoder.decode(MITMTransactionDetailPayload.self, from: data) else { return }
                        var bodyStr: String? = nil
                        var rawBinary: Data? = nil
                        if let raw = detail.requestBodyData, !raw.isEmpty {
                            let dec = HTTPBodyDecoder.decodePayload(
                                raw,
                                transferEncoding: detail.requestChunked == true ? "chunked" : nil,
                                contentEncoding: detail.requestContentEncoding,
                                isChunkedHint: detail.requestChunked == true
                            )
                            if let utf8 = String(data: dec.data, encoding: .utf8) {
                                bodyStr = utf8
                            } else {
                                rawBinary = dec.data
                            }
                        }
                        let headers = detail.requestHeaders ?? []
                        let hasRedacted = !(detail.redactedNames ?? []).isEmpty
                            || headers.contains { $0.value == "***" }
                        let draft = ReplayRequestDraft(
                            method: detail.method,
                            url: detail.fullURL,
                            headers: headers,
                            body: bodyStr,
                            rawBinaryBody: rawBinary,
                            hasRedactedHeaders: hasRedacted,
                            isBodyTruncated: detail.requestBodyTruncated ?? false,
                            autoSend: autoSend
                        )
                        await MainActor.run {
                            selectionModel.composerDraft = draft
                        }
                    }
                }
            }
        )
    }

    static func makeRuleDraft(host: String, exit: String) -> RuleDraft {
        var draft = RuleDraft()
        if PublicDNS.isIPv4(host) {
            draft.type = "IP-CIDR"
            draft.value = "\(host)/32"
        } else {
            draft.type = "DOMAIN-SUFFIX"
            draft.value = host
        }
        draft.policy = exit.isEmpty ? "DIRECT" : exit
        return draft
    }

    static func makeSrcIPRuleDraft(ip: String, exit: String) -> RuleDraft {
        var draft = RuleDraft()
        draft.type = "SRC-IP-CIDR"
        draft.value = "\(ip)/32"
        draft.policy = exit.isEmpty ? "DIRECT" : exit
        return draft
    }

    static func insertRule(_ draft: RuleDraft) {
        let line = draft.asRuleLine()
        let profile = ProfileStore.shared
        var rules = profile.profile.rules
        guard !rules.contains(line) else { return }
        rules.insert(line, at: 0)
        profile.setRules(rules)
        MergedVPN.shared.applyConfigLive()
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            Spacer()
            Image(systemName: "list.bullet.rectangle")
                .font(.system(size: 28))
                .foregroundStyle(.tertiary)
            if filterModel.hasAnyActiveFilter || (filterModel.captureFilter.hideCrashReporters && buckets.counts.all > 0) {
                Text("当前筛选或过滤条件下没有匹配的请求")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                if scope != .all && !buckets.all.isEmpty {
                    Text("其他状态中共找到 \(buckets.all.count) 条符合条件的请求")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
                HStack(spacing: 8) {
                    if scope != .all && !buckets.all.isEmpty {
                        Button("查看全部 (\(buckets.all.count))") {
                            scopeModel.scope = .all
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    Button("清除筛选与过滤") {
                        filterModel.clearAllFilters()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.top, 4)
            } else if onlyInspectableHTTP && scope != .all && !buckets.all.isEmpty {
                Text("当前「\(scope.rawValue)」中没有 HTTP / MITM 请求")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Text("其他状态中共找到 \(buckets.all.count) 条可解析的 HTTP / MITM 请求")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                HStack(spacing: 8) {
                    Button("查看全部 (\(buckets.all.count))") {
                        scopeModel.scope = .all
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    Button("关闭筛选") {
                        filterModel.onlyInspectableHTTP = false
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.top, 4)
            } else {
                Text(search.isEmpty ? (onlyInspectableHTTP ? "暂无 HTTP / MITM 请求" : emptyTitle) : "没有匹配的请求")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                Text(onlyInspectableHTTP ? "开启 MITM 或发起 HTTP 请求后，可解析的明文事务将显示在此" : "连接建立时由隧道核心记录，随隧道运行累计")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var emptyTitle: String {
        switch scope {
        case .active: return "当前没有活跃的连接"
        case .completed: return "暂无完成的连接"
        case .blocked: return "没有被拦截的连接"
        case .failed: return "没有失败的连接"
        case .all: return "暂无请求"
        }
    }

    private func rebuildBuckets() {
        let captureFilter = filterModel.captureFilter
        let rawSource = store.rows + store.mitmRows
        let source = captureFilter.hideFlameSelf
            ? rawSource.filter { !RequestDeviceResolver.isClientOwnedRow($0) }
            : rawSource
        let helperAvailable = AppAttributionStore.shared.isAvailable
        var activeCount = 0
        var inspectableCount = 0
        var blockedCount = 0
        var failedCount = 0
        var externalIPs = Set<String>()
        var appNames = Set<String>()
        for row in source {
            if row.hasHTTPDetail { inspectableCount += 1 }
            switch row.state {
            case .active: activeCount += 1
            case .rejected, .blocked: blockedCount += 1
            case .failed: failedCount += 1
            case .completed: break
            }
            let devID = RequestDeviceResolver.deviceID(for: row, selfLANIPs: selfLANIPs)
            if devID != RequestDeviceResolver.selfID {
                externalIPs.insert(devID)
            }
            if let appName = RequestDeviceResolver.appDisplayName(for: row) {
                appNames.insert(appName)
            }
        }
        if !externalIPs.isEmpty {
            if !startedLANDiscovery {
                LANProxyDeviceDiscovery.shared.start()
                startedLANDiscovery = true
            }
            for ip in externalIPs {
                LANProxyDeviceDiscovery.shared.probeIfNeeded(ip: ip)
            }
        }
        if let selectedID = filterModel.selectedDeviceID, selectedID != RequestDeviceResolver.selfID {
            externalIPs.insert(selectedID)
        }
        if let selectedApp = filterModel.selectedAppName {
            appNames.insert(selectedApp)
        }

        let sortedExternalDevices: [RequestDeviceOption] = externalIPs
            .sorted { lhs, rhs in
                let lk = RequestDeviceResolver.ipv4SortKey(lhs)
                let rk = RequestDeviceResolver.ipv4SortKey(rhs)
                if lk != rk { return lk < rk }
                return lhs < rhs
            }
            .map { ip in
                let resolved = GatewayPane.resolveExternalDeviceDisplay(forIP: ip)
                return RequestDeviceOption(id: ip, name: resolved.name, symbol: resolved.symbol, isLocal: false)
            }
        let deviceOptions = [RequestDeviceResolver.selfOption] + sortedExternalDevices
        let sortedApps = appNames.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
        filterModel.updateOptions(
            devices: deviceOptions,
            apps: sortedApps,
            helperAvailable: helperAvailable
        )

        let totalCount = source.count
        let counts = RequestsScopeCounts(
            active: activeCount,
            completed: max(0, totalCount - activeCount - blockedCount - failedCount),
            inspectable: inspectableCount,
            blocked: blockedCount,
            failed: failedCount,
            all: totalCount
        )

        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        let selectedDeviceID = filterModel.selectedDeviceID
        let selectedAppName = filterModel.selectedAppName
        let deviceNameByID: [String: String] = Dictionary(uniqueKeysWithValues: deviceOptions.map { ($0.id, $0.name.lowercased()) })

        let matched = source.filter { row in
            if !captureFilter.matchesDisplayRow(row) { return false }
            if onlyInspectableHTTP && !row.hasHTTPDetail { return false }
            let rowDevID = RequestDeviceResolver.deviceID(for: row, selfLANIPs: selfLANIPs)
            if let selectedDeviceID, rowDevID != selectedDeviceID { return false }
            let rowApp = RequestDeviceResolver.appDisplayName(for: row)
            if let selectedAppName, rowApp != selectedAppName { return false }
            if let expression = filterModel.appliedExpression {
                var probe = CaptureFilterProbe()
                probe.url = row.fullURL ?? row.target
                probe.host = row.host
                if let question = probe.url.firstIndex(of: "?") {
                    probe.query = String(probe.url[probe.url.index(after: question)...])
                }
                probe.method = row.method ?? ""
                if let schemeEnd = probe.url.range(of: "://") {
                    probe.scheme = String(probe.url[probe.url.startIndex..<schemeEnd.lowerBound])
                }
                probe.status = row.statusCode
                probe.durationMs = row.ended ? Int((row.duration * 1000).rounded()) : nil
                probe.requestBodySize = Int(clamping: row.bytesOut)
                probe.responseBodySize = Int(clamping: row.bytesIn)
                probe.processName = row.processName ?? rowApp
                if !expression.matches(probe: probe) { return false }
            }
            if !q.isEmpty {
                if row.searchBlob.contains(q) { return true }
                if let devName = deviceNameByID[rowDevID], devName.contains(q) { return true }
                if rowDevID != RequestDeviceResolver.selfID && rowDevID.lowercased().contains(q) { return true }
                if let rowApp, rowApp.lowercased().contains(q) { return true }
                return false
            }
            return true
        }

        let sortedAll = Self.sortRows(matched, by: sortOrder)
        var activeRows: [RequestRow] = []
        var completedRows: [RequestRow] = []
        var blockedRows: [RequestRow] = []
        var failedRows: [RequestRow] = []
        activeRows.reserveCapacity(activeCount)
        completedRows.reserveCapacity(max(0, totalCount - activeCount - blockedCount - failedCount))
        blockedRows.reserveCapacity(blockedCount)
        failedRows.reserveCapacity(failedCount)
        for row in sortedAll {
            switch row.state {
            case .active: activeRows.append(row)
            case .completed: completedRows.append(row)
            case .rejected, .blocked: blockedRows.append(row)
            case .failed: failedRows.append(row)
            }
        }

        buckets = RequestsScopeBuckets(
            active: activeRows,
            completed: completedRows,
            blocked: blockedRows,
            failed: failedRows,
            all: sortedAll,
            counts: counts
        )
        syncStatusModel()
        if let current = selection.selectedRow,
           let refreshed = source.first(where: { $0.id == current.id }),
           refreshed != current {
            selection.selectedRow = refreshed
        }
    }

    private func syncStatusModel() {
        let currentRows = buckets.rows(for: scope)
        let hasInspectable = currentRows.contains(where: \.hasHTTPDetail)
        statusModel.update(
            counts: buckets.counts,
            visibleCount: currentRows.count,
            hasInspectableInCurrentScope: hasInspectable,
            isSearchActive: !search.trimmingCharacters(in: .whitespaces).isEmpty
        )
    }

    /// 手写强类型比较闭包替代动态 KeyPathComparator，大幅降低每秒全量排序开销。
    private static func sortRows(_ rows: [RequestRow], by comparators: [KeyPathComparator<RequestRow>]) -> [RequestRow] {
        guard let first = comparators.first else { return rows }
        let asc = (first.order == .forward)
        switch first.keyPath {
        case \RequestRow.target:
            return rows.sorted { asc ? ($0.target < $1.target) : ($0.target > $1.target) }
        case \RequestRow.port:
            return rows.sorted { asc ? ($0.port < $1.port) : ($0.port > $1.port) }
        case \RequestRow.remoteText:
            return rows.sorted { asc ? ($0.remoteText < $1.remoteText) : ($0.remoteText > $1.remoteText) }
        case \RequestRow.countryText:
            return rows.sorted { asc ? ($0.countryText < $1.countryText) : ($0.countryText > $1.countryText) }
        case \RequestRow.protoText:
            return rows.sorted { asc ? ($0.protoText < $1.protoText) : ($0.protoText > $1.protoText) }
        case \RequestRow.policyText:
            return rows.sorted { asc ? ($0.policyText < $1.policyText) : ($0.policyText > $1.policyText) }
        case \RequestRow.downloadRate:
            return rows.sorted { asc ? ($0.downloadRate < $1.downloadRate) : ($0.downloadRate > $1.downloadRate) }
        case \RequestRow.uploadRate:
            return rows.sorted { asc ? ($0.uploadRate < $1.uploadRate) : ($0.uploadRate > $1.uploadRate) }
        case \RequestRow.bytesIn:
            return rows.sorted { asc ? ($0.bytesIn < $1.bytesIn) : ($0.bytesIn > $1.bytesIn) }
        case \RequestRow.bytesOut:
            return rows.sorted { asc ? ($0.bytesOut < $1.bytesOut) : ($0.bytesOut > $1.bytesOut) }
        case \RequestRow.state:
            return rows.sorted { asc ? ($0.state < $1.state) : ($0.state > $1.state) }
        case \RequestRow.duration:
            return rows.sorted { asc ? ($0.duration < $1.duration) : ($0.duration > $1.duration) }
        case \RequestRow.endedAt:
            return rows.sorted { asc ? ($0.endedAt < $1.endedAt) : ($0.endedAt > $1.endedAt) }
        default:
            return rows.sorted { asc ? ($0.startedAt < $1.startedAt) : ($0.startedAt > $1.startedAt) }
        }
    }
}

// MARK: - 原生 AppKit 5-Tab NSTableView（与活动监视器一致：预建 5 张表，切 Tab 仅切显隐，零 AutoLayout 单元格）

private struct RequestsNativeTableView: NSViewRepresentable {
    let buckets: RequestsScopeBuckets
    let scope: RequestsScope
    let sortOrder: [KeyPathComparator<RequestRow>]
    let selfLANIPs: Set<String>
    let onSortChange: ([KeyPathComparator<RequestRow>]) -> Void
    let onSelectRow: (RequestRow?) -> Void
    let actionEnvironment: RequestActionEnvironment

    func makeCoordinator() -> Coordinator {
        Coordinator(selfLANIPs: selfLANIPs, onSortChange: onSortChange, onSelectRow: onSelectRow, actionEnvironment: actionEnvironment)
    }

    func makeNSView(context: Context) -> NSView {
        let container = NSView()
        let coordinator = context.coordinator
        coordinator.container = container

        for tabScope in RequestsScope.allCases {
            let scrollView = NSScrollView()
            scrollView.hasVerticalScroller = true
            scrollView.hasHorizontalScroller = true
            scrollView.autohidesScrollers = true
            scrollView.borderType = .noBorder
            scrollView.drawsBackground = false
            scrollView.autoresizingMask = [.width, .height]
            scrollView.frame = container.bounds
            scrollView.isHidden = (tabScope != scope)

            let tableView = NSTableView()
            tableView.style = .fullWidth
            tableView.usesAlternatingRowBackgroundColors = true
            tableView.rowHeight = 26
            tableView.intercellSpacing = NSSize(width: 8, height: 0)
            tableView.allowsColumnReordering = true
            tableView.allowsColumnResizing = true
            tableView.allowsMultipleSelection = true
            tableView.allowsEmptySelection = true
            tableView.columnAutoresizingStyle = .noColumnAutoresizing
            tableView.headerView = NSTableHeaderView()

            for spec in Coordinator.columnSpecs {
                let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(spec.id))
                col.title = spec.title
                col.minWidth = spec.minWidth
                col.width = spec.idealWidth
                col.isHidden = spec.defaultHidden
                col.resizingMask = [.userResizingMask]
                if let sortKey = spec.sortKey {
                    col.sortDescriptorPrototype = NSSortDescriptor(key: sortKey, ascending: true)
                }
                tableView.addTableColumn(col)
            }

            // 仅主 Tab 持久化列布局，切 Tab 时同步其余表的列宽/显隐，避免 5 份 autosave 互相覆盖。
            if tabScope == .active {
                tableView.autosaveName = "flame.requests.nativeTable.v2"
                tableView.autosaveTableColumns = true
            }

            let tabData = Coordinator.TabState(scope: tabScope, scrollView: scrollView, tableView: tableView)
            tableView.dataSource = coordinator
            tableView.delegate = coordinator

            let rowMenu = NSMenu()
            rowMenu.delegate = coordinator
            tableView.menu = rowMenu
            tabData.rowMenu = rowMenu

            let headerMenu = NSMenu()
            headerMenu.delegate = coordinator
            tableView.headerView?.menu = headerMenu
            tabData.headerMenu = headerMenu

            coordinator.tabs[tabScope] = tabData
            coordinator.tableToScope[ObjectIdentifier(tableView)] = tabScope

            scrollView.documentView = tableView
            container.addSubview(scrollView)
        }

        coordinator.syncColumnsFromPrimary()
        coordinator.applyInitialSortDescriptor(from: sortOrder)
        coordinator.applyAppColumnVisibility(available: AppAttributionStore.shared.isAvailable)
        coordinator.startObserving()
        coordinator.apply(buckets: buckets, scope: scope)
        return container
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        let coordinator = context.coordinator
        coordinator.selfLANIPs = selfLANIPs
        coordinator.onSortChange = onSortChange
        coordinator.onSelectRow = onSelectRow
        coordinator.actionEnvironment = actionEnvironment
        coordinator.apply(buckets: buckets, scope: scope)
    }

    @MainActor
    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate, NSMenuDelegate {
        struct ColumnSpec {
            let id: String
            let title: String
            let minWidth: CGFloat
            let idealWidth: CGFloat
            let sortKey: String?
            let defaultHidden: Bool

            init(id: String, title: String, minWidth: CGFloat, idealWidth: CGFloat, sortKey: String?, defaultHidden: Bool = false) {
                self.id = id
                self.title = title
                self.minWidth = minWidth
                self.idealWidth = idealWidth
                self.sortKey = sortKey
                self.defaultHidden = defaultHidden
            }
        }

        final class TabState {
            let scope: RequestsScope
            let scrollView: NSScrollView
            let tableView: NSTableView
            weak var rowMenu: NSMenu?
            weak var headerMenu: NSMenu?
            var rows: [RequestRow] = []
            var hasInitialLoad = false
            var needsRefresh = false

            init(scope: RequestsScope, scrollView: NSScrollView, tableView: NSTableView) {
                self.scope = scope
                self.scrollView = scrollView
                self.tableView = tableView
            }
        }

        static let columnSpecs: [ColumnSpec] = [
            .init(id: RequestsColumn.index.rawValue, title: "#", minWidth: 34, idealWidth: 42, sortKey: nil),
            .init(id: RequestsColumn.target.rawValue, title: "目标", minWidth: 160, idealWidth: 240, sortKey: "target"),
            .init(id: "app", title: "应用程序", minWidth: 80, idealWidth: 98, sortKey: nil),
            .init(id: RequestsColumn.method.rawValue, title: "方法", minWidth: 48, idealWidth: 58, sortKey: "method"),
            .init(id: RequestsColumn.state.rawValue, title: "状态", minWidth: 58, idealWidth: 74, sortKey: "state"),
            .init(id: RequestsColumn.proto.rawValue, title: "协议", minWidth: 56, idealWidth: 72, sortKey: "proto"),
            .init(id: RequestsColumn.policy.rawValue, title: "策略", minWidth: 72, idealWidth: 98, sortKey: "policy"),
            .init(id: RequestsColumn.startedAt.rawValue, title: "开始时间", minWidth: 64, idealWidth: 74, sortKey: "startedAt"),
            .init(id: RequestsColumn.duration.rawValue, title: "耗时", minWidth: 48, idealWidth: 58, sortKey: "duration"),
            .init(id: RequestsColumn.bytesOut.rawValue, title: "已上传", minWidth: 56, idealWidth: 68, sortKey: "bytesOut", defaultHidden: true),
            .init(id: RequestsColumn.bytesIn.rawValue, title: "已下载", minWidth: 56, idealWidth: 68, sortKey: "bytesIn"),
            .init(id: RequestsColumn.ssl.rawValue, title: "SSL", minWidth: 48, idealWidth: 60, sortKey: "ssl"),
            .init(id: RequestsColumn.edited.rawValue, title: "已改写", minWidth: 48, idealWidth: 56, sortKey: "edited"),
            .init(id: RequestsColumn.tools.rawValue, title: "工具", minWidth: 72, idealWidth: 96, sortKey: "tools"),
            .init(id: RequestsColumn.comment.rawValue, title: "备注", minWidth: 96, idealWidth: 140, sortKey: "comment"),
            .init(id: RequestsColumn.port.rawValue, title: "端口", minWidth: 44, idealWidth: 52, sortKey: "port", defaultHidden: true),
            .init(id: "device", title: "来源设备", minWidth: 84, idealWidth: 104, sortKey: nil, defaultHidden: true),
            .init(id: RequestsColumn.downloadRate.rawValue, title: "下载速率", minWidth: 62, idealWidth: 80, sortKey: "downloadRate", defaultHidden: true),
            .init(id: RequestsColumn.uploadRate.rawValue, title: "上传速率", minWidth: 62, idealWidth: 80, sortKey: "uploadRate", defaultHidden: true),
            .init(id: RequestsColumn.remote.rawValue, title: "对端", minWidth: 100, idealWidth: 140, sortKey: "remote", defaultHidden: true),
            .init(id: RequestsColumn.country.rawValue, title: "国家/地区", minWidth: 80, idealWidth: 104, sortKey: "country", defaultHidden: true),
            .init(id: RequestsColumn.endedAt.rawValue, title: "完成时间", minWidth: 64, idealWidth: 74, sortKey: "endedAt", defaultHidden: true),
        ]

        private static let appColumnExplicitKey = "flame.requests.appColumnExplicit"

        weak var container: NSView?
        var tabs: [RequestsScope: TabState] = [:]
        var tableToScope: [ObjectIdentifier: RequestsScope] = [:]

        var selfLANIPs: Set<String>
        var onSortChange: ([KeyPathComparator<RequestRow>]) -> Void
        var onSelectRow: (RequestRow?) -> Void
        var actionEnvironment: RequestActionEnvironment

        private var latestBuckets: RequestsScopeBuckets = .empty
        private var currentScope: RequestsScope = .active
        private var suppressSortCallback = false
        private var suppressSelectionCallback = false
        private var cancellables = Set<AnyCancellable>()
        private var pendingMenuRow: RequestRow?
        private var deferredRefreshTask: Task<Void, Never>?
        private var prewarmTask: Task<Void, Never>?
        private var isTransitioningTab = false

        init(
            selfLANIPs: Set<String>,
            onSortChange: @escaping ([KeyPathComparator<RequestRow>]) -> Void,
            onSelectRow: @escaping (RequestRow?) -> Void,
            actionEnvironment: RequestActionEnvironment
        ) {
            self.selfLANIPs = selfLANIPs
            self.onSortChange = onSortChange
            self.onSelectRow = onSelectRow
            self.actionEnvironment = actionEnvironment
        }

        deinit {
            deferredRefreshTask?.cancel()
            prewarmTask?.cancel()
        }

        func startObserving() {
            FaviconStore.shared.updatedHost
                .sink { [weak self] updatedKey in
                    self?.refreshVisibleFavicons(matching: updatedKey)
                }
                .store(in: &cancellables)

            AppIconCache.updatedPath
                .sink { [weak self] _ in
                    self?.refreshVisibleAppCells()
                }
                .store(in: &cancellables)

            AppAttributionStore.shared.$ports
                .sink { [weak self] ports in
                    guard let self else { return }
                    let available = !ports.isEmpty || HelperGatewayStore.shared.gatewayRunning
                    self.applyAppColumnVisibility(available: available)
                    self.refreshVisibleAppCells()
                    self.refreshVisibleDeviceCells()
                }
                .store(in: &cancellables)

            HelperGatewayStore.shared.$deviceByIP
                .sink { [weak self] _ in
                    guard let self else { return }
                    let available = AppAttributionStore.shared.isAvailable || HelperGatewayStore.shared.gatewayRunning
                    self.applyAppColumnVisibility(available: available)
                    self.refreshVisibleAppCells()
                    self.refreshVisibleDeviceCells()
                }
                .store(in: &cancellables)

            HelperGatewayStore.shared.$gatewayRunning
                .removeDuplicates()
                .sink { [weak self] gwRunning in
                    guard let self else { return }
                    let available = AppAttributionStore.shared.isAvailable || gwRunning
                    self.applyAppColumnVisibility(available: available)
                    self.refreshVisibleAppCells()
                    self.refreshVisibleDeviceCells()
                }
                .store(in: &cancellables)

            HelperGatewayStore.shared.$gatewayStatus
                .removeDuplicates()
                .sink { [weak self] _ in
                    self?.refreshVisibleAppCells()
                    self?.refreshVisibleDeviceCells()
                }
                .store(in: &cancellables)

            LANProxyDeviceDiscovery.shared.$infoByIP
                .sink { [weak self] _ in
                    self?.refreshVisibleDeviceCells()
                }
                .store(in: &cancellables)

            GatewayDeviceIconStore.shared.$icons
                .sink { [weak self] _ in
                    self?.refreshVisibleDeviceCells()
                }
                .store(in: &cancellables)
        }

        func apply(buckets: RequestsScopeBuckets, scope newScope: RequestsScope) {
            latestBuckets = buckets
            let scopeChanged = (newScope != currentScope)

            if scopeChanged {
                // 切 Tab：仅切换预建 NSScrollView 的显隐（< 0.1ms），动画期间零 reloadData！
                if let oldTab = tabs[currentScope] {
                    oldTab.scrollView.isHidden = true
                }
                currentScope = newScope
                if let newTab = tabs[newScope] {
                    newTab.scrollView.isHidden = false
                    newTab.needsRefresh = true
                }
                isTransitioningTab = true
                deferredRefreshTask?.cancel()
                deferredRefreshTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(for: .milliseconds(260))
                    guard !Task.isCancelled, let self else { return }
                    self.isTransitioningTab = false
                    if let activeTab = self.tabs[self.currentScope], activeTab.needsRefresh {
                        self.reloadTab(activeTab, with: self.latestBuckets.rows(for: self.currentScope))
                    }
                }
                return
            }

            // 处于 260ms 玻璃滑动窗口内时暂缓非关键刷新，避免抢占主线程。
            if isTransitioningTab {
                tabs[currentScope]?.needsRefresh = true
                return
            }

            // 标记非当前 Tab 为待刷新；仅刷新当前可见 Tab。
            for (s, tab) in tabs where s != currentScope {
                tab.needsRefresh = true
            }
            if let activeTab = tabs[currentScope] {
                reloadTab(activeTab, with: buckets.rows(for: currentScope))
            }

            // 首次拿到数据后，空闲时逐个预热其余 4 个 Tab，让第一次切到任意 Tab 也直接命中已建好的视图。
            if !buckets.all.isEmpty, prewarmTask == nil {
                let uninitialized = RequestsScope.allCases.filter { s in
                    s != currentScope && (tabs[s]?.hasInitialLoad == false)
                }
                if !uninitialized.isEmpty {
                    prewarmTask = Task { @MainActor [weak self] in
                        for s in uninitialized {
                            try? await Task.sleep(for: .milliseconds(120))
                            guard !Task.isCancelled, let self else { return }
                            if self.isTransitioningTab { continue }
                            if let tab = self.tabs[s], !tab.hasInitialLoad {
                                self.reloadTab(tab, with: self.latestBuckets.rows(for: s))
                            }
                        }
                    }
                }
            }
        }

        private func reloadTab(_ tab: TabState, with newRows: [RequestRow]) {
            tab.needsRefresh = false
            tab.hasInitialLoad = true
            let tableView = tab.tableView

            // 行数与行序 ID 未变时仅增量刷新变化行，零整表重建。
            if newRows.count == tab.rows.count {
                var sameOrder = true
                var changed = IndexSet()
                for i in 0..<newRows.count {
                    if newRows[i].id != tab.rows[i].id {
                        sameOrder = false
                        break
                    }
                    if newRows[i] != tab.rows[i] {
                        changed.insert(i)
                    }
                }
                if sameOrder {
                    if !changed.isEmpty {
                        tab.rows = newRows
                        let cols = IndexSet(integersIn: 0..<tableView.numberOfColumns)
                        tableView.reloadData(forRowIndexes: changed, columnIndexes: cols)
                    }
                    return
                }
            }

            let selectedIDs = Set(tableView.selectedRowIndexes.compactMap { idx in
                idx < tab.rows.count ? tab.rows[idx].id : nil
            })
            suppressSelectionCallback = true
            defer { suppressSelectionCallback = false }
            tab.rows = newRows
            tableView.reloadData()

            if !selectedIDs.isEmpty {
                var restored = IndexSet()
                for (i, r) in tab.rows.enumerated() where selectedIDs.contains(r.id) {
                    restored.insert(i)
                }
                if !restored.isEmpty {
                    tableView.selectRowIndexes(restored, byExtendingSelection: false)
                }
            }
        }

        func syncColumnsFromPrimary() {
            guard let primary = tabs[.active]?.tableView else { return }
            for (s, tab) in tabs where s != .active {
                let tv = tab.tableView
                for pCol in primary.tableColumns {
                    if let col = tv.tableColumn(withIdentifier: pCol.identifier) {
                        col.width = pCol.width
                        col.isHidden = pCol.isHidden
                    }
                }
            }
        }

        func applyInitialSortDescriptor(from comparators: [KeyPathComparator<RequestRow>]) {
            guard let first = comparators.first else { return }
            let key: String
            switch first.keyPath {
            case \RequestRow.target: key = "target"
            case \RequestRow.port: key = "port"
            case \RequestRow.remoteText: key = "remote"
            case \RequestRow.countryText: key = "country"
            case \RequestRow.protoText: key = "proto"
            case \RequestRow.policyText: key = "policy"
            case \RequestRow.downloadRate: key = "downloadRate"
            case \RequestRow.uploadRate: key = "uploadRate"
            case \RequestRow.bytesIn: key = "bytesIn"
            case \RequestRow.bytesOut: key = "bytesOut"
            case \RequestRow.state: key = "state"
            case \RequestRow.duration: key = "duration"
            case \RequestRow.startedAt: key = "startedAt"
            case \RequestRow.endedAt: key = "endedAt"
            case \RequestRow.methodText: key = "method"
            case \RequestRow.sslText: key = "ssl"
            case \RequestRow.editedText: key = "edited"
            case \RequestRow.toolsText: key = "tools"
            case \RequestRow.commentText: key = "comment"
            default: return
            }
            let desc = [NSSortDescriptor(key: key, ascending: first.order == .forward)]
            suppressSortCallback = true
            for tab in tabs.values {
                tab.tableView.sortDescriptors = desc
            }
            suppressSortCallback = false
        }

        func applyAppColumnVisibility(available: Bool) {
            let explicit = UserDefaults.standard.bool(forKey: Self.appColumnExplicitKey)
            for tab in tabs.values {
                guard let col = tab.tableView.tableColumn(withIdentifier: NSUserInterfaceItemIdentifier("app")) else {
                    continue
                }
                if !available {
                    if !col.isHidden { col.isHidden = true }
                } else if !explicit {
                    if col.isHidden { col.isHidden = false }
                }
            }
        }

        private func refreshVisibleFavicons(matching hostKey: String) {
            guard !isTransitioningTab, let tab = tabs[currentScope] else { return }
            let tableView = tab.tableView
            let colIdx = tableView.column(withIdentifier: NSUserInterfaceItemIdentifier(RequestsColumn.target.rawValue))
            guard colIdx >= 0 else { return }
            let visible = tableView.rows(in: tableView.visibleRect)
            guard visible.length > 0 else { return }
            for rowIdx in visible.location..<(visible.location + visible.length) {
                guard rowIdx < tab.rows.count, tab.rows[rowIdx].host.lowercased() == hostKey else { continue }
                if let cell = tableView.view(atColumn: colIdx, row: rowIdx, makeIfNecessary: false) as? RequestTargetCellView {
                    cell.updateIcon(host: tab.rows[rowIdx].host)
                }
            }
        }

        private func refreshVisibleAppCells() {
            guard !isTransitioningTab, let tab = tabs[currentScope] else { return }
            let tableView = tab.tableView
            let colIdx = tableView.column(withIdentifier: NSUserInterfaceItemIdentifier("app"))
            guard colIdx >= 0, !tableView.tableColumns[colIdx].isHidden else { return }
            let visible = tableView.rows(in: tableView.visibleRect)
            guard visible.length > 0 else { return }
            for rowIdx in visible.location..<(visible.location + visible.length) {
                guard rowIdx < tab.rows.count else { continue }
                if let cell = tableView.view(atColumn: colIdx, row: rowIdx, makeIfNecessary: false) as? RequestAppCellView {
                    cell.configure(row: tab.rows[rowIdx])
                }
            }
        }

        private func refreshVisibleDeviceCells() {
            guard !isTransitioningTab, let tab = tabs[currentScope] else { return }
            let tableView = tab.tableView
            let colIdx = tableView.column(withIdentifier: NSUserInterfaceItemIdentifier("device"))
            guard colIdx >= 0, !tableView.tableColumns[colIdx].isHidden else { return }
            let visible = tableView.rows(in: tableView.visibleRect)
            guard visible.length > 0 else { return }
            for rowIdx in visible.location..<(visible.location + visible.length) {
                guard rowIdx < tab.rows.count else { continue }
                if let cell = tableView.view(atColumn: colIdx, row: rowIdx, makeIfNecessary: false) as? RequestDeviceCellView {
                    cell.configure(row: tab.rows[rowIdx], selfLANIPs: selfLANIPs)
                }
            }
        }

        private func rowsFor(_ tableView: NSTableView) -> [RequestRow] {
            guard let s = tableToScope[ObjectIdentifier(tableView)], let tab = tabs[s] else { return [] }
            return tab.rows
        }

        // MARK: NSTableViewDataSource

        func numberOfRows(in tableView: NSTableView) -> Int {
            rowsFor(tableView).count
        }

        func tableView(_ tableView: NSTableView, sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]) {
            guard !suppressSortCallback, let first = tableView.sortDescriptors.first, let key = first.key else {
                return
            }
            suppressSortCallback = true
            for tab in tabs.values where tab.tableView !== tableView {
                tab.tableView.sortDescriptors = tableView.sortDescriptors
            }
            suppressSortCallback = false

            let order: SortOrder = first.ascending ? .forward : .reverse
            let comparator: KeyPathComparator<RequestRow>
            switch key {
            case "target": comparator = KeyPathComparator(\RequestRow.target, order: order)
            case "port": comparator = KeyPathComparator(\RequestRow.port, order: order)
            case "remote": comparator = KeyPathComparator(\RequestRow.remoteText, order: order)
            case "country": comparator = KeyPathComparator(\RequestRow.countryText, order: order)
            case "proto": comparator = KeyPathComparator(\RequestRow.protoText, order: order)
            case "policy": comparator = KeyPathComparator(\RequestRow.policyText, order: order)
            case "downloadRate": comparator = KeyPathComparator(\RequestRow.downloadRate, order: order)
            case "uploadRate": comparator = KeyPathComparator(\RequestRow.uploadRate, order: order)
            case "bytesIn": comparator = KeyPathComparator(\RequestRow.bytesIn, order: order)
            case "bytesOut": comparator = KeyPathComparator(\RequestRow.bytesOut, order: order)
            case "state": comparator = KeyPathComparator(\RequestRow.state, order: order)
            case "duration": comparator = KeyPathComparator(\RequestRow.duration, order: order)
            case "endedAt": comparator = KeyPathComparator(\RequestRow.endedAt, order: order)
            case "method": comparator = KeyPathComparator(\RequestRow.methodText, order: order)
            case "ssl": comparator = KeyPathComparator(\RequestRow.sslText, order: order)
            case "edited": comparator = KeyPathComparator(\RequestRow.editedText, order: order)
            case "tools": comparator = KeyPathComparator(\RequestRow.toolsText, order: order)
            case "comment": comparator = KeyPathComparator(\RequestRow.commentText, order: order)
            default: comparator = KeyPathComparator(\RequestRow.startedAt, order: order)
            }
            onSortChange([comparator])
        }

        // MARK: NSTableViewDelegate

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !suppressSelectionCallback,
                  let tv = notification.object as? NSTableView,
                  let s = tableToScope[ObjectIdentifier(tv)],
                  s == currentScope,
                  let tab = tabs[s] else { return }
            let idx = tv.selectedRow
            let nextRow: RequestRow? = (idx >= 0 && idx < tab.rows.count) ? tab.rows[idx] : nil
            DispatchQueue.main.async { [weak self] in
                self?.onSelectRow(nextRow)
            }
        }

        func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
            let tabRows = rowsFor(tableView)
            guard let colID = tableColumn?.identifier.rawValue, row < tabRows.count else { return nil }
            let item = tabRows[row]

            switch colID {
            case RequestsColumn.index.rawValue:
                let cell = textCell(tableView, id: "cell.numRight", font: Self.digit11, alignment: .right, lineBreak: .byClipping)
                cell.label.stringValue = String(row + 1)
                cell.label.textColor = .secondaryLabelColor
                return cell

            case RequestsColumn.target.rawValue:
                let id = NSUserInterfaceItemIdentifier("cell.target")
                let cell = (tableView.makeView(withIdentifier: id, owner: nil) as? RequestTargetCellView)
                    ?? RequestTargetCellView(identifier: id)
                cell.configure(host: item.host, target: item.target)
                return cell

            case "device":
                let id = NSUserInterfaceItemIdentifier("cell.device")
                let cell = (tableView.makeView(withIdentifier: id, owner: nil) as? RequestDeviceCellView)
                    ?? RequestDeviceCellView(identifier: id)
                cell.configure(row: item, selfLANIPs: selfLANIPs)
                return cell

            case "app":
                let id = NSUserInterfaceItemIdentifier("cell.app")
                let cell = (tableView.makeView(withIdentifier: id, owner: nil) as? RequestAppCellView)
                    ?? RequestAppCellView(identifier: id)
                cell.configure(row: item)
                return cell

            case RequestsColumn.state.rawValue:
                let id = NSUserInterfaceItemIdentifier("cell.state")
                let cell = (tableView.makeView(withIdentifier: id, owner: nil) as? RequestStatusCellView)
                    ?? RequestStatusCellView(identifier: id)
                cell.configure(state: item.state, statusCode: item.statusCode)
                return cell

            case RequestsColumn.port.rawValue:
                let cell = textCell(tableView, id: "cell.monoRight", font: Self.mono11, alignment: .right, lineBreak: .byClipping)
                cell.label.stringValue = String(item.port)
                cell.label.textColor = .labelColor
                return cell

            case RequestsColumn.remote.rawValue:
                let cell = textCell(tableView, id: "cell.monoLeft", font: Self.mono11, alignment: .left, lineBreak: .byTruncatingTail)
                cell.label.stringValue = item.remoteText
                cell.label.textColor = .labelColor
                return cell

            case RequestsColumn.proto.rawValue:
                let cell = textCell(tableView, id: "cell.monoLeft", font: Self.mono11, alignment: .left, lineBreak: .byTruncatingTail)
                cell.label.stringValue = item.protoText
                if item.isMITM {
                    cell.label.textColor = .systemPurple
                } else if item.hasHTTPDetail {
                    cell.label.textColor = .systemBlue
                } else {
                    cell.label.textColor = .labelColor
                }
                return cell

            case RequestsColumn.country.rawValue:
                let cell = textCell(tableView, id: "cell.textLeft", font: Self.sys11, alignment: .left, lineBreak: .byTruncatingTail)
                if let flag = item.flagText, !flag.isEmpty {
                    cell.label.stringValue = "\(flag) \(item.countryText)"
                } else {
                    cell.label.stringValue = item.countryText
                }
                cell.label.textColor = item.countryCode == nil ? .tertiaryLabelColor : .labelColor
                return cell

            case RequestsColumn.policy.rawValue:
                let cell = textCell(tableView, id: "cell.textLeft", font: Self.sys11, alignment: .left, lineBreak: .byTruncatingTail)
                cell.label.stringValue = item.policyText
                cell.label.textColor = .labelColor
                return cell

            case RequestsColumn.downloadRate.rawValue:
                let cell = textCell(tableView, id: "cell.numRight", font: Self.digit11, alignment: .right, lineBreak: .byClipping)
                cell.label.stringValue = item.downloadRateText
                cell.label.textColor = .labelColor
                return cell

            case RequestsColumn.uploadRate.rawValue:
                let cell = textCell(tableView, id: "cell.numRight", font: Self.digit11, alignment: .right, lineBreak: .byClipping)
                cell.label.stringValue = item.uploadRateText
                cell.label.textColor = .labelColor
                return cell

            case RequestsColumn.bytesIn.rawValue:
                let cell = textCell(tableView, id: "cell.numRight", font: Self.digit11, alignment: .right, lineBreak: .byClipping)
                cell.label.stringValue = item.bytesInText
                cell.label.textColor = .labelColor
                return cell

            case RequestsColumn.bytesOut.rawValue:
                let cell = textCell(tableView, id: "cell.numRight", font: Self.digit11, alignment: .right, lineBreak: .byClipping)
                cell.label.stringValue = item.bytesOutText
                cell.label.textColor = .labelColor
                return cell

            case RequestsColumn.duration.rawValue:
                let cell = textCell(tableView, id: "cell.numRight", font: Self.digit11, alignment: .right, lineBreak: .byClipping)
                cell.label.stringValue = item.durationText
                cell.label.textColor = .labelColor
                return cell

            case RequestsColumn.startedAt.rawValue:
                let cell = textCell(tableView, id: "cell.numRight", font: Self.digit11, alignment: .right, lineBreak: .byClipping)
                cell.label.stringValue = item.startedAtText
                cell.label.textColor = item.startedAt > 0 ? .labelColor : .tertiaryLabelColor
                return cell

            case RequestsColumn.endedAt.rawValue:
                let cell = textCell(tableView, id: "cell.numRight", font: Self.digit11, alignment: .right, lineBreak: .byClipping)
                cell.label.stringValue = item.endedAtText
                cell.label.textColor = item.endedAt > 0 ? .labelColor : .tertiaryLabelColor
                return cell

            case RequestsColumn.method.rawValue:
                let cell = textCell(tableView, id: "cell.monoLeft", font: Self.mono11, alignment: .left, lineBreak: .byClipping)
                let m = item.methodText
                cell.label.stringValue = m
                switch m {
                case "GET", "HEAD": cell.label.textColor = .systemBlue
                case "POST": cell.label.textColor = .systemGreen
                case "PUT", "PATCH": cell.label.textColor = .systemOrange
                case "DELETE": cell.label.textColor = .systemRed
                case "—": cell.label.textColor = .tertiaryLabelColor
                default: cell.label.textColor = .labelColor
                }
                return cell

            case RequestsColumn.ssl.rawValue:
                let cell = textCell(tableView, id: "cell.textLeft", font: Self.sys11, alignment: .left, lineBreak: .byClipping)
                let s = item.sslText
                cell.label.stringValue = s
                switch s {
                case "已解密": cell.label.textColor = .systemPurple
                case "TLS": cell.label.textColor = .systemGreen
                case "明文": cell.label.textColor = .secondaryLabelColor
                default: cell.label.textColor = .tertiaryLabelColor
                }
                return cell

            case RequestsColumn.edited.rawValue:
                let cell = textCell(tableView, id: "cell.textLeft", font: Self.sys11, alignment: .left, lineBreak: .byClipping)
                cell.label.stringValue = item.editedText
                cell.label.textColor = item.isEdited ? .systemOrange : .tertiaryLabelColor
                return cell

            case RequestsColumn.tools.rawValue:
                let cell = textCell(tableView, id: "cell.textLeft", font: Self.sys11, alignment: .left, lineBreak: .byTruncatingTail)
                let t = item.toolsText
                cell.label.stringValue = t
                if t == "—" {
                    cell.label.textColor = .tertiaryLabelColor
                } else if item.isMITM || item.isEdited {
                    cell.label.textColor = .systemPurple
                } else if item.state == .rejected || item.state == .blocked {
                    cell.label.textColor = .systemRed
                } else {
                    cell.label.textColor = .secondaryLabelColor
                }
                return cell

            case RequestsColumn.comment.rawValue:
                let cell = textCell(tableView, id: "cell.textLeft", font: Self.sys11, alignment: .left, lineBreak: .byTruncatingTail)
                let c = item.commentText
                cell.label.stringValue = c
                if let err = item.error, !err.isEmpty {
                    cell.label.textColor = .systemRed
                } else if c != "—" {
                    cell.label.textColor = .secondaryLabelColor
                } else {
                    cell.label.textColor = .tertiaryLabelColor
                }
                return cell

            default:
                return nil
            }
        }

        private static let mono11 = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        private static let sys11 = NSFont.systemFont(ofSize: 11, weight: .regular)
        private static let digit11 = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .regular)

        private func textCell(
            _ tableView: NSTableView,
            id rawID: String,
            font: NSFont,
            alignment: NSTextAlignment,
            lineBreak: NSLineBreakMode
        ) -> RequestTextCellView {
            let id = NSUserInterfaceItemIdentifier(rawID)
            if let reused = tableView.makeView(withIdentifier: id, owner: nil) as? RequestTextCellView {
                return reused
            }
            return RequestTextCellView(identifier: id, font: font, alignment: alignment, lineBreak: lineBreak)
        }

        // MARK: NSMenuDelegate（行右键菜单 & 表头显隐列菜单）

        func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard let activeTab = tabs[currentScope] else { return }

            if activeTab.headerMenu === menu {
                for spec in Self.columnSpecs {
                    guard let col = activeTab.tableView.tableColumn(withIdentifier: NSUserInterfaceItemIdentifier(spec.id)) else {
                        continue
                    }
                    let item = NSMenuItem(title: spec.title, action: #selector(toggleColumnVisibility(_:)), keyEquivalent: "")
                    item.target = self
                    item.representedObject = spec.id
                    item.state = col.isHidden ? .off : .on
                    if spec.id == RequestsColumn.target.rawValue {
                        item.isEnabled = false
                    }
                    menu.addItem(item)
                }
                return
            }

            if activeTab.rowMenu === menu {
                let tv = activeTab.tableView
                let clicked = tv.clickedRow
                let rowIdx = (clicked >= 0 && clicked < activeTab.rows.count) ? clicked : tv.selectedRow
                guard rowIdx >= 0, rowIdx < activeTab.rows.count else {
                    pendingMenuRow = nil
                    return
                }
                let row = activeTab.rows[rowIdx]
                pendingMenuRow = row
                let resolvedDev = RequestDeviceResolver.resolveDevice(for: row, selfLANIPs: selfLANIPs)
                let ctx = RequestActionContext(
                    host: row.host,
                    port: row.port,
                    url: row.url,
                    fullURL: row.fullURL,
                    exit: row.exit,
                    relayID: row.relayID,
                    state: row.state,
                    method: row.method,
                    mitmTransactionID: row.httpTransactionID,
                    lanDeviceIP: resolvedDev.isLocal ? nil : resolvedDev.id,
                    lanDeviceName: resolvedDev.isLocal ? nil : resolvedDev.name
                )
                let actions = RequestAction.allCases.filter { $0.isAvailable(ctx) }
                for (idx, action) in actions.enumerated() {
                    if idx > 0 && actions[idx - 1].group != action.group {
                        menu.addItem(.separator())
                    }
                    let item = NSMenuItem(title: action.title(ctx), action: #selector(performRowAction(_:)), keyEquivalent: "")
                    item.target = self
                    item.representedObject = action
                    item.image = NSImage(systemSymbolName: action.systemImage, accessibilityDescription: nil)
                    menu.addItem(item)
                }
            }
        }

        @objc private func toggleColumnVisibility(_ sender: NSMenuItem) {
            guard let colID = sender.representedObject as? String,
                  let activeCol = tabs[currentScope]?.tableView.tableColumn(withIdentifier: NSUserInterfaceItemIdentifier(colID)) else {
                return
            }
            let nextHidden = !activeCol.isHidden
            for tab in tabs.values {
                tab.tableView.tableColumn(withIdentifier: NSUserInterfaceItemIdentifier(colID))?.isHidden = nextHidden
            }
            if colID == "app", AppAttributionStore.shared.isAvailable {
                UserDefaults.standard.set(true, forKey: Self.appColumnExplicitKey)
            }
        }

        @objc private func performRowAction(_ sender: NSMenuItem) {
            guard let action = sender.representedObject as? RequestAction,
                  let row = pendingMenuRow else { return }
            let resolvedDev = RequestDeviceResolver.resolveDevice(for: row, selfLANIPs: selfLANIPs)
            let ctx = RequestActionContext(
                host: row.host,
                port: row.port,
                url: row.url,
                fullURL: row.fullURL,
                exit: row.exit,
                relayID: row.relayID,
                state: row.state,
                method: row.method,
                mitmTransactionID: row.httpTransactionID,
                lanDeviceIP: resolvedDev.isLocal ? nil : resolvedDev.id,
                lanDeviceName: resolvedDev.isLocal ? nil : resolvedDev.name
            )
            action.perform(ctx, actionEnvironment)
        }
    }
}

// MARK: - 原生表格复用单元格（纯 Frame 布局，零 NSLayoutConstraint 引擎开销）

private final class RequestTextCellView: NSTableCellView {
    let label: NSTextField

    init(identifier: NSUserInterfaceItemIdentifier, font: NSFont, alignment: NSTextAlignment, lineBreak: NSLineBreakMode) {
        self.label = NSTextField(labelWithString: "")
        super.init(frame: .zero)
        self.identifier = identifier
        label.font = font
        label.alignment = alignment
        label.lineBreakMode = lineBreak
        label.maximumNumberOfLines = 1
        addSubview(label)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        let h: CGFloat = 15
        let y = floor((bounds.height - h) / 2)
        label.frame = NSRect(x: 2, y: y, width: max(0, bounds.width - 4), height: h)
    }
}

private final class RequestTargetCellView: NSTableCellView {
    private let badge = FaviconBadgeNSView()
    private let label = NSTextField(labelWithString: "")
    private var currentHost: String = ""

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier

        label.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .medium)
        label.lineBreakMode = .byTruncatingMiddle
        label.maximumNumberOfLines = 1
        label.textColor = .labelColor

        addSubview(badge)
        addSubview(label)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        let badgeY = floor((bounds.height - 16) / 2)
        badge.frame = NSRect(x: 2, y: badgeY, width: 16, height: 16)
        let labelH: CGFloat = 16
        let labelY = floor((bounds.height - labelH) / 2)
        label.frame = NSRect(x: 24, y: labelY, width: max(0, bounds.width - 26), height: labelH)
    }

    @MainActor
    func configure(host: String, target: String) {
        currentHost = host
        label.stringValue = target
        updateIcon(host: host)
    }

    @MainActor
    func updateIcon(host: String) {
        guard host == currentHost else { return }
        if let entry = FaviconStore.shared.entry(for: host) {
            badge.apply(entry: entry, isInfrastructure: false)
        } else {
            badge.apply(entry: nil, isInfrastructure: FaviconStore.shared.isInfrastructure(host))
            FaviconStore.shared.loadIfNeeded(host, urgent: true)
        }
    }
}

/// 16×16 站点图标：favicon 100% 铺满展示，底色统一为 `#DFDFDF`。
private final class FaviconBadgeNSView: NSView {
    private static let fullImageFrame = NSRect(x: 0, y: 0, width: 16, height: 16)
    private static let logoBackgroundColor = NSColor(srgbRed: 223.0 / 255.0, green: 223.0 / 255.0, blue: 223.0 / 255.0, alpha: 1.0)

    private let imageView = NSImageView(frame: FaviconBadgeNSView.fullImageFrame)
    private let symbolView = NSImageView(frame: FaviconBadgeNSView.fullImageFrame)
    private var lastEntry: CachedFavicon?
    private var lastInfra = false

    private static let globeSymbol: NSImage? = {
        let cfg = NSImage.SymbolConfiguration(pointSize: 9.5, weight: .semibold)
        return NSImage(systemSymbolName: "globe", accessibilityDescription: nil)?.withSymbolConfiguration(cfg)
    }()

    private static let serverSymbol: NSImage? = {
        let cfg = NSImage.SymbolConfiguration(pointSize: 9.5, weight: .semibold)
        return NSImage(systemSymbolName: "server.rack", accessibilityDescription: nil)?.withSymbolConfiguration(cfg)
    }()

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer?.cornerRadius = 4.5
        layer?.cornerCurve = .continuous
        layer?.masksToBounds = true

        imageView.imageScaling = .scaleProportionallyUpOrDown
        addSubview(imageView)

        symbolView.imageScaling = .scaleNone
        addSubview(symbolView)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        imageView.frame = bounds
        symbolView.frame = bounds
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyColors(entry: lastEntry, isInfrastructure: lastInfra)
    }

    func apply(entry: CachedFavicon?, isInfrastructure: Bool) {
        lastEntry = entry
        lastInfra = isInfrastructure
        if let entry {
            imageView.frame = bounds.isEmpty ? Self.fullImageFrame : bounds
            imageView.image = entry.image
            imageView.isHidden = false
            symbolView.isHidden = true
        } else {
            imageView.image = nil
            imageView.isHidden = true
            symbolView.image = isInfrastructure ? Self.serverSymbol : Self.globeSymbol
            symbolView.isHidden = false
        }
        applyColors(entry: entry, isInfrastructure: isInfrastructure)
    }

    private func applyColors(entry: CachedFavicon?, isInfrastructure: Bool) {
        let name = effectiveAppearance.name
        let isDark = (name == .darkAqua || name == .vibrantDark || name == .accessibilityHighContrastDarkAqua || name == .accessibilityHighContrastVibrantDark)
        if entry != nil {
            layer?.backgroundColor = Self.logoBackgroundColor.cgColor
            layer?.borderColor = (isDark ? NSColor.white : NSColor.black)
                .withAlphaComponent(isDark ? 0.14 : 0.10).cgColor
            layer?.borderWidth = 0.5
        } else {
            let bgColor: NSColor
            if isDark {
                bgColor = NSColor(white: 0.17, alpha: 1.0)
            } else if isInfrastructure {
                bgColor = NSColor(white: 0.84, alpha: 1.0)
            } else {
                bgColor = NSColor(hue: 0.59, saturation: 0.56, brightness: 0.90, alpha: 1.0)
            }
            layer?.backgroundColor = bgColor.cgColor
            layer?.borderColor = NSColor.white.withAlphaComponent(isDark ? 0.16 : 0.24).cgColor
            layer?.borderWidth = 0.5
            symbolView.contentTintColor = isDark
                ? NSColor.white.withAlphaComponent(0.72)
                : NSColor.white.withAlphaComponent(0.95)
        }
    }
}

private final class RequestAppCellView: NSTableCellView {
    private enum BadgeKind { case lanDevice(String) }

    private let iconView = NSImageView()
    private let badgeView = NSView()
    private let badgeSymbolView = NSImageView()
    private let label = NSTextField(labelWithString: "")
    private var currentBadgeKind: BadgeKind?

    /// 系统原生 Unix 可执行文件（黑底绿字 `exec`）图标：所有非 `.app` 进程统一复用，与 `.app` 图标视觉一致。
    private static let unixExecIcon: NSImage = NSWorkspace.shared.icon(for: .unixExecutable)

    private static let fallbackDeviceSymbol: NSImage? = {
        let cfg = NSImage.SymbolConfiguration(pointSize: 8.5, weight: .medium)
        return NSImage(systemSymbolName: "desktopcomputer", accessibilityDescription: nil)?.withSymbolConfiguration(cfg)
    }()

    private static func isRelayProcess(_ app: AppAttribution) -> Bool {
        let name = app.name ?? ""
        let path = app.path ?? ""
        return name == "FlameNE" || name == "FlameHelper"
            || path.contains("FlameNE.appex")
    }

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier

        iconView.imageScaling = .scaleProportionallyUpOrDown
        badgeView.wantsLayer = true
        badgeView.layer?.cornerRadius = 4.5
        badgeView.layer?.cornerCurve = .continuous
        badgeView.layer?.masksToBounds = true

        badgeSymbolView.imageScaling = .scaleNone
        badgeView.addSubview(badgeSymbolView)

        label.font = NSFont.systemFont(ofSize: 11)
        label.lineBreakMode = .byTruncatingTail
        label.maximumNumberOfLines = 1

        addSubview(iconView)
        addSubview(badgeView)
        addSubview(label)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        // macOS .app / exec 图标自带约 10% 透明留边，18×18 的实际视觉主体与 16×16 站点图标/徽章等大。
        let iconY = floor((bounds.height - 18) / 2)
        iconView.frame = NSRect(x: 1, y: iconY, width: 18, height: 18)
        let badgeY = floor((bounds.height - 16) / 2)
        badgeView.frame = NSRect(x: 2, y: badgeY, width: 16, height: 16)
        badgeSymbolView.frame = badgeView.bounds
        let labelH: CGFloat = 15
        let labelY = floor((bounds.height - labelH) / 2)
        label.frame = NSRect(x: 24, y: labelY, width: max(0, bounds.width - 26), height: labelH)
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyBadgeAppearance()
    }

    private func applyBadgeAppearance() {
        guard let kind = currentBadgeKind else { return }
        let name = effectiveAppearance.name
        let isDark = (name == .darkAqua || name == .vibrantDark || name == .accessibilityHighContrastDarkAqua || name == .accessibilityHighContrastVibrantDark)
        switch kind {
        case .lanDevice:
            badgeView.layer?.backgroundColor = (isDark
                ? NSColor(hue: 0.50, saturation: 0.70, brightness: 0.52, alpha: 1.0)
                : NSColor(hue: 0.50, saturation: 0.72, brightness: 0.74, alpha: 1.0)).cgColor
            badgeView.layer?.borderColor = NSColor.white.withAlphaComponent(isDark ? 0.18 : 0.25).cgColor
            badgeView.layer?.borderWidth = 0.5
            badgeSymbolView.contentTintColor = NSColor.white.withAlphaComponent(0.95)
        }
    }

    private func showIcon(_ image: NSImage) {
        currentBadgeKind = nil
        badgeView.isHidden = true
        iconView.isHidden = false
        iconView.image = image
        iconView.contentTintColor = nil
    }

    private func showBadge(_ kind: BadgeKind) {
        currentBadgeKind = kind
        iconView.image = nil
        iconView.isHidden = true
        badgeView.isHidden = false
        switch kind {
        case .lanDevice(let symbolName):
            let cfg = NSImage.SymbolConfiguration(pointSize: 9.0, weight: .semibold)
            badgeSymbolView.image = NSImage(systemSymbolName: symbolName, accessibilityDescription: nil)?
                .withSymbolConfiguration(cfg) ?? Self.fallbackDeviceSymbol
        }
        applyBadgeAppearance()
    }

    @MainActor
    private static func resolvedAttribution(for row: RequestRow) -> AppAttribution? {
        // 优先使用 NE 建连时快照的进程归属，避免临时端口被后续其他进程复用后把历史行顶错；
        // 未命中时再按协议分桶回退到 Helper 实时表，并做时间窗校验。
        if row.processName != nil || row.processPath != nil {
            let recorded = AppAttribution(
                pid: row.processPid.map(Int.init),
                bundleID: nil,
                name: row.processName,
                path: row.processPath,
                lastSeen: nil,
                firstSeen: nil
            )
            if !isRelayProcess(recorded), !recorded.displayName.isEmpty {
                return recorded
            }
        }
        guard let port = row.localPort,
              let live = AppAttributionStore.shared.lookup(port: port, proto: row.protoText),
              !isRelayProcess(live),
              !live.displayName.isEmpty,
              RequestDeviceResolver.isWindowValid(live, row: row) else {
            return nil
        }
        return live
    }

    @MainActor
    func configure(row: RequestRow) {
        // 优先匹配本机进程归属（先查 NE 建连快照，未命中时回退 helper 实时端口表）。
        if let app = Self.resolvedAttribution(for: row) {
            if let vmIP = RequestDeviceResolver.virtualMachineIP(for: app) {
                let resolved = GatewayPane.resolveExternalDeviceDisplay(forIP: vmIP)
                showBadge(.lanDevice(resolved.symbol))
                label.stringValue = resolved.name
                label.textColor = .labelColor
                return
            }
            if let webAppIcon = app.runningAppIcon() {
                showIcon(webAppIcon)
            } else if let path = app.path, !path.isEmpty, path.contains(".app/") {
                if let icon = AppIconCache.icon(for: path) {
                    showIcon(icon)
                } else {
                    showIcon(Self.unixExecIcon)
                    AppIconCache.loadIfNeeded(for: path)
                }
            } else {
                showIcon(Self.unixExecIcon)
            }
            label.stringValue = app.displayName
            label.textColor = .labelColor
            return
        }
        // 非本机局域网源 IP：映射为 DHCP 设备名与对应设备图标
        if let lanDevice = HelperGatewayStore.shared.resolveLANDevice(forIP: row.localIP) {
            showBadge(.lanDevice(lanDevice.symbol))
            label.stringValue = lanDevice.displayName
            label.textColor = .labelColor
            return
        }
        currentBadgeKind = nil
        iconView.image = nil
        iconView.isHidden = true
        badgeView.isHidden = true
        label.stringValue = "—"
        label.textColor = .tertiaryLabelColor
    }
}

private final class RequestDeviceCellView: NSTableCellView {
    private let badgeView = NSView()
    private let symbolView = NSImageView()
    private let label = NSTextField(labelWithString: "")
    private var isLocalDevice = true

    private static let symbolConfig = NSImage.SymbolConfiguration(pointSize: 7.5, weight: .semibold)

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier

        badgeView.wantsLayer = true
        badgeView.layer?.cornerRadius = 2.8
        badgeView.layer?.cornerCurve = .continuous
        badgeView.layer?.masksToBounds = true

        symbolView.imageScaling = .scaleNone
        badgeView.addSubview(symbolView)

        label.font = NSFont.systemFont(ofSize: 11)
        label.lineBreakMode = .byTruncatingTail
        label.maximumNumberOfLines = 1

        addSubview(badgeView)
        addSubview(label)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        let badgeY = floor((bounds.height - 12) / 2)
        badgeView.frame = NSRect(x: 3, y: badgeY, width: 12, height: 12)
        symbolView.frame = badgeView.bounds
        let labelH: CGFloat = 15
        let labelY = floor((bounds.height - labelH) / 2)
        label.frame = NSRect(x: 20, y: labelY, width: max(0, bounds.width - 22), height: labelH)
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyBadgeAppearance()
    }

    private func applyBadgeAppearance() {
        let name = effectiveAppearance.name
        let isDark = (name == .darkAqua || name == .vibrantDark || name == .accessibilityHighContrastDarkAqua || name == .accessibilityHighContrastVibrantDark)
        if isLocalDevice {
            badgeView.layer?.backgroundColor = (isDark
                ? NSColor(white: 0.28, alpha: 1.0)
                : NSColor(white: 0.52, alpha: 1.0)).cgColor
            badgeView.layer?.borderColor = NSColor.white.withAlphaComponent(isDark ? 0.14 : 0.22).cgColor
            badgeView.layer?.borderWidth = 0.5
            symbolView.contentTintColor = NSColor.white.withAlphaComponent(0.92)
        } else {
            badgeView.layer?.backgroundColor = (isDark
                ? NSColor(hue: 0.50, saturation: 0.70, brightness: 0.52, alpha: 1.0)
                : NSColor(hue: 0.50, saturation: 0.72, brightness: 0.74, alpha: 1.0)).cgColor
            badgeView.layer?.borderColor = NSColor.white.withAlphaComponent(isDark ? 0.18 : 0.25).cgColor
            badgeView.layer?.borderWidth = 0.5
            symbolView.contentTintColor = NSColor.white.withAlphaComponent(0.96)
        }
    }

    @MainActor
    func configure(row: RequestRow, selfLANIPs: Set<String>) {
        let dev = RequestDeviceResolver.resolveDevice(for: row, selfLANIPs: selfLANIPs)
        isLocalDevice = dev.isLocal
        symbolView.image = (NSImage(systemSymbolName: dev.symbol, accessibilityDescription: nil)
            ?? NSImage(systemSymbolName: "desktopcomputer", accessibilityDescription: nil))?
            .withSymbolConfiguration(Self.symbolConfig)
        label.stringValue = dev.name
        label.textColor = dev.isLocal ? .secondaryLabelColor : .labelColor
        toolTip = dev.isLocal ? "本机" : (dev.name == dev.id ? dev.id : "\(dev.name) (\(dev.id))")
        applyBadgeAppearance()
    }
}

private final class RequestStatusCellView: NSTableCellView {
    private let iconView = NSImageView()
    private let label = NSTextField(labelWithString: "")

    private struct StatusStyle {
        let image: NSImage?
        let tint: NSColor
        let text: String
    }

    /// 5 种状态图标静态预生成，避免每次单元格复用在主线程重复创建 SF Symbol。
    private static let styles: [RequestRow.State: StatusStyle] = {
        let cfg = NSImage.SymbolConfiguration(pointSize: 10, weight: .regular)
        func make(_ symbol: String, _ tint: NSColor, _ text: String) -> StatusStyle {
            let img = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)?
                .withSymbolConfiguration(cfg)
            return StatusStyle(image: img, tint: tint, text: text)
        }
        return [
            .active: make("arrow.left.arrow.right.circle", .controlAccentColor, "活跃"),
            .completed: make("checkmark.circle", .systemGreen, "完成"),
            .rejected: make("nosign", .systemRed, "已拒绝"),
            .blocked: make("circle.slash", .systemOrange, "已阻断"),
            .failed: make("exclamationmark.triangle.fill", .systemRed, "失败"),
        ]
    }()

    init(identifier: NSUserInterfaceItemIdentifier) {
        super.init(frame: .zero)
        self.identifier = identifier

        iconView.imageScaling = .scaleNone
        label.font = NSFont.systemFont(ofSize: 11)
        label.lineBreakMode = .byClipping
        label.maximumNumberOfLines = 1
        label.textColor = .labelColor

        addSubview(iconView)
        addSubview(label)
    }

    required init?(coder: NSCoder) { fatalError() }

    override func layout() {
        super.layout()
        let iconY = floor((bounds.height - 14) / 2)
        iconView.frame = NSRect(x: 2, y: iconY, width: 14, height: 14)
        let labelH: CGFloat = 15
        let labelY = floor((bounds.height - labelH) / 2)
        label.frame = NSRect(x: 19, y: labelY, width: max(0, bounds.width - 21), height: labelH)
    }

    func configure(state: RequestRow.State, statusCode: Int? = nil) {
        guard let style = Self.styles[state] else { return }
        if let code = statusCode {
            let tint: NSColor
            switch code {
            case 200..<300: tint = .systemGreen
            case 300..<400: tint = .systemBlue
            case 400..<500: tint = .systemOrange
            default: tint = .systemRed
            }
            iconView.image = style.image
            iconView.contentTintColor = tint
            label.stringValue = "\(code)"
            label.textColor = tint
        } else {
            iconView.image = style.image
            iconView.contentTintColor = style.tint
            label.stringValue = style.text
            label.textColor = .labelColor
        }
    }
}

/// 「最近请求保留条数」的用户设置。
///
/// 真实容量在 NE 里（环形缓冲），主 App 只负责存偏好并写进共享配置；
/// NE 在启动和热更新时读取，改完不需要断开隧道。
enum RequestsLimit {
    static let key = "flame.requests.limit"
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
    case index, target, port, remote, country, proto, policy, downloadRate, uploadRate, bytesIn, bytesOut,
         state, duration, startedAt, endedAt, method, ssl, edited, tools, comment
}

/// 请求表格排序状态持久化（按列名 + 升降序存入 UserDefaults）。
private enum RequestSortStorage {
    private static let columnKey = "flame.requests.sortColumn"
    private static let ascendingKey = "flame.requests.sortAscending"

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
        case "endedAt": return [KeyPathComparator(\RequestRow.endedAt, order: order)]
        case "method": return [KeyPathComparator(\RequestRow.methodText, order: order)]
        case "ssl": return [KeyPathComparator(\RequestRow.sslText, order: order)]
        case "edited": return [KeyPathComparator(\RequestRow.editedText, order: order)]
        case "tools": return [KeyPathComparator(\RequestRow.toolsText, order: order)]
        case "comment": return [KeyPathComparator(\RequestRow.commentText, order: order)]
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
        case \RequestRow.endedAt: col = "endedAt"
        case \RequestRow.methodText: col = "method"
        case \RequestRow.sslText: col = "ssl"
        case \RequestRow.editedText: col = "edited"
        case \RequestRow.toolsText: col = "tools"
        case \RequestRow.commentText: col = "comment"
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
    /// helper 扫描到该端口归属的最后时间（epoch 秒）。用于判断端口是否已被
    /// 其它进程复用，避免把历史请求标成后来占用该端口的 App。
    let lastSeen: Int64?
    /// 该 PID 首次占用该端口的时间（epoch 秒），与 lastSeen 构成活动窗口。
    let firstSeen: Int64?

    private nonisolated(unsafe) static let liveNames = NSCache<NSNumber, NSString>()
    private nonisolated(unsafe) static let liveIcons = NSCache<NSNumber, NSImage>()

    /// `Web App.app` 是 Safari Web App 的共享宿主进程，helper 只能看到这个
    /// 通用可执行文件。真正的 Web App 名称与图标在 `NSRunningApplication` 里，
    /// 例如 DeepSeek Harness、Gemini。
    private static func runningAppName(pid: Int) -> String? {
        let key = NSNumber(value: pid)
        if let cached = liveNames.object(forKey: key) {
            return cached.length > 0 ? cached as String : nil
        }
        let name = NSRunningApplication(processIdentifier: pid_t(pid))?.localizedName
        liveNames.setObject((name ?? "") as NSString, forKey: key)
        return name
    }

    var isSafariWebApp: Bool {
        let rawName = name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let rawPath = path?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return rawName == "Web App" || rawPath.contains("/Web App.app/")
    }

    func runningAppIcon() -> NSImage? {
        guard isSafariWebApp, let pid else { return nil }
        let key = NSNumber(value: pid)
        if let cached = Self.liveIcons.object(forKey: key) {
            return cached
        }
        if let icon = NSRunningApplication(processIdentifier: pid_t(pid))?.icon {
            Self.liveIcons.setObject(icon, forKey: key)
            return icon
        }
        return nil
    }

    /// 优先解析最外层 `.app` 名称，让 Electron/子进程（如 `language_server`、`Antigravity Helper`）显示为宿主 App 名。
    var displayName: String {
        let rawName = name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let rawPath = path?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        if (rawName == "Web App" || rawPath.contains("/Web App.app/")),
           let pid,
           let live = Self.runningAppName(pid: pid) {
            return live
        }
        if !rawPath.isEmpty, let range = rawPath.range(of: ".app/") {
            let prefix = String(rawPath[..<range.lowerBound])
            if !prefix.contains(".framework/") {
                let bundleName = URL(fileURLWithPath: prefix).lastPathComponent
                if !bundleName.isEmpty { return bundleName }
            }
        }
        if rawName.hasPrefix("com.apple.WebKit") { return "WebKit" }
        if !rawName.isEmpty { return rawName }
        let bid = bundleID?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return bid
    }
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
    private(set) var tcpPorts: [UInt16: AppAttribution] = [:]
    private(set) var udpPorts: [UInt16: AppAttribution] = [:]

    func lookup(port: UInt16, proto: String?) -> AppAttribution? {
        let p = proto?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() ?? ""
        switch p {
        case "UDP", "QUIC", "STUN", "DNS":
            if let hit = udpPorts[port] { return hit }
            return udpPorts.isEmpty ? ports[port] : nil
        case "TCP", "HTTP", "HTTPS", "TLS", "WS", "WSS", "SSH":
            if let hit = tcpPorts[port] { return hit }
            return tcpPorts.isEmpty ? ports[port] : nil
        default:
            return ports[port]
        }
    }

    private var timer: Timer?
    private var observerCount = 0
    private var inFlight = false
    private var consecutiveFailures = 0
    private var ticksUntilRetry = 0
    private nonisolated static let decoder = JSONDecoder()

    private static let endpoint = URL(string: "http://127.0.0.1:19517/mapping")!

    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 3
        config.timeoutIntervalForResource = 4
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return URLSession(configuration: config)
    }()

    var isAvailable: Bool { !ports.isEmpty }
    var hasObservers: Bool { observerCount > 0 }
    var shouldPollInSync: Bool { observerCount > 0 && ticksUntilRetry == 0 }

    func addObserver() {
        observerCount += 1
        guard timer == nil else { return }
        reload()
        let timer = Timer(timeInterval: 1, repeats: true) { _ in
            Task { @MainActor in
                let store = AppAttributionStore.shared
                if store.ticksUntilRetry > 0 {
                    store.ticksUntilRetry -= 1
                    return
                }
                if RequestsStore.shared.hasObservers && !store.ports.isEmpty {
                    return
                }
                store.reload()
            }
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

    func reload(completion: (@Sendable () -> Void)? = nil) {
        guard !inFlight else {
            completion?()
            return
        }
        inFlight = true
        let task = session.dataTask(with: Self.endpoint) { [weak self] data, _, _ in
            struct ParsedMapping: Sendable {
                let ports: [UInt16: AppAttribution]
                let tcp: [UInt16: AppAttribution]
                let udp: [UInt16: AppAttribution]
            }
            let parsed: ParsedMapping? = data.flatMap { data in
                guard let decoded = try? Self.decoder.decode(Mapping.self, from: data) else { return nil }
                func convert(_ raw: [String: AppAttribution]?) -> [UInt16: AppAttribution] {
                    guard let raw else { return [:] }
                    var map: [UInt16: AppAttribution] = [:]
                    map.reserveCapacity(raw.count)
                    for (key, app) in raw {
                        if let port = UInt16(key) { map[port] = app }
                    }
                    return map
                }
                return ParsedMapping(
                    ports: convert(decoded.ports),
                    tcp: convert(decoded.tcp),
                    udp: convert(decoded.udp)
                )
            }
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    defer { completion?() }
                    guard let self else { return }
                    self.inFlight = false
                    if let parsed {
                        self.consecutiveFailures = 0
                        self.ticksUntilRetry = 0
                        let changed = parsed.ports != self.ports
                            || parsed.tcp != self.tcpPorts
                            || parsed.udp != self.udpPorts
                        if changed {
                            self.tcpPorts = parsed.tcp
                            self.udpPorts = parsed.udp
                            self.ports = parsed.ports
                        }
                    } else {
                        self.consecutiveFailures += 1
                        self.ticksUntilRetry = self.consecutiveFailures >= 2 ? 4 : 0
                        if !self.ports.isEmpty || !self.tcpPorts.isEmpty || !self.udpPorts.isEmpty {
                            self.tcpPorts = [:]
                            self.udpPorts = [:]
                            self.ports = [:]
                        }
                    }
                }
            }
        }
        task.resume()
    }

    private struct Mapping: Decodable {
        let ports: [String: AppAttribution]
        let tcp: [String: AppAttribution]?
        let udp: [String: AppAttribution]?
    }
}

// MARK: - 网站图标

/// 站点图标的缓存与调度：抓取逻辑在 `FaviconFetcher`，这里只管内存 / 磁盘
/// 缓存、去重与"哪个域名刚拿到图标"的定向通知。
///
/// 图标落盘在 App Group 容器里：重启 App 不用重拉。条数超上限按最近使用
/// 时间淘汰，不再整体清空。IP 字面量与同一次运行内已失败的域名不重复拉。
final class CachedFavicon: @unchecked Sendable {
    let image: NSImage
    /// nil 表示图标本身是透明背景；非 nil 为边缘采样出的主背景色。
    let backgroundNSColor: NSColor?
    /// 透明角但主体几乎铺满画布的自带圆角卡片图标（如 iCloud），展示时铺满 20×20 避免框套框。
    let isFullBleedCard: Bool
    /// 整体偏纯白高亮的卡片，暗色模式下柔和压暗以消除光渗膨胀感。
    let isBrightBackground: Bool

    init(image: NSImage, backgroundNSColor: NSColor?, isFullBleedCard: Bool = false, isBrightBackground: Bool = false) {
        self.image = image
        self.backgroundNSColor = backgroundNSColor
        self.isFullBleedCard = isFullBleedCard
        self.isBrightBackground = isBrightBackground
    }
}

@MainActor
final class FaviconStore {
    static let shared = FaviconStore()

    /// 内存热缓存（上限 256 张）：缓存解码后的图像与采样背景色，主线程只读内存，
    /// 不做同步磁盘 I/O 与解码；系统内存紧张时自动回收，离开请求页时主动清空，磁盘保留 500 张。
    private let memoryCache: NSCache<NSString, CachedFavicon> = {
        let c = NSCache<NSString, CachedFavicon>()
        c.countLimit = 256
        return c
    }()
    /// 按域名定向推送，避免任意站点图标加载完成时广播给表格中所有可见行重绘。
    let updatedHost = PassthroughSubject<String, Never>()

    private var requested: Set<String> = []
    private var failed: Set<String> = []
    private var missingOnDisk: Set<String> = []
    private var diskLoading: Set<String> = []
    /// 查明"这个域名在 443 上根本没有网页"的集合：CDN、调度、邮件这类基础
    /// 设施域名。它们没有图标是必然的，和"有网页但没做 favicon"不是一回事。
    private var infrastructureHosts: Set<String> = []
    private static let maxSetEntries = 4096
    private static let maxEntries = 500
    private nonisolated static let evictionLock = NSLock()
    nonisolated(unsafe) private static var diskWritesSinceEvict = 0

    private static func insertBounded(_ value: String, into set: inout Set<String>) {
        if set.count >= maxSetEntries {
            set.removeAll(keepingCapacity: true)
        }
        set.insert(value)
    }

    private nonisolated let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 6
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: config)
    }()

    private let cacheDirectory: URL? = FaviconStore.makeCacheDirectory()

    private init() {}

    /// 仅读内存热缓存（O(1)，零主线程磁盘 I/O）。未命中时请调用 `loadIfNeeded(_:urgent:)`。
    func entry(for host: String) -> CachedFavicon? {
        let key = Self.key(host)
        return memoryCache.object(forKey: key as NSString)
    }

    func icon(for host: String) -> NSImage? {
        entry(for: host)?.image
    }

    /// 异步加载图标：先查内存，再后台读磁盘缓存并采样背景色，磁盘未命中才走网络抓取。
    func loadIfNeeded(_ host: String, urgent: Bool = false) {
        let key = Self.key(host)
        guard !key.isEmpty,
              memoryCache.object(forKey: key as NSString) == nil else { return }

        if !missingOnDisk.contains(key), let url = fileURL(for: key) {
            guard !diskLoading.contains(key) else { return }
            diskLoading.insert(key)
            Task.detached(priority: urgent ? .userInitiated : .utility) {
                let decoded: CachedFavicon? = {
                    guard let image = NSImage(contentsOf: url), image.size.width > 0 else { return nil }
                    let style = Self.analyzeFaviconStyle(from: image)
                    return CachedFavicon(
                        image: image,
                        backgroundNSColor: style.background,
                        isFullBleedCard: style.isFullBleedCard,
                        isBrightBackground: style.isBrightBackground
                    )
                }()
                await MainActor.run { [weak self] in
                    guard let self else { return }
                    self.diskLoading.remove(key)
                    if let decoded {
                        self.memoryCache.setObject(decoded, forKey: key as NSString)
                        self.updatedHost.send(key)
                    } else {
                        Self.insertBounded(key, into: &self.missingOnDisk)
                        self.request(host, urgent: urgent)
                    }
                }
            }
            return
        }

        request(host, urgent: urgent)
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
        Self.insertBounded(key, into: &requested)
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
        var seen = Set<String>()
        seen.reserveCapacity(hosts.count)
        for host in hosts {
            let key = Self.key(host)
            guard !key.isEmpty, seen.insert(key).inserted, icon(for: host) == nil else { continue }
            loadIfNeeded(host, urgent: false)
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

    private nonisolated static func decodeFavicon(from data: Data) -> CachedFavicon? {
        guard let image = NSImage(data: data), image.size.width > 0 else { return nil }
        let style = analyzeFaviconStyle(from: image)
        return CachedFavicon(
            image: image,
            backgroundNSColor: style.background,
            isFullBleedCard: style.isFullBleedCard,
            isBrightBackground: style.isBrightBackground
        )
    }

    private func load(host: String) async {
        // 一级：这个域名自己的图标（两个请求）。带图标的子域名在这里命中。
        if let data = await FaviconFetcher.ownIconData(for: host, session: session),
           let cached = await Task.detached(priority: .utility, operation: {
               Self.decodeFavicon(from: data)
           }).value {
            store(cached, data: data, for: host)
            return
        }
        // 二级：所属站点的图标，按可注册主域名共享，同一站点只查一次。
        // 本身就是主域名（tencent.com）时没有"所属站点"，它自己就是——不能
        // 跳过二级，否则 `www.` 与聚合兜底这条路对裸域名整个失效。
        let domain = FaviconFetcher.registrableDomain(of: host) ?? host
        switch await domainProbe(domain) {
        case .icon(let data):
            guard let cached = await Task.detached(priority: .utility, operation: {
                Self.decodeFavicon(from: data)
            }).value else {
                Self.insertBounded(host, into: &failed)
                return
            }
            store(cached, data: data, for: domain)
            if domain != host { store(cached, data: data, for: host) }
        case .siteWithoutIcon:
            Self.insertBounded(host, into: &failed)
            updatedHost.send(Self.key(host))
        case .infrastructure:
            let key = Self.key(host)
            Self.insertBounded(host, into: &failed)
            Self.insertBounded(key, into: &infrastructureHosts)
            updatedHost.send(key)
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

    /// `cached` 已在后台完成图像解码与背景色采样，主线程仅写入内存缓存并通知可见行。
    private func store(_ cached: CachedFavicon, data: Data, for host: String) {
        let key = Self.key(host)
        missingOnDisk.remove(key)
        memoryCache.setObject(cached, forKey: key as NSString)
        if let url = fileURL(for: key), let dir = cacheDirectory {
            let maxEntries = Self.maxEntries
            Task.detached(priority: .utility) {
                try? data.write(to: url, options: .atomic)
                Self.evictDiskIfNeeded(in: dir, maxEntries: maxEntries)
            }
        }
        updatedHost.send(key)
    }

    /// 从 16×16 缩略位图分析 favicon 的背景色、是否为自带圆角卡片及是否偏亮白。
    private nonisolated static func analyzeFaviconStyle(
        from image: NSImage
    ) -> (background: NSColor?, isFullBleedCard: Bool, isBrightBackground: Bool) {
        let dim = 16
        var pixels = [UInt8](repeating: 0, count: dim * dim * 4)
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        let bitmapInfo = CGImageAlphaInfo.premultipliedLast.rawValue
        guard let ctx = CGContext(
            data: &pixels,
            width: dim,
            height: dim,
            bitsPerComponent: 8,
            bytesPerRow: dim * 4,
            space: colorSpace,
            bitmapInfo: bitmapInfo
        ) else { return (nil, false, false) }

        guard let cgImage = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
            return (nil, false, false)
        }
        ctx.interpolationQuality = .low
        ctx.draw(cgImage, in: CGRect(x: 0, y: 0, width: dim, height: dim))

        func pixel(x: Int, y: Int) -> (r: UInt8, g: UInt8, b: UInt8, a: UInt8) {
            let offset = (y * dim + x) * 4
            return (pixels[offset], pixels[offset + 1], pixels[offset + 2], pixels[offset + 3])
        }

        var opaquePixels = 0
        var brightOpaquePixels = 0
        for y in 0..<dim {
            for x in 0..<dim {
                let p = pixel(x: x, y: y)
                if p.a >= 180 {
                    opaquePixels += 1
                    let alpha = Double(p.a) / 255.0
                    let r = min(255.0, Double(p.r) / alpha)
                    let g = min(255.0, Double(p.g) / alpha)
                    let b = min(255.0, Double(p.b) / alpha)
                    let lum = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255.0
                    if lum >= 0.86 { brightOpaquePixels += 1 }
                }
            }
        }
        let coverage = Double(opaquePixels) / Double(dim * dim)
        let isFullBleedCard = coverage >= 0.62
        let brightRatio = opaquePixels > 0 ? (Double(brightOpaquePixels) / Double(opaquePixels)) : 0

        let corners = [pixel(x: 0, y: 0), pixel(x: dim - 1, y: 0), pixel(x: 0, y: dim - 1), pixel(x: dim - 1, y: dim - 1)]
        if corners.allSatisfy({ $0.a < 128 }) {
            return (nil, isFullBleedCard, isFullBleedCard && brightRatio >= 0.45)
        }

        var transparentCount = 0
        var totalBorder = 0
        var buckets: [Int: (count: Int, rSum: Int, gSum: Int, bSum: Int)] = [:]

        func sample(x: Int, y: Int) {
            totalBorder += 1
            let p = pixel(x: x, y: y)
            if p.a < 128 {
                transparentCount += 1
                return
            }
            guard p.a >= 200 else { return }
            let alpha = Double(p.a) / 255.0
            let r = min(255, Int((Double(p.r) / alpha).rounded()))
            let g = min(255, Int((Double(p.g) / alpha).rounded()))
            let b = min(255, Int((Double(p.b) / alpha).rounded()))
            let key = ((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4)
            var cur = buckets[key] ?? (0, 0, 0, 0)
            cur.count += 1
            cur.rSum += r
            cur.gSum += g
            cur.bSum += b
            buckets[key] = cur
        }

        for x in 0..<dim {
            sample(x: x, y: 0)
            sample(x: x, y: dim - 1)
        }
        for y in 1..<(dim - 1) {
            sample(x: 0, y: y)
            sample(x: dim - 1, y: y)
        }

        if totalBorder > 0 && Double(transparentCount) / Double(totalBorder) >= 0.25 {
            return (nil, isFullBleedCard, isFullBleedCard && brightRatio >= 0.45)
        }
        guard let best = buckets.values.max(by: { $0.count < $1.count }), best.count > 0 else {
            return (nil, isFullBleedCard, isFullBleedCard && brightRatio >= 0.45)
        }
        let r = CGFloat(best.rSum) / CGFloat(best.count) / 255.0
        let g = CGFloat(best.gSum) / CGFloat(best.count) / 255.0
        let b = CGFloat(best.bSum) / CGFloat(best.count) / 255.0
        let bgLum = 0.2126 * r + 0.7152 * g + 0.0722 * b
        return (
            NSColor(srgbRed: r, green: g, blue: b, alpha: 1.0),
            false,
            bgLum >= 0.88
        )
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

    private nonisolated static func evictDiskIfNeeded(in dir: URL, maxEntries: Int) {
        evictionLock.lock()
        diskWritesSinceEvict += 1
        let shouldCheck = diskWritesSinceEvict >= 25
        if shouldCheck { diskWritesSinceEvict = 0 }
        evictionLock.unlock()
        guard shouldCheck else { return }

        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path)
        else { return }
        let images = names.filter { $0.hasSuffix(".img") }
        guard images.count > maxEntries else { return }
        let dated = images.compactMap { name -> (String, Date)? in
            let path = dir.appendingPathComponent(name).path
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
                  let modified = attrs[.modificationDate] as? Date else { return nil }
            return (path, modified)
        }.sorted { $0.1 < $1.1 }
        for (path, _) in dated.prefix(images.count - maxEntries) {
            try? FileManager.default.removeItem(atPath: path)
        }
    }
}

/// 应用图标：按可执行路径取系统图标，主线程只读内存缓存，后台异步解析文件系统与系统图标。
@MainActor
enum AppIconCache {
    private static let icons: NSCache<NSString, NSImage> = {
        let c = NSCache<NSString, NSImage>()
        c.countLimit = 200
        return c
    }()
    static let updatedPath = PassthroughSubject<String, Never>()
    private static var missingPaths: Set<String> = []
    private static var loadingPaths: Set<String> = []

    static func clear() {
        icons.removeAllObjects()
        missingPaths.removeAll()
        loadingPaths.removeAll()
    }

    /// 仅读内存缓存（O(1)，零主线程文件系统查询）。未命中时调用 `loadIfNeeded(for:)`。
    static func icon(for path: String) -> NSImage? {
        icons.object(forKey: path as NSString)
    }

    static func loadIfNeeded(for path: String) {
        guard icons.object(forKey: path as NSString) == nil,
              !missingPaths.contains(path),
              !loadingPaths.contains(path) else { return }
        loadingPaths.insert(path)
        Task.detached(priority: .userInitiated) {
            let resolved: NSImage? = {
                guard let bundle = Self.bundlePath(forExecutable: path) else {
                    return nil
                }
                return NSWorkspace.shared.icon(forFile: bundle)
            }()
            await MainActor.run {
                loadingPaths.remove(path)
                if let resolved {
                    icons.setObject(resolved, forKey: path as NSString)
                    updatedPath.send(path)
                } else {
                    if missingPaths.count >= 1024 { missingPaths.removeAll(keepingCapacity: true) }
                    missingPaths.insert(path)
                }
            }
        }
    }

    /// `/Applications/Safari.app/Contents/MacOS/Safari` → `/Applications/Safari.app`。
    nonisolated static func bundlePath(forExecutable path: String) -> String? {
        guard let range = path.range(of: ".app/") else { return nil }
        let bundle = String(path[..<range.lowerBound]) + ".app"
        return FileManager.default.fileExists(atPath: bundle) ? bundle : nil
    }
}

// MARK: - 行动作

/// 一条记录当前具备的上下文。请求级动作需要的字段（method、headers…）
/// 在连接级为 nil，动作据此决定是否出现。
struct RequestActionContext {
    let host: String
    let port: UInt16
    let url: URL?
    let fullURL: String?
    let exit: String
    let relayID: String?
    let state: RequestRow.State
    /// 只有 HTTP 事务才有方法名；连接级记录没有。
    let method: String?
    /// 实时 MITM 事务 UUID；普通连接为 nil。
    let mitmTransactionID: String?
    /// 非本机局域网设备源 IP（用于创建 SRC-IP 策略规则）。
    let lanDeviceIP: String?
    let lanDeviceName: String?

    /// 可复制的地址：MITM 优先给完整 URL，其次 URL，其它端口给 host:port。
    var copyText: String {
        fullURL ?? url?.absoluteString ?? "\(host):\(port)"
    }
}

/// 动作可以用到的副作用（刷新、断开、加规则、导出、重放…）。动作本身不碰 UI 和存储。
struct RequestActionEnvironment {
    let close: (String) -> Void
    let addRule: (_ host: String, _ exit: String) -> Void
    let addSrcIPRule: (_ ip: String, _ exit: String) -> Void
    let enableMITM: (String) -> Void
    let copyText: (String) -> Void
    let openInSafari: (URL) -> Void
    let copyResponseBody: (String) -> Void
    let copyAsCURL: (String) -> Void
    let replayRequest: (_ txID: String, _ autoSend: Bool) -> Void
}

/// 记录上可执行的动作。
///
/// 每个 case 声明：能不能用（`isAvailable`）、属于哪一组（分组之间画分隔线）、
/// 菜单文字与图标、点了做什么。菜单只负责把可用的动作按组拼起来。
enum RequestAction: CaseIterable {
    case closeConnection
    case addRule
    case addDeviceSrcIPRule
    case enableMITM
    case copyURL
    case copyResponseBody
    case copyAsCURL
    case replayNow
    case editAndResend
    case openInSafari

    enum Group { case connection, rule, web, replay }

    var group: Group {
        switch self {
        case .closeConnection: return .connection
        case .addRule, .addDeviceSrcIPRule, .enableMITM: return .rule
        case .copyURL, .copyResponseBody, .copyAsCURL, .openInSafari: return .web
        case .replayNow, .editAndResend: return .replay
        }
    }

    var systemImage: String {
        switch self {
        case .closeConnection: return "nosign"
        case .addRule: return "plus.square"
        case .addDeviceSrcIPRule: return "network.badge.shield.half.filled"
        case .enableMITM: return "lock.open"
        case .copyURL: return "doc.on.doc"
        case .copyResponseBody: return "doc.plaintext"
        case .copyAsCURL: return "terminal"
        case .replayNow: return "arrow.clockwise"
        case .editAndResend: return "square.and.pencil"
        case .openInSafari: return "safari"
        }
    }

    func title(_ context: RequestActionContext) -> String {
        switch self {
        case .closeConnection: return "打断连接"
        case .addRule: return "增加代理规则"
        case .addDeviceSrcIPRule:
            let label = context.lanDeviceName ?? context.lanDeviceIP ?? ""
            return "为设备创建 SRC-IP 规则（\(label)）"
        case .enableMITM: return "开启 HTTPS 解密：\(context.host)"
        case .copyURL: return "复制 URL"
        case .copyResponseBody: return "复制响应正文"
        case .copyAsCURL: return "复制为 cURL"
        case .replayNow: return "一键重放"
        case .editAndResend: return "编辑重发…"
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
        case .addDeviceSrcIPRule:
            return context.lanDeviceIP != nil
        case .enableMITM:
            return !context.host.isEmpty && !PublicDNS.isIPv4(context.host)
        case .copyURL:
            return !context.host.isEmpty
        case .copyResponseBody, .copyAsCURL, .replayNow, .editAndResend:
            return context.mitmTransactionID != nil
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
        case .addDeviceSrcIPRule:
            if let ip = context.lanDeviceIP { env.addSrcIPRule(ip, context.exit) }
        case .enableMITM:
            env.enableMITM(context.host)
        case .copyURL:
            env.copyText(context.copyText)
        case .copyResponseBody:
            if let id = context.mitmTransactionID { env.copyResponseBody(id) }
        case .copyAsCURL:
            if let id = context.mitmTransactionID { env.copyAsCURL(id) }
        case .replayNow:
            if let id = context.mitmTransactionID { env.replayRequest(id, true) }
        case .editAndResend:
            if let id = context.mitmTransactionID { env.replayRequest(id, false) }
        case .openInSafari:
            if let url = context.url { env.openInSafari(url) }
        }
    }
}

/// 最近请求的单一数据源：按需轮询 NE 内存里的请求记录。
///
/// 请求状态汇总计数（在后台解析 pass 顺带算出，避免概览页每秒在主线程全量扫 rows）。
struct RequestStatusCounts: Equatable, Sendable {
    var active: Int = 0
    var completed: Int = 0
    var blocked: Int = 0
    var failed: Int = 0

    var total: Int { active + completed + blocked + failed }
}

private struct RawRequestRecord: Decodable, Sendable {
    let id: String?
    let host: String
    let port: Int?
    let startedAt: Double?
    let endedAt: Double?
    let bytesIn: UInt64?
    let bytesOut: UInt64?
    let kind: String?
    let policy: String?
    let group: String?
    let relayID: String?
    let remoteAddress: String?
    let country: String?
    let processPid: Int?
    let processName: String?
    let processPath: String?
    let proto: String?
    let rateIn: Double?
    let rateOut: Double?
    let error: String?
    let localAddress: String?
    let rule: String?
    let connectMs: Int?
    let proxyMs: Int?
    let firstByteMs: Int?
    let httpTransactionID: String?
    let httpMethod: String?
    let httpURL: String?
    let httpStatus: Int?
    let httpContentType: String?
}

private struct RawMITMTransactionRecord: Decodable, Sendable {
    let id: String
    let method: String
    let scheme: String
    let host: String
    let port: Int
    let path: String
    let url: String?
    let startedAt: Double?
    let endedAt: Double?
    let durationMs: Int?
    let ttfbMs: Int?
    let bytesUp: UInt64?
    let bytesDown: UInt64?
    let status: Int?
    let contentType: String?
    let rule: String?
    let group: String?
    let policy: String?
    let localAddress: String?
    let remoteAddress: String?
    let country: String?
    let processName: String?
    let processPath: String?
    let processPid: Int?
    let notes: [String]?
    let streamID: Int?
    let error: String?
    let hasPreview: Bool?

    var fullURL: String {
        if let url, !url.isEmpty { return url }
        let defaultPort = scheme == "https" ? 443 : 80
        let authority = port == defaultPort ? host : "\(host):\(port)"
        return "\(scheme)://\(authority)\(path)"
    }
}

private struct RawMITMTransactionsEnvelope: Decodable, Sendable {
    let revision: UInt64
    let unchanged: Bool?
    let items: [RawMITMTransactionRecord]?
}

/// 请求记录是运行时数据——进程重启即消失，不该写进 `state.json` 当持久化
/// 状态。这里直接走 `sendProviderMessage`，顺带拿到 NE 现算的瞬时上下行
/// 速率；引用计数 + 窗口可见性联动保证没人看页面或窗口不可见时零轮询。
@MainActor
final class RequestsStore: ObservableObject {
    static let shared = RequestsStore()

    /// 非 @Published：随 revision 原子更新，避免每次 1 秒刷新触发视图重算两遍。
    private(set) var rows: [RequestRow] = []
    /// 实时 MITM HTTP 事务列表（不计入连接级 statusCounts/activeCount，避免概览页重复计数）。
    private(set) var mitmRows: [RequestRow] = []
    /// 当前活跃请求数（与 rows 中 state == .active 严格一致，供概览折线图与连接数共用）。
    private(set) var activeCount: Int = 0
    /// 后台预聚合的状态计数，只在计数真变时发布，供概览卡片 O(1) 订阅。
    @Published private(set) var statusCounts = RequestStatusCounts()
    /// 拓扑结构（来源/规则/策略组/出口）真变时才自增，避免活跃连接 duration 每秒跳动触发拓扑重算。
    @Published private(set) var topologyRevision: UInt64 = 0
    /// 是否已完成至少一次来自 NE 的请求拉取。
    private(set) var hasLoadedOnce: Bool = false
    /// 内容真的变了才自增，供请求页决定要不要重算。
    @Published private(set) var revision: UInt64 = 0

    private var observerCount = 0
    private var mitmObserverCount = 0
    private var timer: Timer?
    private var inFlight = false
    private var lastTopologyFingerprint: UInt64 = 0
    private var endedRowCache: [String: RequestRow] = [:]
    private var lastMITMRevision: UInt64? = nil
    private var endedMITMRowCache: [String: RequestRow] = [:]
    private nonisolated static let jsonDecoder = JSONDecoder()

    private init() {}

    var hasObservers: Bool { observerCount > 0 }

    func addObserver() {
        observerCount += 1
        if observerCount == 1 {
            start()
        }
        refresh()
    }

    func removeObserver() {
        observerCount = max(0, observerCount - 1)
        if observerCount == 0 {
            stop()
        }
    }

    func addMITMObserver() {
        mitmObserverCount += 1
        if mitmObserverCount == 1 {
            lastMITMRevision = nil
            refresh()
        }
    }

    func removeMITMObserver() {
        mitmObserverCount = max(0, mitmObserverCount - 1)
        if mitmObserverCount == 0 {
            lastMITMRevision = nil
        }
    }

    func clearMemoryCache() {
        guard observerCount == 0 else { return }
        if !rows.isEmpty { rows.removeAll() }
        if !mitmRows.isEmpty { mitmRows.removeAll() }
        endedRowCache.removeAll()
        endedMITMRowCache.removeAll()
        lastMITMRevision = nil
        activeCount = 0
        if statusCounts != RequestStatusCounts() { statusCounts = RequestStatusCounts() }
        lastTopologyFingerprint = 0
        hasLoadedOnce = false
    }

    func refresh() {
        guard !inFlight else { return }
        inFlight = true
        let existingEnded = endedRowCache
        let existingEndedMITM = endedMITMRowCache
        let shouldFetchMITM = (mitmObserverCount > 0) && MITMSettings.isEnabled
        let sinceMITMRev = shouldFetchMITM ? lastMITMRevision : nil
        if !MITMSettings.isEnabled && !mitmRows.isEmpty {
            mitmRows.removeAll()
            endedMITMRowCache.removeAll()
            lastMITMRevision = nil
            revision &+= 1
        }
        let box = RefreshDataBox()
        let group = DispatchGroup()

        group.enter()
        MergedTunnel.fetchRequestsData { data in
            box.setRequests(data)
            group.leave()
        }

        if AppAttributionStore.shared.shouldPollInSync {
            group.enter()
            AppAttributionStore.shared.reload {
                group.leave()
            }
        }

        if shouldFetchMITM {
            group.enter()
            MergedTunnel.fetchMITMTransactionsData(sinceRevision: sinceMITMRev) { data in
                box.setMITM(data)
                group.leave()
            }
        }

        group.notify(queue: .main) { [weak self] in
            let (reqData, mitmData) = box.snapshot()
            guard reqData != nil || mitmData != nil else {
                MainActor.assumeIsolated { self?.inFlight = false }
                return
            }
            Task.detached(priority: .utility) { [weak self] in
                let parsed = Self.decodeRefreshPayload(
                    reqData: reqData,
                    mitmData: mitmData,
                    existingEnded: existingEnded,
                    existingEndedMITM: existingEndedMITM
                )
                await MainActor.run { [weak self] in
                    self?.applyRefreshPayload(parsed)
                }
            }
        }
    }

    private struct DecodedRefreshPayload: Sendable {
        let reqDecodedOK: Bool
        let next: [RequestRow]
        let nextEndedCache: [String: RequestRow]
        let counts: RequestStatusCounts
        let topoFP: UInt64
        let nextMITM: [RequestRow]?
        let nextMITMRevision: UInt64?
        let nextEndedMITMCache: [String: RequestRow]?
    }

    private nonisolated static func decodeRefreshPayload(
        reqData: Data?,
        mitmData: Data?,
        existingEnded: [String: RequestRow],
        existingEndedMITM: [String: RequestRow]
    ) -> DecodedRefreshPayload {
        let now = Date().timeIntervalSince1970
        var next: [RequestRow] = []
        var nextEndedCache: [String: RequestRow] = [:]
        var counts = RequestStatusCounts()
        var topoHasher = Hasher()
        var reqDecodedOK = false

        if let reqData,
           let decoded = try? Self.jsonDecoder.decode([RawRequestRecord].self, from: reqData) {
            reqDecodedOK = true
            next.reserveCapacity(decoded.count)
            nextEndedCache.reserveCapacity(min(decoded.count, 512))
            for raw in decoded {
                let row: RequestRow
                let started = raw.startedAt ?? 0
                let port = raw.port ?? 0
                let rowID = "\(started)|\(raw.host)|\(port)"
                if raw.endedAt != nil,
                   let cached = existingEnded[rowID],
                   cached.bytesIn == (raw.bytesIn ?? 0),
                   cached.bytesOut == (raw.bytesOut ?? 0),
                   cached.httpTransactionID == raw.httpTransactionID,
                   cached.statusCode == raw.httpStatus,
                   cached.processName == raw.processName,
                   cached.processPath == raw.processPath,
                   cached.processPid == raw.processPid.map(Int32.init) {
                    row = cached
                } else {
                    row = RequestRow(raw, now: now)
                }
                next.append(row)
                if row.ended {
                    nextEndedCache[row.id] = row
                }
                switch row.state {
                case .active: counts.active += 1
                case .completed: counts.completed += 1
                case .rejected, .blocked: counts.blocked += 1
                case .failed: counts.failed += 1
                }
                topoHasher.combine(row.localAddress ?? "")
                topoHasher.combine(row.rule ?? "")
                topoHasher.combine(row.group ?? "")
                topoHasher.combine(row.exit)
            }
        }
        let topoFP = UInt64(bitPattern: Int64(topoHasher.finalize()))

        var nextMITM: [RequestRow]? = nil
        var nextMITMRevision: UInt64? = nil
        var nextEndedMITMCache: [String: RequestRow]? = nil
        if let mitmData {
            if let env = try? Self.jsonDecoder.decode(RawMITMTransactionsEnvelope.self, from: mitmData) {
                nextMITMRevision = env.revision
                if env.unchanged != true, let items = env.items {
                    var mitmList: [RequestRow] = []
                    var mitmEnded: [String: RequestRow] = [:]
                    mitmList.reserveCapacity(items.count)
                    mitmEnded.reserveCapacity(min(items.count, 256))
                    for raw in items {
                        let key = "mitm|\(raw.id)"
                        let row: RequestRow
                        if raw.endedAt != nil,
                           let cached = existingEndedMITM[key],
                           cached.hasPreview == (raw.hasPreview ?? false),
                           cached.bytesIn == (raw.bytesDown ?? 0),
                           cached.bytesOut == (raw.bytesUp ?? 0),
                           cached.statusCode == raw.status {
                            row = cached
                        } else {
                            row = RequestRow(mitm: raw, now: now)
                        }
                        mitmList.append(row)
                        if row.ended {
                            mitmEnded[row.id] = row
                        }
                    }
                    nextMITM = mitmList
                    nextEndedMITMCache = mitmEnded
                }
            } else if let legacy = try? Self.jsonDecoder.decode([RawMITMTransactionRecord].self, from: mitmData) {
                nextMITM = legacy.map { RequestRow(mitm: $0, now: now) }
            }
        }
        return DecodedRefreshPayload(
            reqDecodedOK: reqDecodedOK,
            next: next,
            nextEndedCache: nextEndedCache,
            counts: counts,
            topoFP: topoFP,
            nextMITM: nextMITM,
            nextMITMRevision: nextMITMRevision,
            nextEndedMITMCache: nextEndedMITMCache
        )
    }

    private func applyRefreshPayload(_ parsed: DecodedRefreshPayload) {
        self.inFlight = false
        self.hasLoadedOnce = true
        var changed = false
        if parsed.reqDecodedOK {
            self.endedRowCache = parsed.nextEndedCache
            if self.activeCount != parsed.counts.active {
                self.activeCount = parsed.counts.active
            }
            if self.statusCounts != parsed.counts {
                self.statusCounts = parsed.counts
            }
            if parsed.next != self.rows {
                self.rows = parsed.next
                changed = true
            }
            if parsed.topoFP != self.lastTopologyFingerprint {
                self.lastTopologyFingerprint = parsed.topoFP
                self.topologyRevision &+= 1
            }
        }
        if let rev = parsed.nextMITMRevision {
            self.lastMITMRevision = rev
        }
        if let endedMITM = parsed.nextEndedMITMCache {
            self.endedMITMRowCache = endedMITM
        }
        if let nextMITM = parsed.nextMITM, nextMITM != self.mitmRows {
            self.mitmRows = nextMITM
            changed = true
        }
        if changed {
            self.revision &+= 1
        }
    }

    private final class RefreshDataBox: @unchecked Sendable {
        private let lock = NSLock()
        private var req: Data?
        private var mitm: Data?
        func setRequests(_ d: Data?) { lock.lock(); req = d; lock.unlock() }
        func setMITM(_ d: Data?) { lock.lock(); mitm = d; lock.unlock() }
        func snapshot() -> (Data?, Data?) { lock.lock(); defer { lock.unlock() }; return (req, mitm) }
    }

    /// 1 秒一次。计时器放 `.default` 模式：滚动跟踪期间不插入主线程工作。
    private func start() {
        guard timer == nil else { return }
        let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.refresh() }
        }
        timer.tolerance = 0.15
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
struct RequestRow: Identifiable, Equatable, Sendable {
    let id: String
    /// NE RequestLog 条目的 UUID（用于按需拉取 `request-events:<uuid>`）。
    let requestUUID: String?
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
    let endedAt: Double
    let startedAtText: String
    let endedAtText: String
    let error: String?
    /// 源地址（本地 IP:端口），连接流向卡片按来源分组
    let localAddress: String?
    /// 本地端口：用来和 helper 的映射表 join（`localAddress` 的端口部分）。
    let localPort: UInt16?
    /// NE 建连时按源端口快照的进程；为空时再回退到 helper 当前映射。
    let processPid: Int32?
    let processName: String?
    let processPath: String?
    /// 命中的规则原文
    let rule: String?
    /// 规则指向的策略组
    let group: String?
    /// 最终出口：节点名或 DIRECT / REJECT
    let exit: String
    /// 是否为实时 MITM HTTP 事务行。
    let isMITM: Bool
    /// MITM 事务 UUID（用于按需拉取详情；明文 HTTP 也复用 `httpTransactionID`）。
    let mitmTransactionID: String?
    /// 任意可解析 HTTP 事务 UUID（MITM HTTPS 或明文 HTTP）。
    let httpTransactionID: String?
    var hasHTTPDetail: Bool { httpTransactionID != nil }
    /// HTTP 方法（GET / POST …）。
    let method: String?
    /// HTTP 响应状态码。
    let statusCode: Int?
    /// 完整 URL（仅 HTTP/MITM 事务行非空）。
    let fullURL: String?
    /// 响应 Content-Type（若有）。
    let contentType: String?
    /// NE 内存预览是否仍可用。
    let hasPreview: Bool
    /// 时序分段（毫秒）。
    let proxyMs: Int?
    let connectMs: Int?
    let firstByteMs: Int?
    /// HTTP 事务备注（如规则改写/截断原因）与 H2 stream ID。
    let notes: [String]
    let streamID: Int?
    /// 预计算小写检索文本，避免每次刷新在主线程重复分配大量临时字符串。
    let searchBlob: String

    fileprivate init(_ r: RawRequestRecord, now: Double) {
        let host = r.host
        let port = r.port ?? 0
        let started = r.startedAt ?? 0
        let endedAt = r.endedAt
        let ended = endedAt != nil
        let rawDuration = max(0, (endedAt ?? now) - started)
        // 活跃连接按整秒量化，避免亚秒抖动触发整表 Equatable 误判。
        let duration = ended ? rawDuration : floor(rawDuration)
        let bytesIn = r.bytesIn ?? 0
        let bytesOut = r.bytesOut ?? 0
        let kind = r.kind ?? ""
        let policy = r.policy
        let group = r.group

        self.id = "\(started)|\(host)|\(port)"
        self.requestUUID = r.id
        self.host = host
        self.port = UInt16(clamping: port)
        self.relayID = r.relayID.flatMap { $0.isEmpty ? nil : $0 }
        self.target = r.httpURL ?? host
        self.remoteText = r.remoteAddress ?? ""
        let normalizedCountry = (r.country?.isEmpty == false) ? r.country!.uppercased() : nil
        self.countryCode = normalizedCountry
        if let code = normalizedCountry {
            let display = Self.countryDisplay(for: code)
            self.countryText = display.name
            self.flagText = display.flag
        } else {
            self.countryText = "—"
            self.flagText = nil
        }
        self.policyText = Self.policyText(policy: policy, group: group, kind: kind)
        self.kindLabel = Self.kindLabel(kind)
        let proto = r.proto ?? ""
        if let m = r.httpMethod, !m.isEmpty {
            self.protoText = proto.uppercased().contains("HTTP") ? proto : "HTTP"
        } else {
            self.protoText = proto.isEmpty ? "—" : proto
        }
        // 进行中的连接用 NE 现算的瞬时速率；已结束的连接没有"当前速度"，
        // 显示「累计字节 / 存续时间」的平均值更有意义。
        let averageIn: Double = rawDuration > 0.2 ? Double(bytesIn) / rawDuration : 0
        let averageOut: Double = rawDuration > 0.2 ? Double(bytesOut) / rawDuration : 0
        let rateIn: Double = ended ? averageIn : (r.rateIn ?? averageIn)
        let rateOut: Double = ended ? averageOut : (r.rateOut ?? averageOut)
        self.downloadRate = rateIn
        self.uploadRate = rateOut
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.downloadRateText = Self.rateText(rateIn)
        self.uploadRateText = Self.rateText(rateOut)
        self.bytesInText = Self.human(bytesIn)
        self.bytesOutText = Self.human(bytesOut)
        let errorText = r.error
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
        self.endedAt = endedAt ?? 0
        self.startedAtText = Self.clockText(started > 0 ? started : nil)
        self.endedAtText = Self.clockText(endedAt)
        self.error = errorText
        self.localAddress = r.localAddress
        self.localPort = Self.port(from: r.localAddress)
        self.processPid = r.processPid.map { Int32($0) }
        self.processName = (r.processName?.isEmpty == false) ? r.processName : nil
        self.processPath = (r.processPath?.isEmpty == false) ? r.processPath : nil
        let rule = r.rule
        self.rule = (rule?.isEmpty ?? true) ? nil : rule
        self.group = group
        self.exit = (policy?.isEmpty == false ? policy! : kind)
        self.isMITM = false
        self.mitmTransactionID = nil
        self.httpTransactionID = r.httpTransactionID
        self.method = r.httpMethod
        self.statusCode = r.httpStatus
        self.fullURL = r.httpURL
        self.contentType = r.httpContentType
        self.hasPreview = (r.httpTransactionID != nil)
        self.proxyMs = r.proxyMs
        self.connectMs = r.connectMs
        self.firstByteMs = r.firstByteMs
        self.notes = []
        self.streamID = nil
        let statusStr = r.httpStatus.map { "\($0) \($0 / 100)xx" } ?? ""
        self.searchBlob = [
            "\(r.httpMethod ?? "") \(self.target)",
            "\(port)",
            self.countryText,
            normalizedCountry ?? "",
            self.processName ?? "",
            self.remoteText,
            self.policyText,
            self.protoText,
            self.kindLabel,
            statusStr,
            r.httpContentType ?? "",
            errorText ?? "",
        ].joined(separator: "\n").lowercased()
    }

    fileprivate init(mitm r: RawMITMTransactionRecord, now: Double) {
        let started = r.startedAt ?? now
        let endedAt = r.endedAt
        let ended = endedAt != nil
        let rawDuration: Double
        if let ms = r.durationMs {
            rawDuration = Double(max(0, ms)) / 1000.0
        } else {
            rawDuration = max(0, (endedAt ?? now) - started)
        }
        let duration = ended ? rawDuration : floor(rawDuration)
        let bytesIn = r.bytesDown ?? 0
        let bytesOut = r.bytesUp ?? 0
        let urlStr = r.fullURL

        self.id = "mitm|\(r.id)"
        self.requestUUID = nil
        self.host = r.host
        self.port = UInt16(clamping: r.port)
        self.relayID = nil
        self.target = urlStr
        self.remoteText = r.remoteAddress ?? r.contentType ?? ""
        let normalizedCountry = (r.country?.isEmpty == false) ? r.country!.uppercased() : nil
        self.countryCode = normalizedCountry
        if let code = normalizedCountry {
            let display = Self.countryDisplay(for: code)
            self.countryText = display.name
            self.flagText = display.flag
        } else {
            self.countryText = "—"
            self.flagText = nil
        }
        self.policyText = Self.policyText(policy: r.policy, group: r.group, kind: "stream")
        self.kindLabel = "MITM"
        if r.streamID != nil {
            self.protoText = "HTTP/2"
        } else {
            let scheme = r.scheme.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            self.protoText = scheme.isEmpty ? "HTTPS" : scheme
        }
        let averageIn: Double = rawDuration > 0.2 ? Double(bytesIn) / rawDuration : 0
        let averageOut: Double = rawDuration > 0.2 ? Double(bytesOut) / rawDuration : 0
        self.downloadRate = averageIn
        self.uploadRate = averageOut
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.downloadRateText = Self.rateText(averageIn)
        self.uploadRateText = Self.rateText(averageOut)
        self.bytesInText = Self.human(bytesIn)
        self.bytesOutText = Self.human(bytesOut)
        let state: State
        if let err = r.error, !err.isEmpty {
            state = (r.status == 403 || err.contains("拒绝") || err.contains("丢弃")) ? .rejected : .failed
        } else if !ended {
            state = .active
        } else if let status = r.status, status >= 500 {
            state = .failed
        } else {
            state = .completed
        }
        self.state = state
        self.duration = duration
        self.durationText = Self.short(duration)
        self.ended = ended
        self.startedAt = started
        self.endedAt = endedAt ?? 0
        self.startedAtText = Self.clockText(started > 0 ? started : nil)
        self.endedAtText = Self.clockText(endedAt)
        self.error = r.error
        self.localAddress = r.localAddress
        self.localPort = Self.port(from: r.localAddress)
        self.processPid = r.processPid.map { Int32($0) }
        self.processName = (r.processName?.isEmpty == false) ? r.processName : nil
        self.processPath = (r.processPath?.isEmpty == false) ? r.processPath : nil
        self.rule = (r.rule?.isEmpty ?? true) ? nil : r.rule
        self.group = r.group
        self.exit = (r.policy?.isEmpty == false) ? r.policy! : "MITM"
        self.isMITM = true
        self.mitmTransactionID = r.id
        self.httpTransactionID = r.id
        self.method = r.method
        self.statusCode = r.status
        self.fullURL = urlStr
        self.contentType = r.contentType
        self.hasPreview = r.hasPreview ?? false
        self.proxyMs = nil
        self.connectMs = nil
        self.firstByteMs = r.ttfbMs
        self.notes = r.notes ?? []
        self.streamID = r.streamID
        let statusStr = r.status.map { "\($0) \($0 / 100)xx" } ?? ""
        self.searchBlob = [
            "\(r.method) \(urlStr)",
            "\(r.port)",
            self.countryText,
            normalizedCountry ?? "",
            self.processName ?? "",
            self.processPath ?? "",
            self.remoteText,
            self.policyText,
            self.protoText,
            self.kindLabel,
            statusStr,
            r.contentType ?? "",
            r.error ?? "",
        ].joined(separator: "\n").lowercased()
    }

    /// HTTP 方法（独立列文本，缺失时显示 `—`）。
    var methodText: String {
        guard let m = method?.trimmingCharacters(in: .whitespacesAndNewlines), !m.isEmpty else {
            return "—"
        }
        return m.uppercased()
    }

    /// 是否为 UDP / QUIC / STUN / DNS 等基于 UDP 的会话。
    var isUDPSession: Bool {
        let p = protoText.uppercased()
        return p == "UDP" || p == "QUIC" || p == "STUN" || p == "DNS"
            || p.hasPrefix("UDP") || p.hasPrefix("QUIC")
    }

    /// 是否为 HTTP / HTTPS 请求（含明文 HTTP、MITM 事务、HTTPS/TLS 443、HTTP/2、WebSocket）。
    var isHTTPOrHTTPSRequest: Bool {
        if isMITM || hasHTTPDetail { return true }
        if let m = method, !m.isEmpty { return true }
        if let url = fullURL?.lowercased(), url.hasPrefix("http://") || url.hasPrefix("https://") {
            return true
        }
        let p = protoText.uppercased()
        if p == "HTTP" || p == "HTTPS" || p == "HTTP/2" || p == "H2" || p == "HTTP/3" || p == "H3"
            || p == "WS" || p == "WSS" || p.hasPrefix("HTTP") {
            return true
        }
        if !isUDPSession && (p == "TLS" || p == "TCP") && (port == 443 || port == 80) {
            return true
        }
        return false
    }

    /// SSL / TLS 加密与解密状态。
    var sslText: String {
        if isMITM { return "已解密" }
        let p = protoText.uppercased()
        if p.contains("HTTPS") || p.contains("TLS") || p.contains("QUIC") || port == 443 {
            return "TLS"
        }
        if p.hasPrefix("HTTP") || port == 80 {
            return "明文"
        }
        return "—"
    }

    /// 是否触发了改写 / Mock / 脚本修改。
    var isEdited: Bool {
        notes.contains { note in
            let lower = note.lowercased()
            return lower.contains("改写") || lower.contains("重写") || lower.contains("替换")
                || lower.contains("脚本") || lower.contains("mock") || lower.contains("rewrite")
                || lower.contains("script") || lower.contains("断点")
        }
    }

    var editedText: String {
        isEdited ? "已改写" : "—"
    }

    /// 命中的工具或规则摘要（MITM / 改写 / Mock / 脚本 / 拦截 / 命中规则）。
    var toolsText: String {
        var tags: [String] = []
        if isMITM { tags.append("MITM") }
        let joinedNotes = notes.joined(separator: " ").lowercased()
        if joinedNotes.contains("mock") {
            tags.append("Mock")
        }
        if joinedNotes.contains("改写") || joinedNotes.contains("重写") || joinedNotes.contains("rewrite") || joinedNotes.contains("替换") {
            tags.append("改写")
        }
        if joinedNotes.contains("脚本") || joinedNotes.contains("script") {
            tags.append("脚本")
        }
        if state == .rejected || state == .blocked {
            tags.append("拦截")
        }
        if !tags.isEmpty {
            return tags.joined(separator: " · ")
        }
        if let r = rule?.trimmingCharacters(in: .whitespacesAndNewlines), !r.isEmpty {
            return r
        }
        return "—"
    }

    /// 备注与错误说明（优先展示错误信息与事务 notes）。
    var commentText: String {
        var parts: [String] = []
        if let err = error?.trimmingCharacters(in: .whitespacesAndNewlines), !err.isEmpty {
            parts.append(err)
        }
        for n in notes {
            let trimmed = n.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, !parts.contains(trimmed) {
                parts.append(trimmed)
            }
        }
        return parts.isEmpty ? "—" : parts.joined(separator: "；")
    }

    /// 连接对应的 URL：MITM 事务直接返回完整 URL；普通连接按 80/443 拼装。
    var url: URL? {
        if let fullURL, let u = URL(string: fullURL) { return u }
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

    /// 从 `localAddress` 提取源 IP（如 `192.168.1.50:54321` → `192.168.1.50`）。
    var localIP: String? {
        guard let address = localAddress, !address.isEmpty else { return nil }
        if address.hasPrefix("["), let closeBracket = address.firstIndex(of: "]") {
            return String(address[address.index(after: address.startIndex)..<closeBracket])
        }
        if let colon = address.lastIndex(of: ":") {
            return String(address[..<colon])
        }
        return address
    }

    /// 国家名固定用中文。界面文案本身全是中文，跟随系统语言会出现中英混排
    /// ——本机系统语言是 en-US，界面却是中文。
    private static let countryLocale = Locale(identifier: "zh_Hans")
    private static let countryCacheLock = NSLock()
    private nonisolated(unsafe) static var countryDisplayCache: [String: (name: String, flag: String)] = [:]

    private static func countryDisplay(for code: String) -> (name: String, flag: String) {
        countryCacheLock.lock()
        if let hit = countryDisplayCache[code] {
            countryCacheLock.unlock()
            return hit
        }
        countryCacheLock.unlock()
        let name = countryLocale.localizedString(forRegionCode: code) ?? "—"
        let flagStr = flag(code)
        countryCacheLock.lock()
        countryDisplayCache[code] = (name, flagStr)
        countryCacheLock.unlock()
        return (name, flagStr)
    }

    /// 国家代码 → 旗帜 emoji。用区域指示符拼，不需要图片资源。
    private static func flag(_ code: String) -> String {
        let base: UInt32 = 0x1F1E6
        guard code.count == 2 else { return "" }
        var out = ""
        for scalar in code.unicodeScalars {
            guard scalar.value >= 65 && scalar.value <= 90,
                  let v = UnicodeScalar(base + scalar.value - 65) else { return "" }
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

    private static let clockLock = NSLock()
    private nonisolated(unsafe) static let clockFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    private static func clockText(_ ts: Double?) -> String {
        guard let ts, ts > 0 else { return "—" }
        clockLock.lock()
        let str = clockFormatter.string(from: Date(timeIntervalSince1970: ts))
        clockLock.unlock()
        return str
    }
}

/// 数据面诊断面板：直接读 NE 写的 state.json，不经过主 App 猜测。
struct DiagnosticsPane: View {
    @ObservedObject private var stateStore = NEStateStore.shared
    private var state: [String: Any] { stateStore.state }
    @State private var cacheRows: [CacheRow] = []
    @State private var pendingDelete: CacheRow?
    @State private var cacheMessage = ""
    @State private var isExportingDiagnostics = false

    private var metrics: [String: Any] { state["metrics"] as? [String: Any] ?? [:] }
    private var dns: [String: Any] { state["dns"] as? [String: Any] ?? [:] }
    private var stream: [String: Any] { state["stream"] as? [String: Any] ?? [:] }
    private var providers: [String: Any] { state["providers"] as? [String: Any] ?? [:] }
    private var protocolErrors: [String: Any] { state["protocolErrors"] as? [String: Any] ?? [:] }
    private var recentFailureItems: [[String: Any]] { state["recentFailures"] as? [[String: Any]] ?? [] }
    private var recentFailureTextItems: [String] { state["recentFailures"] as? [String] ?? [] }

    private var openFDsText: String {
        if let n = state["openFDs"] as? Int {
            return "\(n)"
        }
        if let n = state["openFDs"] as? NSNumber {
            return "\(n.intValue)"
        }
        if let dict = state["openFDs"] as? [String: Any] {
            let parts = dict.keys.sorted().map { "\($0): \(dict[$0] ?? "-")" }
            return parts.isEmpty ? "-" : parts.joined(separator: ", ")
        }
        return "-"
    }

    private var sortedRecentFailures: [[String: Any]] {
        let items = recentFailureItems
        guard !items.isEmpty else { return [] }
        let hasTS = items.contains { ($0["ts"] as? Double) != nil || ($0["timestamp"] as? Double) != nil }
        if hasTS {
            return Array(items.sorted {
                let lhs = ($0["ts"] as? Double) ?? ($0["timestamp"] as? Double) ?? 0
                let rhs = ($1["ts"] as? Double) ?? ($1["timestamp"] as? Double) ?? 0
                return lhs > rhs
            }.prefix(10))
        }
        return Array(items.suffix(10).reversed())
    }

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
                LabeledContent("网络配置版本", value: "\(state["networkGeneration"] ?? "-")")
                LabeledContent("代理接管生效", value: state["proxyTakeoverApplied"] as? Bool == true ? "是" : "否")
            }
            Section("数据面") {
                LabeledContent("虚拟 IP 池（Fake-IP）", value: "\(metrics["fakeIPCount"] ?? "-")")
                LabeledContent("虚拟 NAT 映射表", value: "\(metrics["fakeNATCount"] ?? "-")")
                LabeledContent("入站包", value: "\(metrics["inboundPackets"] ?? "-")")
                LabeledContent("出站包", value: "\(metrics["outboundPackets"] ?? "-")")
                LabeledContent("活跃 TCP", value: "\(stream["activeTcpConnections"] ?? "-")")
                LabeledContent("活跃 UDP", value: "\(stream["activeUDPFlows"] ?? "-")")
                LabeledContent("打开 FD 数", value: openFDsText)
            }
            Section("协议异常统计") {
                if protocolErrors.isEmpty {
                    Text("暂无协议异常").foregroundStyle(.secondary)
                } else {
                    ForEach(protocolErrors.keys.sorted(), id: \.self) { proto in
                        if let detail = protocolErrors[proto] as? [String: Any] {
                            let total = (detail["total"] as? NSNumber)?.intValue ?? 0
                            let stages = detail["stages"] as? [String: Any] ?? [:]
                            let stageText = stages.keys.sorted().map { s in
                                "\(s)=\((stages[s] as? NSNumber)?.intValue ?? 0)"
                            }.joined(separator: " · ")
                            let lastStage = (detail["lastStage"] as? String) ?? ""
                            let lastError = (detail["lastError"] as? String) ?? ""
                            VStack(alignment: .leading, spacing: 2) {
                                LabeledContent(proto.uppercased(), value: "\(total) 次")
                                if !stageText.isEmpty {
                                    Text(stageText)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                if !lastError.isEmpty {
                                    Text(lastStage.isEmpty ? lastError : "[\(lastStage)] \(lastError)")
                                        .font(.caption)
                                        .foregroundStyle(.orange)
                                        .lineLimit(2)
                                }
                            }
                        } else {
                            LabeledContent(proto.uppercased(), value: "\(protocolErrors[proto] ?? 0)")
                        }
                    }
                }
            }
            Section("最近失败连接") {
                let failures = sortedRecentFailures
                if !failures.isEmpty {
                    ForEach(Array(failures.enumerated()), id: \.offset) { _, item in
                        VStack(alignment: .leading, spacing: 2) {
                            let target = (item["host"] as? String)
                                ?? (item["target"] as? String)
                                ?? (item["addr"] as? String)
                                ?? "-"
                            let proto = (item["proto"] as? String)
                                ?? (item["protocol"] as? String)
                                ?? (item["network"] as? String)
                                ?? ""
                            let outbound = (item["policy"] as? String)
                                ?? (item["outbound"] as? String)
                                ?? (item["proxy"] as? String)
                                ?? ""
                            let reason = (item["error"] as? String)
                                ?? (item["reason"] as? String)
                                ?? (item["message"] as? String)
                                ?? "未知错误"
                            let tsVal = (item["ts"] as? Double) ?? (item["timestamp"] as? Double)
                            let timeStr = (item["time"] as? String) ?? Self.failureClockText(tsVal)
                            HStack(spacing: 6) {
                                Text(target)
                                    .font(.callout.monospaced())
                                    .lineLimit(1)
                                if !proto.isEmpty {
                                    Text(proto.uppercased())
                                        .font(.caption2)
                                        .padding(.horizontal, 4)
                                        .padding(.vertical, 1)
                                        .background(.quaternary, in: RoundedRectangle(cornerRadius: 4))
                                }
                                if !outbound.isEmpty {
                                    Text(outbound)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if !timeStr.isEmpty {
                                    Text(timeStr)
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Text(reason)
                                .font(.caption)
                                .foregroundStyle(.red)
                                .lineLimit(2)
                        }
                    }
                } else if !recentFailureTextItems.isEmpty {
                    ForEach(Array(recentFailureTextItems.suffix(10).reversed().enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption.monospaced())
                            .foregroundStyle(.red)
                            .lineLimit(2)
                    }
                } else {
                    Text("暂无失败记录").foregroundStyle(.secondary)
                }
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
            Section("订阅与规则集缓存") {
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
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    DiagnosticBundleExporter.presentSavePanelAndExport(
                        onStart: { isExportingDiagnostics = true },
                        onFinish: { _ in isExportingDiagnostics = false }
                    )
                } label: {
                    if isExportingDiagnostics {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Label("导出诊断包…", systemImage: "square.and.arrow.up")
                    }
                }
                .disabled(isExportingDiagnostics)
                .help("导出脱敏后的三端日志、运行状态与环境快照（.zip）")
            }
        }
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

    private static func failureClockText(_ ts: Double?) -> String {
        guard let ts, ts > 0 else { return "" }
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f.string(from: Date(timeIntervalSince1970: ts))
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
