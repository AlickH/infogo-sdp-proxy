import SwiftUI
import AppKit

/// 日志级别与来源/模块多选筛选模型，由表格容器、工具栏筛选菜单与底部状态栏共享。
@MainActor
private final class LogsFilterModel: ObservableObject {
    @Published var selectedLevels: Set<LogLevel> = []
    @Published var selectedSources: Set<String> = []
    @Published private(set) var availableSources: [String] = ["app", "event", "ts", "ne"]

    var isOnlyEventSelected: Bool {
        selectedSources == ["event"]
    }

    func toggleEventOnly() {
        if isOnlyEventSelected {
            selectedSources.removeAll()
        } else {
            selectedSources = ["event"]
        }
    }

    var hasActiveSourceFilter: Bool {
        !selectedSources.isEmpty
    }

    var hasActiveLevelFilter: Bool {
        !selectedLevels.isEmpty
    }

    var hasActiveFilter: Bool {
        hasActiveSourceFilter || hasActiveLevelFilter
    }

    func toggleLevel(_ level: LogLevel) {
        if selectedLevels.contains(level) {
            selectedLevels.remove(level)
        } else {
            selectedLevels.insert(level)
        }
    }

    func toggleSource(_ src: String) {
        if selectedSources.contains(src) {
            selectedSources.remove(src)
        } else {
            selectedSources.insert(src)
        }
    }

    func clearSources() {
        if !selectedSources.isEmpty {
            selectedSources.removeAll()
        }
    }

    func clearLevels() {
        if !selectedLevels.isEmpty {
            selectedLevels.removeAll()
        }
    }

    func clearAll() {
        clearSources()
        clearLevels()
    }

    func updateAvailableSources(_ sources: [String]) {
        if availableSources != sources {
            availableSources = sources
        }
    }
}

private struct LogsLevelCounts: Equatable {
    let all: Int
    let verbose: Int
    let info: Int
    let notice: Int
    let warning: Int
    let error: Int

    static let empty = LogsLevelCounts(all: 0, verbose: 0, info: 0, notice: 0, warning: 0, error: 0)
}

@MainActor
private final class LogsStatusBarModel: ObservableObject {
    @Published var counts: LogsLevelCounts = .empty
    @Published var visibleCount: Int = 0
    @Published var isSearchActive: Bool = false

    func update(counts: LogsLevelCounts, visibleCount: Int, isSearchActive: Bool) {
        if self.counts != counts { self.counts = counts }
        if self.visibleCount != visibleCount { self.visibleCount = visibleCount }
        if self.isSearchActive != isSearchActive { self.isSearchActive = isSearchActive }
    }
}

/// 日志页外壳：不直接观察 LogStore，避免日志刷新牵连工具栏重估。
struct LogsPane: View {
    @Binding var search: String
    @State private var filterModel = LogsFilterModel()
    @State private var statusModel = LogsStatusBarModel()

    var body: some View {
        VStack(spacing: 0) {
            LogsTableContainer(
                filterModel: filterModel,
                statusModel: statusModel,
                search: search
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            LogsStatusBarLeaf(
                statusModel: statusModel,
                filterModel: filterModel
            )
        }
        .clipped()
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                LogsEventQuickFilterLeaf(filterModel: filterModel)
                LogsFilterToolbarLeaf(filterModel: filterModel)
                LogsExportDiagnosticsLeaf()
            }
        }
    }
}

private struct LogsEventQuickFilterLeaf: View {
    @ObservedObject var filterModel: LogsFilterModel

    var body: some View {
        Button {
            filterModel.toggleEventOnly()
        } label: {
            Label(
                "事件",
                systemImage: filterModel.isOnlyEventSelected ? "bolt.circle.fill" : "bolt.circle"
            )
            .foregroundStyle(filterModel.isOnlyEventSelected ? Color.accentColor : Color.primary)
        }
        .help(filterModel.isOnlyEventSelected ? "已仅显示关键事件，点击恢复全部来源" : "一键仅看关键事件（event）")
        .transaction { $0.animation = nil }
    }
}

private struct LogsExportDiagnosticsLeaf: View {
    @State private var isExporting = false

    var body: some View {
        Button {
            DiagnosticBundleExporter.presentSavePanelAndExport(
                onStart: { isExporting = true },
                onFinish: { _ in isExporting = false }
            )
        } label: {
            if isExporting {
                ProgressView()
                    .controlSize(.small)
            } else {
                Label("导出诊断包…", systemImage: "square.and.arrow.up")
            }
        }
        .disabled(isExporting)
        .help("导出脱敏后的三端日志、运行状态与环境快照（.zip）")
        .transaction { $0.animation = nil }
    }
}

// MARK: - 工具栏多选筛选按钮与原生 NSMenu（与请求页 RequestsFilterToolbarLeaf 一致）

private struct LogsFilterToolbarLeaf: View {
    @ObservedObject var filterModel: LogsFilterModel
    @StateObject private var presenter = LogsFilterMenuPresenter()

    private var helpText: String {
        guard filterModel.hasActiveSourceFilter else { return "按来源或模块筛选日志（支持多选）" }
        let names = filterModel.selectedSources.sorted().map(LogsDisplayHelper.label(for:))
        return "当前筛选：\(names.joined(separator: " · "))"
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
        .background(LogsFilterMenuAnchor(presenter: presenter))
        .help(helpText)
        .transaction { $0.animation = nil }
    }
}

private struct LogsFilterMenuAnchor: NSViewRepresentable {
    let presenter: LogsFilterMenuPresenter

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
private final class LogsFilterMenuPresenter: NSObject, ObservableObject {
    weak var anchorView: NSView?
    private weak var activeFilterModel: LogsFilterModel?

    private static let symbolConfig = NSImage.SymbolConfiguration(pointSize: 12.5, weight: .regular)

    private static func fixedWidthMenuIcon(_ symbolName: String, appearance: NSAppearance) -> NSImage? {
        guard let raw = (NSImage(systemSymbolName: symbolName, accessibilityDescription: nil)
            ?? NSImage(systemSymbolName: "tag", accessibilityDescription: nil))?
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

    func present(filterModel: LogsFilterModel) {
        guard let anchor = anchorView else { return }
        activeFilterModel = filterModel
        let appearance = anchor.effectiveAppearance

        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.showsStateColumn = true

        if filterModel.hasActiveSourceFilter {
            menu.addItem(makeMenuItem(
                title: "清除筛选（显示全部）",
                symbol: "xmark.circle",
                appearance: appearance,
                action: #selector(clearSources)
            ))
            menu.addItem(.separator())
        }

        let topSources = filterModel.availableSources.filter { !$0.contains(":") }
        let tagSources = filterModel.availableSources.filter { $0.contains(":") }

        menu.addItem(NSMenuItem.sectionHeader(title: "来源（可多选）"))
        menu.addItem(makeMenuItem(
            title: "全部来源",
            symbol: "rectangle.grid.2x2",
            appearance: appearance,
            action: #selector(clearSources),
            selected: !filterModel.hasActiveSourceFilter
        ))
        for src in topSources {
            menu.addItem(makeMenuItem(
                title: LogsDisplayHelper.label(for: src),
                symbol: LogsDisplayHelper.symbol(for: src),
                appearance: appearance,
                action: #selector(toggleSource(_:)),
                representedObject: src,
                selected: filterModel.selectedSources.contains(src)
            ))
        }

        if !tagSources.isEmpty {
            menu.addItem(.separator())
            menu.addItem(NSMenuItem.sectionHeader(title: "核心模块（可多选）"))
            for src in tagSources {
                menu.addItem(makeMenuItem(
                    title: LogsDisplayHelper.label(for: src),
                    symbol: "tag",
                    appearance: appearance,
                    action: #selector(toggleSource(_:)),
                    representedObject: src,
                    selected: filterModel.selectedSources.contains(src)
                ))
            }
        }

        let origin = NSPoint(x: 0, y: anchor.bounds.height + 6)
        menu.popUp(positioning: nil, at: origin, in: anchor)
    }

    @objc private func clearSources() {
        activeFilterModel?.clearSources()
    }

    @objc private func toggleSource(_ sender: NSMenuItem) {
        guard let src = sender.representedObject as? String else { return }
        activeFilterModel?.toggleSource(src)
    }
}

// MARK: - 表格容器

private struct LogsTableContainer: View {
    @ObservedObject var filterModel: LogsFilterModel
    let statusModel: LogsStatusBarModel
    let search: String

    @ObservedObject private var store = LogStore.shared
    @SceneStorage("flame.logs.columnCustomization")
    private var columnCustomization = TableColumnCustomization<LogEntry>()
    @State private var sortOrder: [KeyPathComparator<LogEntry>] = [
        KeyPathComparator(\LogEntry.sortTime, order: .reverse),
    ]
    @State private var displayedRows: [LogEntry] = []
    @State private var sourceLabels: [String: String] = [:]

    var body: some View {
        // 始终保持 Table 挂载，空态用 overlay 覆盖：
        // 避免在「0 行 ↔ 数百行」之间反复销毁和重建整张 NSTableView 导致取消筛选时卡顿。
        Table(displayedRows, sortOrder: $sortOrder,
              columnCustomization: $columnCustomization) {
            TableColumn("时间", value: \.sortTime) { timeCell($0) }
                .width(min: 62, ideal: 76)
                .customizationID(LogColumn.time.rawValue)
            TableColumn("级别", value: \.level) { levelCell($0) }
                .width(min: 58, ideal: 72)
                .customizationID(LogColumn.level.rawValue)
            TableColumn("来源", value: \.displaySource) { sourceCell($0) }
                .width(min: 64, ideal: 92)
                .customizationID(LogColumn.source.rawValue)
            TableColumn("类型", value: \.tag) { tagCell($0) }
                .width(min: 56, ideal: 104)
                .customizationID(LogColumn.tag.rawValue)
            TableColumn("内容") { textCell($0) }
                .width(min: 320, ideal: 740)
                .customizationID(LogColumn.text.rawValue)
        }
        .transaction { $0.animation = nil }
        .overlay {
            if displayedRows.isEmpty {
                emptyState
                    .background(Color(nsColor: .controlBackgroundColor))
            }
        }
        .onAppear {
            LogStore.shared.isVisible = true
            filterModel.updateAvailableSources(store.sources)
            recomputeDisplayedRows()
        }
        .onDisappear { LogStore.shared.isVisible = false }
        .onChange(of: store.entries) { _, _ in recomputeDisplayedRows() }
        .onChange(of: store.sources) { _, newSources in
            filterModel.updateAvailableSources(newSources)
        }
        .onChange(of: filterModel.selectedLevels) { _, _ in recomputeDisplayedRows() }
        .onChange(of: filterModel.selectedSources) { _, _ in recomputeDisplayedRows() }
        .onChange(of: search) { _, _ in recomputeDisplayedRows() }
        .onChange(of: sortOrder) { _, _ in recomputeDisplayedRows() }
    }

    private func recomputeDisplayedRows() {
        let q = search.trimmingCharacters(in: .whitespaces)
        var plainSources = Set<String>()
        var tagPairs: [(source: String, tag: String)] = []
        for f in filterModel.selectedSources {
            if let colon = f.firstIndex(of: ":") {
                tagPairs.append((String(f[..<colon]), String(f[f.index(after: colon)...])))
            } else {
                plainSources.insert(f)
            }
        }
        let hasSourceFilter = !plainSources.isEmpty || !tagPairs.isEmpty
        let selectedLevels = filterModel.selectedLevels

        var verboseCount = 0
        var infoCount = 0
        var noticeCount = 0
        var warnCount = 0
        var errCount = 0
        var uniqueSources = Set<String>()
        for e in store.entries {
            switch e.level {
            case .verbose: verboseCount += 1
            case .info: infoCount += 1
            case .notice: noticeCount += 1
            case .warning: warnCount += 1
            case .error: errCount += 1
            }
            uniqueSources.insert(e.source)
        }
        var labelMap: [String: String] = [:]
        labelMap.reserveCapacity(uniqueSources.count)
        for src in uniqueSources {
            labelMap[src] = LogsDisplayHelper.label(for: src)
        }

        let counts = LogsLevelCounts(
            all: store.entries.count,
            verbose: verboseCount,
            info: infoCount,
            notice: noticeCount,
            warning: warnCount,
            error: errCount
        )

        let filtered = store.entries.filter { e in
            if !selectedLevels.isEmpty && !selectedLevels.contains(e.level) {
                return false
            }
            if hasSourceFilter {
                let matched = plainSources.contains(e.source)
                    || tagPairs.contains(where: { $0.source == e.source && $0.tag == e.tag })
                if !matched { return false }
            }
            guard !q.isEmpty else { return true }
            return e.text.localizedCaseInsensitiveContains(q)
                || e.tag.localizedCaseInsensitiveContains(q)
                || e.displaySource.localizedCaseInsensitiveContains(q)
                || e.level.title.localizedCaseInsensitiveContains(q)
                || e.timeText.localizedCaseInsensitiveContains(q)
        }

        let sorted = filtered.sorted(using: sortOrder)
        var tx = Transaction()
        tx.disablesAnimations = true
        withTransaction(tx) {
            if sourceLabels != labelMap { sourceLabels = labelMap }
            displayedRows = sorted
        }
        statusModel.update(
            counts: counts,
            visibleCount: sorted.count,
            isSearchActive: !q.isEmpty
        )
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            Spacer()
            Image(systemName: "text.alignleft")
                .font(.system(size: 28))
                .foregroundStyle(.tertiary)
            Text(store.entries.isEmpty ? "暂无日志" : "没有匹配的日志")
                .font(.callout)
                .foregroundStyle(.secondary)
            if filterModel.hasActiveFilter {
                HStack(spacing: 8) {
                    if filterModel.hasActiveLevelFilter {
                        Button("显示全部级别") {
                            filterModel.clearLevels()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    if filterModel.hasActiveSourceFilter {
                        Button("清除来源筛选") {
                            filterModel.clearSources()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
                .padding(.top, 4)
            } else {
                Text(store.entries.isEmpty
                     ? "各模块运行时的日志会汇总到这里"
                     : "换个来源、级别或关键字再试")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - 单元格

    private func timeCell(_ e: LogEntry) -> some View {
        Text(e.timeText)
            .font(.system(size: 11, design: .monospaced))
            .monospacedDigit()
            .foregroundStyle(.secondary)
            .lineLimit(1)
    }

    private func levelCell(_ e: LogEntry) -> some View {
        let tint: Color = {
            switch e.level {
            case .verbose: return .secondary
            case .info: return .blue
            case .notice: return .teal
            case .warning: return .orange
            case .error: return .red
            }
        }()
        return HStack(spacing: 4) {
            Image(systemName: e.level.symbol)
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(tint)
            Text(e.level.title)
                .font(.system(size: 11, weight: (e.level == .info || e.level == .verbose) ? .regular : .medium))
                .foregroundStyle(e.level == .info ? Color.primary : tint)
                .lineLimit(1)
        }
    }

    private func sourceCell(_ e: LogEntry) -> some View {
        Text(sourceLabels[e.source] ?? e.displaySource)
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(LogsDisplayHelper.color(for: e.source))
            .lineLimit(1)
    }

    private func tagCell(_ e: LogEntry) -> some View {
        Text(e.tag.isEmpty ? "—" : e.tag)
            .font(.system(size: 11, design: .monospaced))
            .foregroundStyle(e.tag.isEmpty ? .tertiary : .secondary)
            .lineLimit(1)
    }

    private func textCell(_ e: LogEntry) -> some View {
        Text(e.text)
            .font(.system(size: 11, design: .monospaced))
            .foregroundStyle(
                e.level == .error ? Color.red :
                    (e.level == .warning ? Color.orange :
                        (e.level == .notice ? Color.teal :
                            (e.level == .verbose ? Color.secondary : Color.primary)))
            )
            .lineLimit(1)
            .truncationMode(.tail)
            .contextMenu {
                Button("复制内容") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(e.text, forType: .string)
                }
                Button("复制整行") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(e.raw, forType: .string)
                }
            }
    }
}

// MARK: - 底部状态栏（左下角分级标签可直接点击筛选，支持多选）

private struct LogsStatusBarLeaf: View {
    @ObservedObject var statusModel: LogsStatusBarModel
    @ObservedObject var filterModel: LogsFilterModel

    var body: some View {
        let c = statusModel.counts
        let activeSources = filterModel.selectedSources.sorted()
        HStack(spacing: 8) {
            HStack(spacing: 6) {
                if c.verbose > 0 || filterModel.selectedLevels.contains(.verbose) {
                    levelFilterTag(.verbose, count: c.verbose, tint: .gray)
                }
                levelFilterTag(.info, count: c.info, tint: .blue)
                levelFilterTag(.notice, count: c.notice, tint: .teal)
                levelFilterTag(.warning, count: c.warning, tint: .orange)
                levelFilterTag(.error, count: c.error, tint: .red)
            }
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)

            if !activeSources.isEmpty {
                Divider().frame(height: 10)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 5) {
                        ForEach(activeSources, id: \.self) { src in
                            Button {
                                filterModel.toggleSource(src)
                            } label: {
                                HStack(spacing: 3) {
                                    Text(LogsDisplayHelper.label(for: src))
                                    Image(systemName: "xmark")
                                        .font(.system(size: 8, weight: .bold))
                                        .opacity(0.75)
                                }
                                .lineLimit(1)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.accentColor.opacity(0.16), in: Capsule())
                                .foregroundStyle(Color.accentColor)
                            }
                            .buttonStyle(.plain)
                            .help("点击取消筛选「\(LogsDisplayHelper.label(for: src))」")
                        }
                    }
                }
                .frame(maxHeight: 20)
            }

            Spacer(minLength: 6)

            Text((filterModel.hasActiveFilter || statusModel.isSearchActive)
                 ? "显示 \(statusModel.visibleCount) / 共 \(c.all) 行"
                 : "共 \(c.all) 行")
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

    private func levelFilterTag(_ level: LogLevel, count: Int, tint: Color) -> some View {
        let selected = filterModel.selectedLevels.contains(level)
        return Button {
            filterModel.toggleLevel(level)
        } label: {
            HStack(spacing: 4) {
                Circle()
                    .fill(selected ? Color.white : tint)
                    .frame(width: 5, height: 5)
                Text(level.title)
                Text("\(count)")
            }
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(
                selected ? tint : tint.opacity(0.12),
                in: Capsule()
            )
            .foregroundStyle(selected ? Color.white : Color.primary)
        }
        .buttonStyle(.plain)
        .help(selected ? "点击取消筛选「\(level.title)」" : "点击筛选「\(level.title)」日志（可多选）")
    }
}

private enum LogsDisplayHelper {
    @MainActor
    static func label(for src: String) -> String {
        if src == "ne" { return "隧道核心" }
        if src == "app" { return "应用" }
        if src == "event" { return "事件" }
        if src.hasPrefix("ne:") { return String(src.dropFirst(3)) }
        let names = AppModel.engineNodeNames(for: src)
        if !names.isEmpty { return names.joined(separator: "/") }
        return AppModel.kindTitle(src)
    }

    static func symbol(for src: String) -> String {
        switch src {
        case "app": return "app.badge"
        case "event": return "bolt.circle"
        case "sdp": return "shield"
        case "ts": return "point.3.connected.trianglepath.dotted"
        case "ne": return "cpu"
        default: return "tag"
        }
    }

    static func color(for src: String) -> Color {
        switch src {
        case "app": return .indigo
        case "event": return .purple
        case "sdp": return .blue
        case "ts": return .teal
        case "ne": return .orange
        default:
            if src.hasPrefix("ne:") { return .orange }
            return .secondary
        }
    }
}

/// 列的稳定标识：`TableColumnCustomization` 靠它把用户调整过的顺序/显隐
/// 对应回具体列，改了名字等于丢配置。
private enum LogColumn: String {
    case time, level, source, tag, text
}

/// 流式布局：子视图按行排列，一行放不下就换到下一行。
///
/// 用系统 `Layout` 协议而不是自己算 GeometryReader——后者拿不到子视图的
/// 固有尺寸，也无法参与 SwiftUI 的测量缓存。
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    struct Cache {
        var sizes: [CGSize] = []
    }

    func makeCache(subviews: Subviews) -> Cache {
        Cache()
    }

    private func ensureSizes(_ cache: inout Cache, subviews: Subviews) {
        if cache.sizes.count == subviews.count { return }
        cache.sizes = subviews.map { $0.sizeThatFits(.unspecified) }
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews,
                      cache: inout Cache) -> CGSize {
        ensureSizes(&cache, subviews: subviews)
        let maxWidth = proposal.width ?? .infinity
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var widest: CGFloat = 0

        for size in cache.sizes {
            if x > 0, x + size.width > maxWidth {
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            x += size.width + spacing
            widest = max(widest, x - spacing)
            rowHeight = max(rowHeight, size.height)
        }
        return CGSize(width: min(widest, maxWidth), height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize,
                       subviews: Subviews, cache: inout Cache) {
        ensureSizes(&cache, subviews: subviews)
        var x = bounds.minX
        var y = bounds.minY
        var rowHeight: CGFloat = 0

        for (sub, size) in zip(subviews, cache.sizes) {
            if x > bounds.minX, x + size.width > bounds.maxX {
                x = bounds.minX
                y += rowHeight + spacing
                rowHeight = 0
            }
            sub.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
    }
}
