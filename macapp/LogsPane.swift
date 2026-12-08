import SwiftUI
import AppKit
import Combine

/// 日志级别页签（与请求页工具栏分段控件形态一致）。
private enum LogLevelScope: String, CaseIterable {
    case all = "全部"
    case info = "信息"
    case warning = "警告"
    case error = "错误"
}

@MainActor
private final class LogsLevelScopeModel: ObservableObject {
    @Published var scope: LogLevelScope = .all
}

/// 日志来源 / 模块多选筛选模型，由表格容器、工具栏筛选菜单与底部状态栏共享。
@MainActor
private final class LogsFilterModel: ObservableObject {
    @Published var selectedSources: Set<String> = []
    @Published private(set) var availableSources: [String] = ["sdp", "ts", "ne"]

    var hasActiveFilter: Bool {
        !selectedSources.isEmpty
    }

    func toggle(_ src: String) {
        if selectedSources.contains(src) {
            selectedSources.remove(src)
        } else {
            selectedSources.insert(src)
        }
    }

    func clearAll() {
        if !selectedSources.isEmpty {
            selectedSources.removeAll()
        }
    }

    func updateAvailableSources(_ sources: [String]) {
        if availableSources != sources {
            availableSources = sources
        }
    }
}

private struct LogsLevelCounts: Equatable {
    let all: Int
    let info: Int
    let warning: Int
    let error: Int

    static let empty = LogsLevelCounts(all: 0, info: 0, warning: 0, error: 0)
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

/// 日志页外壳：不观察 LogStore / LogsLevelScopeModel，
/// 切 Tab 与刷新日志不触发 .toolbar 重估，保留 macOS 26 分段控件液态玻璃滑动动画。
struct LogsPane: View {
    @Binding var search: String
    @State private var levelModel = LogsLevelScopeModel()
    @State private var filterModel = LogsFilterModel()
    @State private var statusModel = LogsStatusBarModel()

    var body: some View {
        VStack(spacing: 0) {
            LogsTableContainer(
                levelModel: levelModel,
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
            ToolbarItem(placement: .principal) {
                LogsLevelSegmentedControl(model: levelModel)
            }
            ToolbarItem(placement: .primaryAction) {
                LogsFilterToolbarLeaf(filterModel: filterModel)
            }
        }
    }
}

// MARK: - 工具栏级别分段控件（与请求页 RequestsScopeSegmentedControl 一致）

private struct LogsLevelSegmentedControl: NSViewRepresentable {
    let model: LogsLevelScopeModel

    func makeCoordinator() -> Coordinator {
        Coordinator(model: model)
    }

    func makeNSView(context: Context) -> NSSegmentedControl {
        let labels = LogLevelScope.allCases.map(\.rawValue)
        let control = NSSegmentedControl(
            labels: labels,
            trackingMode: .selectOne,
            target: context.coordinator,
            action: #selector(Coordinator.changed(_:))
        )
        control.segmentStyle = .automatic
        control.selectedSegment = LogLevelScope.allCases.firstIndex(of: model.scope) ?? 0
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
        var model: LogsLevelScopeModel
        private weak var control: NSSegmentedControl?
        private var cancellable: AnyCancellable?

        init(model: LogsLevelScopeModel) {
            self.model = model
        }

        func bind(control: NSSegmentedControl, model: LogsLevelScopeModel) {
            let modelChanged = (self.model !== model)
            let controlChanged = (self.control !== control)
            self.control = control
            guard modelChanged || controlChanged || cancellable == nil else { return }
            self.model = model
            cancellable = model.$scope
                .receive(on: DispatchQueue.main)
                .sink { [weak control] scope in
                    guard let control else { return }
                    let idx = LogLevelScope.allCases.firstIndex(of: scope) ?? 0
                    if control.selectedSegment != idx {
                        control.selectedSegment = idx
                    }
                }
        }

        @objc func changed(_ sender: NSSegmentedControl) {
            let idx = sender.selectedSegment
            guard idx >= 0, idx < LogLevelScope.allCases.count else { return }
            let next = LogLevelScope.allCases[idx]
            guard model.scope != next else { return }
            DispatchQueue.main.async { [weak model] in
                guard let model, model.scope != next else { return }
                model.scope = next
            }
        }
    }
}

// MARK: - 工具栏多选筛选按钮与原生 NSMenu（与请求页 RequestsFilterToolbarLeaf 一致）

private struct LogsFilterToolbarLeaf: View {
    @ObservedObject var filterModel: LogsFilterModel
    @StateObject private var presenter = LogsFilterMenuPresenter()

    private var helpText: String {
        guard filterModel.hasActiveFilter else { return "按来源或模块筛选日志（支持多选）" }
        let names = filterModel.selectedSources.sorted().map(LogsDisplayHelper.label(for:))
        return "当前筛选：\(names.joined(separator: " · "))"
    }

    var body: some View {
        Button {
            presenter.present(filterModel: filterModel)
        } label: {
            Label(
                "筛选",
                systemImage: filterModel.hasActiveFilter
                    ? "line.3.horizontal.decrease.circle.fill"
                    : "line.3.horizontal.decrease.circle"
            )
            .foregroundStyle(filterModel.hasActiveFilter ? Color.accentColor : Color.primary)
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

        if filterModel.hasActiveFilter {
            menu.addItem(makeMenuItem(
                title: "清除筛选（显示全部）",
                symbol: "xmark.circle",
                appearance: appearance,
                action: #selector(clearAll)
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
            action: #selector(clearAll),
            selected: !filterModel.hasActiveFilter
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
            menu.addItem(NSMenuItem.sectionHeader(title: "扩展模块（可多选）"))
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

    @objc private func clearAll() {
        activeFilterModel?.clearAll()
    }

    @objc private func toggleSource(_ sender: NSMenuItem) {
        guard let src = sender.representedObject as? String else { return }
        activeFilterModel?.toggle(src)
    }
}

// MARK: - 表格容器

private struct LogsTableContainer: View {
    @ObservedObject var levelModel: LogsLevelScopeModel
    @ObservedObject var filterModel: LogsFilterModel
    let statusModel: LogsStatusBarModel
    let search: String

    @ObservedObject private var store = LogStore.shared
    @SceneStorage("sdp.logs.columnCustomization")
    private var columnCustomization = TableColumnCustomization<LogEntry>()
    @State private var sortOrder: [KeyPathComparator<LogEntry>] = [
        KeyPathComparator(\LogEntry.sortTime, order: .reverse),
    ]
    @State private var displayedRows: [LogEntry] = []

    var body: some View {
        Group {
            if displayedRows.isEmpty {
                emptyState
            } else {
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
        .onChange(of: levelModel.scope) { _, _ in recomputeDisplayedRows() }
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

        var infoCount = 0
        var warnCount = 0
        var errCount = 0
        for e in store.entries {
            switch e.level {
            case .info: infoCount += 1
            case .warning: warnCount += 1
            case .error: errCount += 1
            }
        }
        let counts = LogsLevelCounts(
            all: store.entries.count,
            info: infoCount,
            warning: warnCount,
            error: errCount
        )

        let scope = levelModel.scope
        let filtered = store.entries.filter { e in
            switch scope {
            case .all: break
            case .info: if e.level != .info { return false }
            case .warning: if e.level != .warning { return false }
            case .error: if e.level != .error { return false }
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
        displayedRows = sorted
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
            if filterModel.hasActiveFilter || levelModel.scope != .all {
                HStack(spacing: 8) {
                    if levelModel.scope != .all {
                        Button("查看全部级别") {
                            levelModel.scope = .all
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    if filterModel.hasActiveFilter {
                        Button("清除来源筛选") {
                            filterModel.clearAll()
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
            case .info: return .blue
            case .warning: return .orange
            case .error: return .red
            }
        }()
        return HStack(spacing: 4) {
            Image(systemName: e.level.symbol)
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(tint)
            Text(e.level.title)
                .font(.system(size: 11, weight: e.level == .info ? .regular : .medium))
                .foregroundStyle(e.level == .info ? Color.primary : tint)
                .lineLimit(1)
        }
    }

    private func sourceCell(_ e: LogEntry) -> some View {
        Text(LogsDisplayHelper.label(for: e.source))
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
            .foregroundStyle(e.level == .error ? Color.red : (e.level == .warning ? Color.orange : Color.primary))
            .textSelection(.enabled)
            .lineLimit(1)
            .truncationMode(.tail)
    }
}

// MARK: - 底部状态栏（与请求页 RequestsStatusBarLeaf 一致）

private struct LogsStatusBarLeaf: View {
    @ObservedObject var statusModel: LogsStatusBarModel
    @ObservedObject var filterModel: LogsFilterModel

    var body: some View {
        let c = statusModel.counts
        let activeFilters = filterModel.selectedSources.sorted()
        HStack(spacing: 10) {
            HStack(spacing: 10) {
                countText("信息", c.info, .blue)
                countText("警告", c.warning, .orange)
                countText("错误", c.error, .red)
            }
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)

            if !activeFilters.isEmpty {
                Divider().frame(height: 10)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 5) {
                        ForEach(activeFilters, id: \.self) { src in
                            Button {
                                filterModel.toggle(src)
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

            Text((filterModel.hasActiveFilter || statusModel.isSearchActive || statusModel.visibleCount != c.all)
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

    private func countText(_ label: String, _ value: Int, _ tint: Color) -> some View {
        HStack(spacing: 4) {
            Circle().fill(tint).frame(width: 5, height: 5)
            Text(label).foregroundStyle(.secondary)
            Text("\(value)").foregroundStyle(.primary)
        }
    }
}

private enum LogsDisplayHelper {
    @MainActor
    static func label(for src: String) -> String {
        if src == "ne" { return "扩展" }
        if src.hasPrefix("ne:") { return String(src.dropFirst(3)) }
        let names = AppModel.engineNodeNames(for: src)
        if !names.isEmpty { return names.joined(separator: "/") }
        return AppModel.kindTitle(src)
    }

    static func symbol(for src: String) -> String {
        switch src {
        case "sdp": return "shield"
        case "ts": return "point.3.connected.trianglepath.dotted"
        case "ne": return "cpu"
        default: return "tag"
        }
    }

    static func color(for src: String) -> Color {
        switch src {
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
