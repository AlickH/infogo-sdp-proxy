import SwiftUI

/// 日志页：聚合 App 侧的 SDP / Tailscale 日志与扩展落盘日志，
/// 支持按来源筛选、按关键字搜索。WG 等其它引擎的日志在扩展来源下按 tag 区分。
///
/// 与「最近请求」「规则」同一种形态：整页由 `Table` 承载，列头排序与列的
/// 显隐交给系统表格。日志可能上千行，按列对齐比整段等宽文本更容易扫读，
/// 时间列也让「这条是什么时候出的」一眼可见。
struct LogsPane: View {
    @ObservedObject var store = LogStore.shared

    /// 选中的来源；空集表示全部
    @State private var selectedSources: Set<String> = []
    /// 搜索词。搜索框本身由系统 searchable 渲染在标题栏，
    /// 展开/收起也归系统管，这里只接收关键字。
    @Binding var search: String
    /// 列的显示与顺序。系统表格自带这套交互（拖动列头排序、表头右键隐藏列），
    /// 状态放在 SceneStorage 里，随窗口恢复。
    @SceneStorage("sdp.logs.columnCustomization")
    private var columnCustomization = TableColumnCustomization<LogEntry>()
    /// 默认最新在前；点列头按列排序。
    @State private var sortOrder: [KeyPathComparator<LogEntry>] = [
        KeyPathComparator(\LogEntry.sortTime, order: .reverse),
    ]
    /// 缓存过滤排序结果，避免视图因无关状态重绘时每次同步重排上千行日志。
    @State private var displayedRows: [LogEntry] = []

    var body: some View {
        VStack(spacing: 0) {
            filterBar

            if displayedRows.isEmpty {
                emptyState
            } else {
                // 表格而不是整段文本：日志最多上千行，Table 背后是 NSTableView，
                // 只为可见行建视图，列头和排序也是系统给的。
                Table(displayedRows, sortOrder: $sortOrder,
                      columnCustomization: $columnCustomization) {
                    TableColumn("时间", value: \.sortTime) { timeCell($0) }
                        .width(min: 62, ideal: 76)
                        .customizationID(LogColumn.time.rawValue)
                    TableColumn("来源", value: \.displaySource) { sourceCell($0) }
                        .width(min: 68, ideal: 100)
                        .customizationID(LogColumn.source.rawValue)
                    TableColumn("类型", value: \.tag) { tagCell($0) }
                        .width(min: 56, ideal: 112)
                        .customizationID(LogColumn.tag.rawValue)
                    TableColumn("内容") { textCell($0) }
                        .width(min: 320, ideal: 760)
                        .customizationID(LogColumn.text.rawValue)
                }
            }

            footer(count: displayedRows.count)
        }
        .onAppear {
            // 只有日志页可见时才允许 LogStore 读文件、解析
            LogStore.shared.isVisible = true
            recomputeDisplayedRows()
        }
        .onDisappear { LogStore.shared.isVisible = false }
        .onChange(of: store.entries) { _, _ in recomputeDisplayedRows() }
        .onChange(of: selectedSources) { _, _ in recomputeDisplayedRows() }
        .onChange(of: search) { _, _ in recomputeDisplayedRows() }
        .onChange(of: sortOrder) { _, _ in recomputeDisplayedRows() }
    }

    private func recomputeDisplayedRows() {
        displayedRows = filtered.sorted(using: sortOrder)
    }

    // MARK: - 顶部

    private var filterBar: some View {
        // 标签一行放不下时**换行**，不压缩文字。
        // 之前是 HStack：标签一多（ne:rule / ne:hysteria…）就相互挤压，
        // 文字被系统按字符折断，显示成 "hyst eria"。
        FlowLayout(spacing: 6) {
            // 来源筛选：点一下切换
            ForEach(store.sources, id: \.self) { src in
                let on = selectedSources.isEmpty || selectedSources.contains(src)
                Button {
                    if selectedSources.isEmpty {
                        selectedSources = [src]
                    } else if selectedSources.contains(src) {
                        selectedSources.remove(src)
                    } else {
                        selectedSources.insert(src)
                    }
                } label: {
                    Text(label(src))
                        .font(.system(size: 10))
                        // 标签内容永不被压缩：`.fixedSize()` 让 Text 取
                        // 自身固有宽度，容器装不下时由 FlowLayout 换行。
                        // 反过来（让标签缩）会出现 "hyst eria" 这种断字。
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(on ? Color.accentColor.opacity(0.18)
                                       : Color.secondary.opacity(0.08))
                        .foregroundColor(on ? .accentColor : .secondary)
                        .clipShape(Capsule())
                }
                .buttonStyle(.plain)
            }

            if !selectedSources.isEmpty {
                Button {
                    selectedSources = []
                } label: {
                    Text("全部").font(.system(size: 10)).foregroundColor(.secondary)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 10)
    }

    /// 表格底部的一行统计，与规则页一致。
    private func footer(count: Int) -> some View {
        HStack(spacing: 0) {
            Text(store.entries.isEmpty ? "暂无日志" : "\(count) 行")
                .font(.footnote)
                .foregroundStyle(.secondary)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 8)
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
            Text(store.entries.isEmpty
                 ? "各模块运行时的日志会汇总到这里"
                 : "换个来源或关键字再试")
                .font(.caption)
                .foregroundStyle(.tertiary)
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

    private func sourceCell(_ e: LogEntry) -> some View {
        Text(label(e.source))
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(color(e.source))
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
            .textSelection(.enabled)
            .lineLimit(1)
            .truncationMode(.tail)
    }

    // MARK: - 过滤

    private var filtered: [LogEntry] {
        let q = search.trimmingCharacters(in: .whitespaces)
        var plainSources = Set<String>()
        var tagPairs: [(source: String, tag: String)] = []
        for f in selectedSources {
            if let colon = f.firstIndex(of: ":") {
                tagPairs.append((String(f[..<colon]), String(f[f.index(after: colon)...])))
            } else {
                plainSources.insert(f)
            }
        }
        let hasSourceFilter = !plainSources.isEmpty || !tagPairs.isEmpty
        return store.entries.filter { e in
            if hasSourceFilter {
                let matched = plainSources.contains(e.source)
                    || tagPairs.contains(where: { $0.source == e.source && $0.tag == e.tag })
                if !matched { return false }
            }
            guard !q.isEmpty else { return true }
            return e.text.localizedCaseInsensitiveContains(q)
                || e.tag.localizedCaseInsensitiveContains(q)
                || e.displaySource.localizedCaseInsensitiveContains(q)
                || e.timeText.localizedCaseInsensitiveContains(q)
        }
    }

    /// 引擎标签取自配置里该类型的节点名：配置里叫「WG」就显示 WG，
    /// 没有该类节点时退回类型名。早先这里写死 SDP/WireGuard/Tailscale，
    /// 用户改了节点名日志里还是旧名。
    private func label(_ src: String) -> String {
        if src == "ne" { return "扩展" }
        if src.hasPrefix("ne:") { return String(src.dropFirst(3)) }
        let names = AppModel.engineNodeNames(for: src)
        if !names.isEmpty { return names.joined(separator: "/") }
        return AppModel.kindTitle(src)
    }

    /// 颜色按类型稳定分配，不依赖具体节点名
    private func color(_ src: String) -> Color {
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
    case time, source, tag, text
}

/// 流式布局：子视图按行排列，一行放不下就换到下一行。
///
/// 用系统 `Layout` 协议而不是自己算 GeometryReader——后者拿不到子视图的
/// 固有尺寸，也无法参与 SwiftUI 的测量缓存。
///
/// 存在的理由：筛选标签会随日志来源增多（sdp/wg/ts/dns/rule/proxy/
/// hysteria/token…），用 HStack 时它们相互挤压，文字被按字符折断
/// （"hyst eria"）。这里让每个标签保持固有宽度、装不下就换行。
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
