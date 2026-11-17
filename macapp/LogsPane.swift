import SwiftUI

/// 日志页：聚合 SDP / WireGuard / Tailscale / 扩展四个来源，
/// 支持按来源筛选、按关键字搜索。
struct LogsPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = LogStore.shared

    /// 选中的来源；空集表示全部
    @State private var selectedSources: Set<String> = []
    /// 搜索词。搜索框本身由系统 searchable 渲染在标题栏，
    /// 展开/收起也归系统管，这里只接收关键字。
    @Binding var search: String
    @State private var autoScroll = true

    /// 过滤后的整段文本（缓存）。
    ///
    /// 只保存一个字符串而不是 [LogEntry] 数组：界面只渲染一个 Text，
    /// 不需要保留逐行的模型对象，省掉大量小对象的创建与比对。
    @State private var renderedText = ""
    @State private var matchCount = 0

    /// 一次最多渲染多少行。
    ///
    /// 单个 Text 渲染上千行时，文本布局本身就很重（滚动要重新排版），
    /// 所以只显示最新的若干行；数据仍在内存里，搜索也作用于全量。
    private static let maxRenderLines = 300

    private func rebuildText() {
        let q = search.trimmingCharacters(in: .whitespaces)
        let srcs = selectedSources
        var lines: [String] = []
        var matched = 0
        for e in store.entries {
            // 筛选项两种形态：`ne` 表示整个扩展日志，`ne:rule` 只含该 tag。
            if !srcs.isEmpty && !srcs.contains(where: { matches($0, entry: e) }) { continue }
            if !q.isEmpty {
                let hit = e.text.localizedCaseInsensitiveContains(q)
                    || e.tag.localizedCaseInsensitiveContains(q)
                    || e.displaySource.localizedCaseInsensitiveContains(q)
                if !hit { continue }
            }
            matched += 1
            lines.append(line(e))
        }
        matchCount = matched

        // 只渲染尾部若干行（最新的在最后）
        let shown = lines.count > Self.maxRenderLines
            ? Array(lines.suffix(Self.maxRenderLines)) : lines
        var text = shown.joined(separator: "\n")
        if lines.count > Self.maxRenderLines {
            text = "……（仅显示最新 \(Self.maxRenderLines) 行，共 \(matched) 行；"
                 + "用搜索定位更早的内容）\n" + text
        }
        renderedText = lines.isEmpty
            ? (store.entries.isEmpty ? "（暂无日志）"
               : (q.isEmpty ? "（无日志）" : "没有匹配的日志"))
            : text
    }

    var body: some View {
        VStack(spacing: 10) {
            filterBar

            // 用一个 Text 显示整段日志，而不是每行一个视图。
            //
            // 原先用 LazyVStack + 每行一个 Text（还带 .textSelection），
            // 视图数量随行数线性增长，滚动时一帧要布局上百个可选文本视图，
            // 于是「一滚一顿」。原来各页的 LogBox 就是单个 Text +
            // textSelection，长文本由系统内部做布局，滚动很顺。
            ScrollViewReader { proxy in
                ScrollView {
                    Text(renderedText)
                        .font(.system(size: 10, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                        .id("logtail")
                }
                // 固定高度并吃掉剩余空间：日志在框内滚动，页面本身不动。
                // 之前没给高度约束，Text 有多长就撑多高，于是变成整页滚动，
                // 块还会随日志增长无限变长。
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color(nsColor: .textBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .onChange(of: renderedText) { _, _ in
                    guard autoScroll else { return }
                    withAnimation(.easeOut(duration: 0.12)) {
                        proxy.scrollTo("logtail", anchor: .bottom)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .onAppear {
            // 只有日志页可见时才允许 LogStore 读文件、解析
            LogStore.shared.isVisible = true
            rebuildText()
        }
        .onDisappear { LogStore.shared.isVisible = false }
        .onChange(of: store.entries) { _, _ in rebuildText() }
        .onChange(of: selectedSources) { _, _ in rebuildText() }
        .onChange(of: search) { _, _ in rebuildText() }
    }

    private var filterBar: some View {
        VStack(spacing: 8) {
            HStack(spacing: 8) {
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

                Spacer()

                Text("\(matchCount) 行")
                    .font(.system(size: 9)).foregroundColor(.secondary)
                Toggle("自动滚动", isOn: $autoScroll)
                    .toggleStyle(.checkbox).font(.system(size: 10))
                // 刷新按钮只在标题栏保留一份（页面级主按钮统一进工具栏）
            }

        }
    }

    /// 单行日志。
    ///
    /// 原先一行里放了 3 个 Text（来源 / tag / 正文）外加各自的内边距与
    /// 背景，上百行时视图数量很可观。这里合成一个 Text：前缀用等宽
    /// 字符拼好，整体只保留一个可选择文本的视图。
    private func logRow(_ e: LogEntry) -> some View {
        Text(line(e))
            .font(.system(size: 10, design: .monospaced))
            .foregroundColor(.primary.opacity(0.9))
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, 0.5)
    }

    /// 一个筛选项是否命中该行。
    ///
    /// `wg` 这类直接比 source；`ne:rule` 表示「扩展日志里 tag 为 rule 的行」。
    private func matches(_ filter: String, entry e: LogEntry) -> Bool {
        if let colon = filter.firstIndex(of: ":") {
            let source = String(filter[..<colon])
            let tag = String(filter[filter.index(after: colon)...])
            return e.source == source && e.tag == tag
        }
        return e.source == filter
    }

    private func line(_ e: LogEntry) -> String {
        let src = e.displaySource.padding(toLength: 9, withPad: " ", startingAt: 0)
        if e.tag.isEmpty { return src + " " + e.text }
        let tag = e.tag.padding(toLength: 10, withPad: " ", startingAt: 0)
        return src + " " + tag + " " + e.text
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
        case "wg": return .purple
        case "ts": return .teal
        case "ne": return .orange
        default:
            if src.hasPrefix("ne:") { return .orange }
            return .secondary
        }
    }
}
