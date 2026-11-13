import SwiftUI

/// 日志页：聚合 SDP / WireGuard / Tailscale / 扩展四个来源，
/// 支持按来源筛选、按关键字搜索。
struct LogsPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = LogStore.shared

    /// 选中的来源；空集表示全部
    @State private var selectedSources: Set<String> = []
    @State private var search = ""
    @State private var autoScroll = true

    private var filtered: [LogEntry] {
        let q = search.trimmingCharacters(in: .whitespaces)
        return store.entries.filter { e in
            if !selectedSources.isEmpty && !selectedSources.contains(e.source) { return false }
            if q.isEmpty { return true }
            // 正文、tag、来源名都参与匹配，便于「搜 wg」也能命中
            return e.text.localizedCaseInsensitiveContains(q)
                || e.tag.localizedCaseInsensitiveContains(q)
                || e.displaySource.localizedCaseInsensitiveContains(q)
        }
    }

    var body: some View {
        VStack(spacing: 10) {
            filterBar

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 1) {
                        if filtered.isEmpty {
                            Text(search.isEmpty ? "暂无日志" : "没有匹配的日志")
                                .font(.system(size: 11)).foregroundColor(.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.top, 8)
                        } else {
                            ForEach(filtered) { e in
                                logRow(e).id(e.id)
                            }
                        }
                    }
                    .padding(10)
                }
                .background(Color(nsColor: .textBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .onChange(of: filtered.count) { _, _ in
                    guard autoScroll, let last = filtered.last else { return }
                    withAnimation(.easeOut(duration: 0.15)) {
                        proxy.scrollTo(last.id, anchor: .bottom)
                    }
                }
            }
        }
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

                Toggle("自动滚动", isOn: $autoScroll)
                    .toggleStyle(.checkbox).font(.system(size: 10))
                Button {
                    store.scheduleReload()
                } label: {
                    Image(systemName: "arrow.clockwise").font(.system(size: 11))
                }
                .buttonStyle(.borderless).help("刷新")
            }

            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 10)).foregroundColor(.secondary)
                TextField("搜索日志（内容 / tag / 来源）", text: $search)
                    .textFieldStyle(.plain)
                    .font(.system(size: 11))
                if !search.isEmpty {
                    Button {
                        search = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 10)).foregroundColor(.secondary)
                    }
                    .buttonStyle(.borderless)
                }
            }
            .padding(.horizontal, 8).padding(.vertical, 5)
            .background(Color.secondary.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 6))
        }
    }

    private func logRow(_ e: LogEntry) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text(e.displaySource)
                .font(.system(size: 9, weight: .medium))
                .foregroundColor(color(e.source))
                .frame(width: 62, alignment: .leading)

            if !e.tag.isEmpty {
                Text(e.tag)
                    .font(.system(size: 9, design: .monospaced))
                    .foregroundColor(.secondary)
                    .padding(.horizontal, 4).padding(.vertical, 0.5)
                    .background(Color.secondary.opacity(0.10))
                    .clipShape(RoundedRectangle(cornerRadius: 3))
            }

            Text(e.text)
                .font(.system(size: 10, design: .monospaced))
                .foregroundColor(.primary.opacity(0.9))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 1)
    }

    private func label(_ src: String) -> String {
        switch src {
        case "sdp": return "SDP"
        case "wg": return "WireGuard"
        case "ts": return "Tailscale"
        case "ne": return "扩展"
        default: return src
        }
    }

    private func color(_ src: String) -> Color {
        switch src {
        case "sdp": return .blue
        case "wg": return .purple
        case "ts": return .teal
        case "ne": return .orange
        default: return .secondary
        }
    }
}
