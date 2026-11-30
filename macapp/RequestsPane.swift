import SwiftUI

/// 最近请求：按连接展示「去了哪、依据哪条规则、走了哪个节点」。
///
/// 与「日志」页分开是刻意的。日志是给人读的排查材料——一行一条、混杂各模块
/// 中间状态，写成文本就不再被程序消费；请求记录是**结构化数据**，界面直接
/// 按字段展示，不需要从上万行文本里抽取。
///
/// 数据由 NE 产生并写进 `state.json`（NE 才是数据面的持有者），主 App 只读。
///
/// 卡片布局参考 Mila：一张卡里分两段，上半是「目标 + 对端地址 + 速率/耗时」，
/// 下半用四个带图标的指标并排（上下行、策略、类型）。信息密度比 Form 行高，
/// 又不用逐项读标签。
extension Notification.Name {
    /// 手动刷新请求列表。
    static let reloadRequests = Notification.Name("flame.reloadRequests")
}

struct RequestsPane: View {
    @ObservedObject private var stateStore = NEStateStore.shared

    /// NE 上报的请求记录（直接共享 NEStateStore 后台解码快照）
    private var requests: [[String: Any]] { stateStore.requests }
    @State private var search = ""
    /// 进行中 / 已完成。默认看进行中——排查「现在为什么连不上」时，
    /// 已完成的历史记录噪音太大。
    @State private var scope: Scope = .active

    private enum Scope: String, CaseIterable {
        case active = "进行中"
        case completed = "已完成"
        case all = "全部"
    }

    var body: some View {
        let items = filtered
        let counts = scopeCounts
        Group {
            if items.isEmpty {
                emptyState
            } else {
                // 用 List 而不是 Form：请求记录可能几百条，List 背后是
                // NSTableView，只创建可见的行；Form 会把整份内容建成一个
                // SwiftUI 文档，滚动时每帧重画。
                List {
                    ForEach(Array(items.enumerated()), id: \.offset) { idx, r in
                        VStack(spacing: 0) {
                            card(r)
                            if idx != items.count - 1 {
                                Divider().padding(.top, 8)
                            }
                        }
                        .listCard(isFirst: idx == 0, isLast: idx == items.count - 1)
                    }
                }
                .listStyle(.inset)
                .scrollContentBackground(.hidden)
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
            stateStore.addObserver()
        }
        .onDisappear {
            stateStore.removeObserver()
        }
        .onReceive(NotificationCenter.default.publisher(for: .reloadRequests)) { _ in
            stateStore.refresh(force: true)
        }
    }

    // MARK: - 顶部

    private struct ScopeCounts {
        let active: Int
        let completed: Int
        let all: Int

        func value(for scope: Scope) -> Int {
            switch scope {
            case .active: return active
            case .completed: return completed
            case .all: return all
            }
        }
    }

    private var scopeCounts: ScopeCounts {
        var active = 0
        for r in requests where r["endedAt"] == nil {
            active += 1
        }
        return ScopeCounts(active: active, completed: requests.count - active, all: requests.count)
    }

    // MARK: - 卡片

    /// 一张连接卡。分两段：上半是目标与地址，下半是四个指标。
    @ViewBuilder
    private func card(_ r: [String: Any]) -> some View {
        let host = r["host"] as? String ?? "?"
        let port = r["port"] as? Int ?? 0
        let local = r["localAddress"] as? String
        let remote = r["remoteAddress"] as? String
        let country = r["country"] as? String
        let policy = r["policy"] as? String
        let group = r["group"] as? String
        let rule = r["rule"] as? String
        let kind = r["kind"] as? String ?? ""
        let error = r["error"] as? String
        let ended = r["endedAt"] != nil

        VStack(spacing: 0) {
            // ── 上半：目标 + 对端 ──
            VStack(spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: ended ? "checkmark.circle" : "arrow.left.arrow.right.circle")
                        .font(.system(size: 13))
                        .foregroundStyle(ended ? Color.green : Color.accentColor)
                    Text(port == 443 ? host : "\(host):\(port)")
                        .font(.system(size: 14, weight: .semibold, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 8)
                    // 对端地址靠右，与目标形成「谁连谁」的对照
                    Text(remoteText(remote: remote, country: country))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                HStack(spacing: 6) {
                    Text(rateText(r))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if let error {
                        Text(error)
                            .font(.system(size: 11))
                            .foregroundStyle(.red)
                            .lineLimit(1)
                    } else {
                        Text(durationText(r))
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                }
            }
            // Form 的行本身已有内边距，这里不再补，否则一行占掉两倍高度。
            .padding(.vertical, 2)

            // ── 下半：四个指标 ──
            HStack(spacing: 0) {
                metric(icon: "arrow.down", tint: .blue,
                       text: Self.human(bytes(r, "bytesIn")))
                metric(icon: "arrow.up", tint: .orange,
                       text: Self.human(bytes(r, "bytesOut")))
                metric(icon: "arrow.triangle.branch", tint: policyTint(kind),
                       text: groupText(policy: policy, group: group, kind: kind))
                metric(icon: "network", tint: .secondary,
                       text: kindLabel(kind))
            }
        }
        // 规则原文放在悬浮提示里：它是排查时最想看的细节，但直接铺在
        // 每行上会把列表拉高一倍，扫视时反而慢。
        .help(helpText(r: r, rule: rule, local: local))
    }

    /// 一个指标格：图标 + 文字，等宽均分。
    private func metric(icon: String, tint: Color, text: String) -> some View {
        HStack(spacing: 4) {
            Image(systemName: icon)
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(tint)
            Text(text)
                .font(.system(size: 11))
                .foregroundStyle(.primary.opacity(0.85))
                .lineLimit(1)
                .truncationMode(.tail)
        }
        .frame(maxWidth: .infinity)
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
        scope == .active ? "当前没有进行中的连接" : "暂无请求"
    }

    // MARK: - 过滤

    private var filtered: [[String: Any]] {
        var list = requests
        switch scope {
        case .active: list = list.filter { $0["endedAt"] == nil }
        case .completed: list = list.filter { $0["endedAt"] != nil }
        case .all: break
        }
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return list }
        return list.filter { r in
            for key in ["host", "rule", "group", "policy", "remoteAddress"] {
                if let s = r[key] as? String, s.lowercased().contains(q) { return true }
            }
            return false
        }
    }

    // MARK: - 格式化

    private func remoteText(remote: String?, country: String?) -> String {
        guard let remote else { return "" }
        if let country, !country.isEmpty {
            return "\(flag(country)) \(remote)"
        }
        return remote
    }

    /// 国家代码 → 旗帜 emoji。用区域指示符拼，不需要图片资源。
    private func flag(_ code: String) -> String {
        let base: UInt32 = 0x1F1E6
        guard code.count == 2 else { return "" }
        var out = ""
        for scalar in code.uppercased().unicodeScalars {
            guard let v = UnicodeScalar(base + scalar.value - 65) else { return "" }
            out.unicodeScalars.append(v)
        }
        return out
    }

    private func bytes(_ r: [String: Any], _ key: String) -> UInt64 {
        (r[key] as? NSNumber)?.uint64Value ?? 0
    }

    private static func human(_ bytes: UInt64) -> String {
        let units = ["B", "K", "M", "G"]
        var v = Double(bytes)
        var i = 0
        while v >= 1024 && i < units.count - 1 { v /= 1024; i += 1 }
        return i == 0 ? "\(bytes) B" : String(format: "%.1f %@", v, units[i])
    }

    /// 速率。请求记录里只有累计字节，没有速率——用「(总量)/(存活秒数)」
    /// 反推平均速率，比显示 0 有用；真正的瞬时速率要在 relay 里采样，
    /// 这里的均价足够回答「这条连接是不是在传数据」。
    private func rateText(_ r: [String: Any]) -> String {
        let total = bytes(r, "bytesIn") &+ bytes(r, "bytesOut")
        let elapsed = durationSeconds(r)
        guard elapsed > 0.2, total > 0 else {
            return "\(Self.human(bytes(r, "bytesIn"))) / \(Self.human(bytes(r, "bytesOut")))"
        }
        let bps = Double(total) / elapsed
        return String(format: "%.1f KB/s", bps / 1024)
    }

    private func durationSeconds(_ r: [String: Any]) -> Double {
        guard let start = r["startedAt"] as? Double else { return 0 }
        let end = (r["endedAt"] as? Double) ?? Date().timeIntervalSince1970
        return max(0, end - start)
    }

    private func durationText(_ r: [String: Any]) -> String {
        let s = durationSeconds(r)
        if r["endedAt"] == nil { return "进行中 · \(Self.short(s))" }
        return Self.short(s)
    }

    private static func short(_ s: Double) -> String {
        if s < 1 { return "\(Int(s * 1000))ms" }
        if s < 60 { return String(format: "%.1fs", s) }
        if s < 3600 { return "\(Int(s / 60))m\(Int(s.truncatingRemainder(dividingBy: 60)))s" }
        return "\(Int(s / 3600))h"
    }

    private func groupText(policy: String?, group: String?, kind: String) -> String {
        if let policy, !policy.isEmpty {
            // 组与节点不同时，显示「组 → 节点」，一眼看出是自动选择的。
            if let group, !group.isEmpty, group != policy { return "\(group) → \(policy)" }
            return policy
        }
        return kindLabel(kind)
    }

    private func kindLabel(_ kind: String) -> String {
        switch kind {
        case "direct": return "DIRECT"
        case "reject": return "REJECT"
        case "stream": return "PROXY"
        case "tunnel": return "TUNNEL"
        default: return kind.uppercased()
        }
    }

    private func policyTint(_ kind: String) -> Color {
        switch kind {
        case "direct": return .secondary
        case "reject": return .red
        default: return .green
        }
    }

    private func helpText(r: [String: Any], rule: String?, local: String?) -> String {
        var parts: [String] = []
        if let connect = r["connectMs"] as? Int {
            parts.append("拨号：\(connect)ms")
        }
        if let proxy = r["proxyMs"] as? Int {
            parts.append("代理就绪：\(proxy)ms")
        }
        if let first = r["firstByteMs"] as? Int {
            parts.append("首字节：\(first)ms")
        }
        if let rule { parts.append("规则：\(rule)") }
        if let local { parts.append("本地：\(local)") }
        return parts.isEmpty ? "" : parts.joined(separator: "\n")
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
