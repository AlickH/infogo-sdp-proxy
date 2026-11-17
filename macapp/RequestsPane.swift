import SwiftUI

/// 最近请求：按连接展示「去了哪、依据哪条规则、走了哪个节点」。
///
/// 与「日志」页分开是刻意的。日志是给人读的排查材料——一行一条、混杂各模块
/// 中间状态，写成文本就不再被程序消费；请求记录是**结构化数据**，界面直接
/// 按字段展示，不需要从上万行文本里抽取。两者混在一起时都被拖累：日志为了
/// 塞进字段变难读，界面为了取字段反复解析。
///
/// 数据由 NE 产生并写进 `state.json`（NE 才是数据面的持有者），主 App 只读。

extension Notification.Name {
    /// 手动刷新请求列表。
    static let reloadRequests = Notification.Name("flame.reloadRequests")
}
struct RequestsPane: View {
    @ObservedObject var model: AppModel

    /// NE 上报的请求记录
    @State private var requests: [[String: Any]] = []
    @State private var search = ""
    @State private var refreshTimer: Timer?

    var body: some View {
        VStack(spacing: 0) {
            if filtered.isEmpty {
                emptyState
            } else {
                Form {
                    ForEach(Array(filtered.enumerated()), id: \.offset) { _, r in
                        row(r)
                    }
                }
                .formStyle(.grouped)
            }
        }
        .navigationTitle("最近请求")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    reload()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .help("刷新")
            }
        }
        .onAppear {
            reload()
            // 与状态文件同频：NE 每 2 秒写一次，跟着读即可。
            refreshTimer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in
                reload()
            }
        }
        .onDisappear {
            refreshTimer?.invalidate()
            refreshTimer = nil
        }
        .onReceive(NotificationCenter.default.publisher(for: .reloadRequests)) { _ in
            reload(force: true)
        }
    }

    // MARK: - 行

    @ViewBuilder
    private func row(_ r: [String: Any]) -> some View {
        let host = r["host"] as? String ?? "?"
        let port = r["port"] as? Int ?? 0
        let policy = r["policy"] as? String
        let group = r["group"] as? String
        let rule = r["rule"] as? String
        let kind = r["kind"] as? String ?? ""
        let error = r["error"] as? String

        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                // 目标：域名 + 端口。端口不是 443 时一并显示，避免误以为
                // 所有连接都走 HTTPS。
                Text(port == 443 ? host : "\(host):\(port)")
                    .font(.system(.body, design: .monospaced))
                    .lineLimit(1)
                Spacer()
                if let error {
                    Text(error)
                        .font(.caption2)
                        .foregroundStyle(.red)
                        .lineLimit(1)
                } else {
                    Text(durationText(r))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            // 第二行：节点 ← 策略组 ← 规则。用箭头表达「规则决定组、
            // 组选出节点」这条链，比并排放三个字段更容易看出因果。
            HStack(spacing: 4) {
                if let rule {
                    Text(rule)
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                    Image(systemName: "arrow.right")
                        .font(.system(size: 8))
                        .foregroundStyle(.quaternary)
                }
                if let group, group != policy {
                    Text(group)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    Image(systemName: "arrow.right")
                        .font(.system(size: 8))
                        .foregroundStyle(.quaternary)
                }
                Text(policy ?? kindLabel(kind))
                    .font(.caption.weight(.medium))
                    .foregroundStyle(policyColor(kind))
                    .lineLimit(1)
                Spacer()
                if let bytes = trafficText(r) {
                    Text(bytes)
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
        }
        .padding(.vertical, 2)
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            Spacer()
            Image(systemName: "list.bullet.rectangle")
                .font(.system(size: 28))
                .foregroundStyle(.tertiary)
            Text(search.isEmpty ? "暂无请求" : "没有匹配的请求")
                .font(.callout)
                .foregroundStyle(.secondary)
            Text("连接建立时由扩展记录，随隧道运行累计")
                .font(.caption)
                .foregroundStyle(.tertiary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - 过滤与格式化

    private var filtered: [[String: Any]] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return requests }
        return requests.filter { r in
            for key in ["host", "rule", "group", "policy"] {
                if let s = r[key] as? String, s.lowercased().contains(q) { return true }
            }
            return false
        }
    }

    private func reload(force: Bool = false) {
        guard let state = SharedStore.readState(),
              let list = state["requests"] as? [[String: Any]] else { return }
        // 条数与最后一条的时间戳都相同才算「没变」。
        //
        // 只看首条是不够的：记录是追加写入的，新连接会出现在**最前面**，
        // 而同一秒内多条连接的首条时间戳可能完全相同——此时首条比较会
        // 误判成「没变化」，界面就停在旧内容上，用户看到的请求列表永远
        // 缺最新那几条。
        if !force, listSignature(list) == listSignature(requests) { return }
        requests = list
    }

    /// 用「条数 + 首尾时间戳」代表整份列表的版本。
    /// 比全量逐字段比较便宜，又比只看首条可靠。
    private func listSignature(_ list: [[String: Any]]) -> String {
        guard let first = list.first, let last = list.last else { return "empty" }
        let f = first["startedAt"] as? Double ?? 0
        let l = last["startedAt"] as? Double ?? 0
        return "\(list.count)|\(f)|\(l)"
    }

    private func kindLabel(_ kind: String) -> String {
        switch kind {
        case "direct": return "DIRECT"
        case "reject": return "REJECT"
        case "stream": return "代理"
        case "tunnel": return "隧道"
        default: return kind
        }
    }

    private func policyColor(_ kind: String) -> Color {
        switch kind {
        case "direct": return .secondary
        case "reject": return .red
        default: return .accentColor
        }
    }

    private func durationText(_ r: [String: Any]) -> String {
        guard let start = r["startedAt"] as? Double else { return "" }
        let end = (r["endedAt"] as? Double) ?? Date().timeIntervalSince1970
        let ms = Int((end - start) * 1000)
        if ms < 1000 { return "\(ms)ms" }
        return String(format: "%.1fs", Double(ms) / 1000)
    }

    private func trafficText(_ r: [String: Any]) -> String? {
        let inB = (r["bytesIn"] as? NSNumber)?.uint64Value ?? 0
        let outB = (r["bytesOut"] as? NSNumber)?.uint64Value ?? 0
        guard inB > 0 || outB > 0 else { return nil }
        return "↓\(Self.human(inB)) ↑\(Self.human(outB))"
    }

    private static func human(_ bytes: UInt64) -> String {
        let units = ["B", "K", "M", "G"]
        var v = Double(bytes)
        var i = 0
        while v >= 1024 && i < units.count - 1 { v /= 1024; i += 1 }
        return i == 0 ? "\(bytes)B" : String(format: "%.1f%@", v, units[i])
    }
}
