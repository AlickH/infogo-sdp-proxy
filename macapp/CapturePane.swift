import SwiftUI
import FlameShared
import AppKit

/// 解密抓包：浏览 MITM 落盘会话、查看单条事务、导出 HAR。
///
/// ## 数据从哪来
///
/// 落盘会话由 NE 写在共享容器（`mitm-capture/<时间戳>/`），主 App 只读。
/// 复用 `CaptureReader` 的读侧，不重新实现目录格式；头/body 的脱敏发生在
/// 写入时，所以这里看到的、导出的都是脱敏后的内容。
struct CapturePane: View {
    private enum StatusFilter: String, CaseIterable, Identifiable {
        case all = "全部状态"
        case s2xx = "2xx"
        case s3xx = "3xx"
        case s4xx = "4xx"
        case s5xx = "5xx"
        case error = "错误"

        var id: String { rawValue }
    }

    private static let methodFilterOptions = ["全部方法", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]

    @State private var sessions: [CaptureSessionSummary] = []
    @State private var sessionName = ""
    @State private var records: [CaptureRecord] = []
    @State private var searchText = ""
    @State private var methodFilter = "全部方法"
    @State private var statusFilter: StatusFilter = .all
    @State private var selection: Int?
    @State private var detail: CaptureDetail?
    @State private var queryItems: [HTTPBodyDecoder.NameValue] = []
    @State private var decodedRequestBody: DecodedHTTPBodySnapshot?
    @State private var decodedResponseBody: DecodedHTTPBodySnapshot?
    @State private var notice: String?
    @State private var capturing = false
    @State private var captureBusy = false
    @State private var pcapActive = false
    @State private var pcapBusy = false
    @State private var exportingHAR = false
    @State private var sessionsGeneration = 0
    @State private var recordsGeneration = 0
    @State private var detailGeneration = 0

    private static let sessionTimeFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm:ss"
        return formatter
    }()

    private var root: URL? {
        SharedStore.dataDirectory?.appendingPathComponent("mitm-capture", isDirectory: true)
    }

    private var sessionDirectory: URL? {
        guard let root, !sessionName.isEmpty else { return nil }
        return root.appendingPathComponent(sessionName, isDirectory: true)
    }

    private var filteredRecords: [CaptureRecord] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return records.filter { record in
            if methodFilter != "全部方法", record.method.uppercased() != methodFilter {
                return false
            }
            switch statusFilter {
            case .all: break
            case .s2xx:
                guard let s = record.status, (200..<300).contains(s) else { return false }
            case .s3xx:
                guard let s = record.status, (300..<400).contains(s) else { return false }
            case .s4xx:
                guard let s = record.status, (400..<500).contains(s) else { return false }
            case .s5xx:
                guard let s = record.status, (500..<600).contains(s) else { return false }
            case .error:
                guard record.error != nil || record.status == nil else { return false }
            }
            if !q.isEmpty {
                let hit = record.url.lowercased().contains(q)
                    || record.method.lowercased().contains(q)
                    || (record.contentType?.lowercased().contains(q) ?? false)
                    || (record.rule?.lowercased().contains(q) ?? false)
                    || (record.error?.lowercased().contains(q) ?? false)
                    || (record.status.map(String.init)?.contains(q) ?? false)
                if !hit { return false }
            }
            return true
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            if sessions.isEmpty {
                emptyState
            } else {
                HSplitView {
                    VStack(spacing: 0) {
                        filterBar
                        Divider()
                        recordList
                    }
                    .frame(minWidth: 360, idealWidth: 460)
                    detailPane
                        .frame(minWidth: 420)
                }
            }
        }
        .navigationTitle("解密抓包")
        .onAppear {
            reloadSessions()
            refreshCaptureStatus()
            refreshPcapStatus()
        }
    }

    // MARK: - 顶部

    private var header: some View {
        HStack(spacing: 12) {
            Picker("会话", selection: $sessionName) {
                ForEach(sessions) { session in
                    Text(label(for: session)).tag(session.name)
                }
            }
            .frame(maxWidth: 340)
            .onChange(of: sessionName) { _, _ in loadRecords() }

            if let summary = sessions.first(where: { $0.name == sessionName }) {
                Text(summaryText(summary))
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if let notice {
                Text(notice)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            Button(capturing ? "停止抓包" : "开始抓包") { toggleCapture() }
                .disabled(captureBusy)
            Button(pcapActive ? "停止 pcap" : "开始 pcap") { togglePcap() }
                .disabled(pcapBusy)
            Button("刷新") { reloadSessions() }
            Button("打开目录") { openSessionDirectory() }
                .disabled(sessionDirectory == nil)
            Button(exportingHAR ? "导出中…" : "导出 HAR") { exportHAR() }
                .disabled(records.isEmpty || exportingHAR)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    // MARK: - 列表筛选栏

    private var filterBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 4) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                TextField("筛选 URL / 方法 / 状态 / 类型…", text: $searchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 11))
                if !searchText.isEmpty {
                    Button {
                        searchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 4)
            .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))

            Picker("", selection: $methodFilter) {
                ForEach(Self.methodFilterOptions, id: \.self) { m in
                    Text(m).tag(m)
                }
            }
            .labelsHidden()
            .frame(width: 84)

            Picker("", selection: $statusFilter) {
                ForEach(StatusFilter.allCases) { s in
                    Text(s.rawValue).tag(s)
                }
            }
            .labelsHidden()
            .frame(width: 84)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(.quaternary.opacity(0.15))
    }

    // MARK: - 记录列表

    private var recordList: some View {
        let shown = filteredRecords
        return List(shown, id: \.sequence, selection: $selection) { record in
            HStack(spacing: 10) {
                Text(record.status.map(String.init) ?? "-")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundStyle(statusColor(record.status))
                    .frame(width: 32, alignment: .trailing)
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(record.method) \(record.host)\(record.path)")
                        .font(.system(size: 11))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text(subtitle(record))
                        .font(.system(size: 9))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                Text(record.durationMs.map { "\($0)ms" } ?? "-")
                    .font(.system(size: 9, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            .tag(record.sequence)
            .contentShape(Rectangle())
        }
        .onChange(of: selection) { _, _ in loadDetail() }
        .overlay {
            if shown.isEmpty {
                Text(records.isEmpty ? "这个会话没有记录" : "没有符合筛选条件的记录")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func subtitle(_ record: CaptureRecord) -> String {
        var parts = ["↗ \(byteText(record.bytesUp))", "↘ \(byteText(record.bytesDown))"]
        if let rule = record.rule { parts.append(rule) }
        if let error = record.error { parts.append("错误：\(error)") }
        return parts.joined(separator: " · ")
    }

    // MARK: - 详情

    @ViewBuilder
    private var detailPane: some View {
        if let detail {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    detailHeader(detail)
                    MITMQuerySectionView(items: queryItems)
                    MITMHeadersSectionView(
                        title: "请求头",
                        fields: detail.headers?.request ?? [],
                        redactedNames: Set(detail.headers?.redactedNames ?? [])
                    )
                    MITMHeadersSectionView(
                        title: "响应头",
                        fields: detail.headers?.response ?? [],
                        redactedNames: Set(detail.headers?.redactedNames ?? [])
                    )
                    MITMDecodedBodySectionView(
                        title: "请求正文",
                        snapshot: decodedRequestBody,
                        onCopyBody: copyText
                    )
                    MITMDecodedBodySectionView(
                        title: "响应正文",
                        snapshot: decodedResponseBody,
                        onCopyBody: copyText
                    )
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        } else {
            Text("选择左侧一条记录查看详情")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func detailHeader(_ detail: CaptureDetail) -> some View {
        let record = detail.record
        return VStack(alignment: .leading, spacing: 6) {
            Text("\(record.method) \(url(of: record))")
                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                .textSelection(.enabled)
            HStack(spacing: 10) {
                if let status = record.status {
                    Text("状态 \(status)")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(statusColor(status))
                }
                if let duration = record.durationMs {
                    Text("耗时 \(duration)ms").font(.system(size: 10))
                }
                if let ttfb = record.ttfbMs {
                    Text("首字节 \(ttfb)ms").font(.system(size: 10))
                }
                if let type = record.contentType {
                    Text(type).font(.system(size: 10))
                }
            }
            .foregroundStyle(.secondary)
            if let notes = record.notes, !notes.isEmpty {
                Text(notes.joined(separator: " · "))
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            if let error = record.error {
                Text(error)
                    .font(.system(size: 10))
                    .foregroundStyle(.red)
            }
        }
    }

    // MARK: - 空态

    private var emptyState: some View {
        VStack(spacing: 10) {
            Image(systemName: "tray")
                .font(.system(size: 28))
                .foregroundStyle(.secondary)
            Text("还没有抓包会话")
                .font(.system(size: 12, weight: .semibold))
            Text("在「设置 → HTTPS 解密（MITM）」里启用 MITM 与「落盘保存请求/响应内容」，\n然后访问一次命中解密名单的站点。")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(40)
    }

    // MARK: - 抓包会话启停

    /// 进入页面时问一次扩展：是否有活动会话（隧道重启/限额结束都会变）。
    private func refreshCaptureStatus() {
        MergedTunnel.captureCommand("capture-status") { text in
            capturing = !(Self.jsonString(from: text, key: "session") ?? "").isEmpty
        }
    }

    /// 运行时开始/停止一个落盘会话，不重连隧道，也不重建引擎。
    private func toggleCapture() {
        guard !captureBusy else { return }
        captureBusy = true
        let start = !capturing
        MergedTunnel.captureCommand(start ? "capture-start" : "capture-stop") { text in
            captureBusy = false
            if start {
                if let name = Self.jsonString(from: text, key: "session"), !name.isEmpty {
                    capturing = true
                    reloadSessions(selecting: name)
                    notice = "正在抓包：\(name)"
                } else {
                    capturing = false
                    notice = "抓包未开始：隧道未连接或会话目录不可用"
                }
            } else {
                capturing = false
                reloadSessions()
                notice = "已停止抓包"
            }
        }
    }

    // MARK: - pcap（原始 IP 包）

    private func refreshPcapStatus() {
        MergedTunnel.captureCommand("pcap-status") { text in
            pcapActive = !(Self.jsonString(from: text, key: "file") ?? "").isEmpty
        }
    }

    /// pcap 与 HTTP 抓包相互独立：它只写 TUN 上的原始 IP 包，不解密、
    /// 不解析 HTTP；地址可能是 fake-IP，域名要结合连接记录还原。
    private func togglePcap() {
        guard !pcapBusy else { return }
        pcapBusy = true
        let start = !pcapActive
        MergedTunnel.captureCommand(start ? "pcap-start" : "pcap-stop") { text in
            pcapBusy = false
            if start {
                if let name = Self.jsonString(from: text, key: "file"), !name.isEmpty {
                    pcapActive = true
                    notice = "pcap 正在写入：\(name)（原始 IP，含 fake-IP）"
                } else {
                    pcapActive = false
                    notice = "pcap 未开始：隧道未连接或目录不可用"
                }
            } else {
                pcapActive = false
                let bytes = Self.jsonInt(from: text, key: "bytes") ?? 0
                let dropped = Self.jsonInt(from: text, key: "dropped") ?? 0
                notice = "pcap 已停止（\(bytes / 1024)KB，丢弃 \(dropped) 包）"
            }
        }
    }

    private func copyText(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        notice = "已复制到剪贴板"
    }

    private static func jsonString(from text: String?, key: String) -> String? {
        guard let text, let data = text.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return obj[key] as? String
    }

    private static func jsonInt(from text: String?, key: String) -> Int? {
        guard let text, let data = text.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return obj[key] as? Int
    }

    private func reloadSessions(selecting preferred: String? = nil) {
        sessionsGeneration += 1
        let gen = sessionsGeneration
        guard let root else {
            sessions = []
            sessionName = ""
            records = []
            selection = nil
            detail = nil
            queryItems = []
            decodedRequestBody = nil
            decodedResponseBody = nil
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let loaded = CaptureReader.sessions(root: root)
            DispatchQueue.main.async {
                guard gen == sessionsGeneration else { return }
                sessions = loaded
                let targetName: String
                if let preferred, !preferred.isEmpty {
                    targetName = preferred
                } else if loaded.contains(where: { $0.name == sessionName }) {
                    targetName = sessionName
                } else {
                    targetName = loaded.first?.name ?? ""
                }
                if sessionName != targetName {
                    sessionName = targetName
                } else {
                    loadRecords()
                }
            }
        }
    }

    private func loadRecords() {
        recordsGeneration += 1
        let gen = recordsGeneration
        guard let dir = sessionDirectory else {
            records = []
            selection = nil
            detail = nil
            queryItems = []
            decodedRequestBody = nil
            decodedResponseBody = nil
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let loaded = CaptureReader.records(in: dir)
            DispatchQueue.main.async {
                guard gen == recordsGeneration else { return }
                records = loaded
                let nextSelection: Int?
                if let current = selection, loaded.contains(where: { $0.sequence == current }) {
                    nextSelection = current
                } else {
                    nextSelection = loaded.first?.sequence
                }
                if selection != nextSelection {
                    selection = nextSelection
                } else {
                    loadDetail()
                }
            }
        }
    }

    private func loadDetail() {
        detailGeneration += 1
        let gen = detailGeneration
        guard let dir = sessionDirectory, let selection,
              let record = records.first(where: { $0.sequence == selection }) else {
            detail = nil
            queryItems = []
            decodedRequestBody = nil
            decodedResponseBody = nil
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let loaded = CaptureReader.detail(of: record, in: dir)
            let q = HTTPBodyDecoder.parseQuery(fromURLString: record.url)

            let reqTE = loaded.headers?.requestValue("Transfer-Encoding")
            let reqCE = record.requestBody?.contentEncoding ?? loaded.headers?.requestValue("Content-Encoding")
            let reqCT = record.requestBody?.contentType ?? loaded.headers?.requestValue("Content-Type")
            let reqSnap: DecodedHTTPBodySnapshot? = loaded.requestBody.flatMap { raw in
                guard !raw.isEmpty else { return nil }
                let formatted = HTTPBodyDecoder.format(
                    raw,
                    contentType: reqCT,
                    transferEncoding: reqTE,
                    contentEncoding: reqCE
                )
                return DecodedHTTPBodySnapshot(
                    formatted: formatted,
                    originalSize: record.requestBody?.originalSize ?? raw.count,
                    truncated: record.requestBody?.truncated ?? false,
                    contentType: reqCT,
                    contentEncoding: reqCE
                )
            }

            let respTE = loaded.headers?.responseValue("Transfer-Encoding")
            let respCE = record.responseBody?.contentEncoding ?? loaded.headers?.responseValue("Content-Encoding")
            let respCT = record.responseBody?.contentType ?? record.contentType ?? loaded.headers?.responseValue("Content-Type")
            let respSnap: DecodedHTTPBodySnapshot? = loaded.responseBody.flatMap { raw in
                guard !raw.isEmpty else { return nil }
                let formatted = HTTPBodyDecoder.format(
                    raw,
                    contentType: respCT,
                    transferEncoding: respTE,
                    contentEncoding: respCE,
                    isChunkedHint: record.chunked == true
                )
                return DecodedHTTPBodySnapshot(
                    formatted: formatted,
                    originalSize: record.responseBody?.originalSize ?? raw.count,
                    truncated: record.responseBody?.truncated ?? false,
                    contentType: respCT,
                    contentEncoding: respCE
                )
            }

            DispatchQueue.main.async {
                guard gen == detailGeneration else { return }
                detail = loaded
                queryItems = q
                decodedRequestBody = reqSnap
                decodedResponseBody = respSnap
            }
        }
    }

    private func openSessionDirectory() {
        guard let sessionDirectory else { return }
        NSWorkspace.shared.open(sessionDirectory)
    }

    private func exportHAR() {
        guard !exportingHAR, let dir = sessionDirectory, !records.isEmpty else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "sdp-capture-\(sessionName).har"
        panel.allowedContentTypes = []
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        exportingHAR = true
        notice = "正在导出 HAR…"
        DispatchQueue.global(qos: .userInitiated).async {
            let details = CaptureReader.details(in: dir)
            let result: Result<Int, Error>
            do {
                try HARExport.export(details: details).write(to: url)
                result = .success(details.count)
            } catch {
                result = .failure(error)
            }
            DispatchQueue.main.async {
                exportingHAR = false
                switch result {
                case .success(let count):
                    notice = "已导出 \(count) 条"
                case .failure(let error):
                    notice = "导出失败：\(error.localizedDescription)"
                }
            }
        }
    }

    // MARK: - 格式化

    private func label(for session: CaptureSessionSummary) -> String {
        let time = Self.sessionTimeFormatter.string(from: session.startedAt)
        return "\(time) · \(session.requestCount) 条"
    }

    private func summaryText(_ session: CaptureSessionSummary) -> String {
        var parts = ["\(session.requestCount) 条", byteText(Int(session.bytes))]
        if let reason = session.endReason { parts.append(reason) } else { parts.append("进行中") }
        if session.filteredCount > 0 { parts.append("过滤 \(session.filteredCount)") }
        return parts.joined(separator: " · ")
    }

    private func url(of record: CaptureRecord) -> String {
        record.url
    }

    private func statusColor(_ status: Int?) -> Color {
        guard let status else { return .secondary }
        switch status {
        case 200..<300: return .green
        case 300..<400: return .blue
        case 400..<500: return .orange
        default: return .red
        }
    }

    private func byteText(_ bytes: Int) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .binary)
    }
}
