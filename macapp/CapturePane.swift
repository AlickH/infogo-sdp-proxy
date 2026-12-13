import SwiftUI
import FlameShared
import AppKit

/// 解密抓包：浏览 MITM 落盘会话、查看单条事务、全文搜索、重放与导出 HAR。
///
/// ## 数据从哪来
///
/// 落盘会话由 NE 写在共享容器（`mitm-capture/<时间戳>/`），主 App 只读。
/// 复用 `CaptureReader` 的读侧，不重新实现目录格式；头/body 的脱敏发生在
/// 写入时，所以这里看到的、导出的都是脱敏后的内容。
struct CapturePane: View {
    /// 是否嵌入抓包主页「流量」Tab 中（嵌入时由外层统一承载标题栏与「数据包」Tab）。
    var embeddedInHub: Bool = false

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
    @State private var activeSessionName = ""
    @State private var records: [CaptureRecord] = []
    @State private var searchText = ""
    @State private var fullTextSearch = false
    @State private var fullTextMatches: Set<Int>? = nil
    @State private var fullTextIndex: [Int: String] = [:]
    @State private var fullTextScanning = false
    @State private var fullTextGeneration = 0
    @State private var fullTextTask: Task<Void, Never>?
    @State private var methodFilter = "全部方法"
    @State private var statusFilter: StatusFilter = .all
    @State private var selection: Int?
    @State private var detail: CaptureDetail?
    @State private var queryItems: [HTTPBodyDecoder.NameValue] = []
    @State private var decodedRequestBody: DecodedHTTPBodySnapshot?
    @State private var decodedResponseBody: DecodedHTTPBodySnapshot?
    @State private var composerDraft: ReplayRequestDraft?
    @State private var showDeleteConfirm = false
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

    private static let binaryByteFormatter: ByteCountFormatter = {
        let f = ByteCountFormatter()
        f.countStyle = .binary
        return f
    }()

    private var root: URL? {
        SharedStore.dataDirectory?.appendingPathComponent("mitm-capture", isDirectory: true)
    }

    private var sessionDirectory: URL? {
        guard let root, !sessionName.isEmpty else { return nil }
        return root.appendingPathComponent(sessionName, isDirectory: true)
    }

    private var isSelectedSessionActive: Bool {
        capturing && !activeSessionName.isEmpty && activeSessionName == sessionName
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
                let metaHit = record.url.range(of: q, options: .caseInsensitive) != nil
                    || record.method.range(of: q, options: .caseInsensitive) != nil
                    || (record.contentType?.range(of: q, options: .caseInsensitive) != nil)
                    || (record.rule?.range(of: q, options: .caseInsensitive) != nil)
                    || (record.error?.range(of: q, options: .caseInsensitive) != nil)
                    || (record.status.map(String.init)?.contains(q) ?? false)
                if fullTextSearch, let matches = fullTextMatches {
                    if !metaHit && !matches.contains(record.sequence) { return false }
                } else if !metaHit {
                    return false
                }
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
        .navigationTitle(embeddedInHub ? "抓包" : "解密抓包")
        .onAppear {
            reloadSessions()
            refreshCaptureStatus()
            if !embeddedInHub {
                refreshPcapStatus()
            }
        }
        .onDisappear {
            fullTextTask?.cancel()
            fullTextTask = nil
        }
        .sheet(item: $composerDraft) { draft in
            RequestComposerSheet(draft: draft)
        }
        .alert("删除抓包会话？", isPresented: $showDeleteConfirm) {
            Button("取消", role: .cancel) {}
            Button("删除", role: .destructive) { deleteCurrentSession() }
        } message: {
            Text("将永久删除会话「\(sessionName)」及其落盘的请求头与正文文件，无法恢复。")
        }
    }

    // MARK: - 顶部

    private var header: some View {
        HStack(spacing: 10) {
            Picker("会话", selection: $sessionName) {
                ForEach(sessions) { session in
                    Text(label(for: session)).tag(session.name)
                }
            }
            .frame(maxWidth: 300)
            .onChange(of: sessionName) { _, _ in
                fullTextMatches = nil
                fullTextIndex.removeAll()
                loadRecords()
            }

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
                    .lineLimit(1)
            }
            Button(capturing ? "停止抓包" : "开始抓包") { toggleCapture() }
                .disabled(captureBusy)
            if !embeddedInHub {
                Button(pcapActive ? "停止录制数据包" : "录制数据包") { togglePcap() }
                    .disabled(pcapBusy)
                    .help("录制原始网络数据包（PCAP），可用 Wireshark 分析")
            }
            Button("刷新") { reloadSessions() }
            Button("打开目录") { openSessionDirectory() }
                .disabled(sessionDirectory == nil)
            Button("删除会话") { showDeleteConfirm = true }
                .disabled(sessionDirectory == nil || isSelectedSessionActive)
            Button(exportingHAR ? "导出中…" : "导出 HAR") { exportHAR() }
                .disabled(records.isEmpty || exportingHAR)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    // MARK: - 列表筛选栏（含会话内全文搜索）

    private var filterBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 4) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                TextField(fullTextSearch ? "全文搜索（URL / 头 / 正文）…" : "筛选 URL / 方法 / 状态 / 类型…",
                          text: $searchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 11))
                if fullTextScanning {
                    ProgressView().controlSize(.mini)
                }
                if !searchText.isEmpty {
                    Button {
                        searchText = ""
                        fullTextMatches = nil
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

            Toggle("搜正文", isOn: $fullTextSearch)
                .toggleStyle(.checkbox)
                .font(.system(size: 10.5))
                .help("在当前会话的请求/响应头与解码正文中全文检索")

            Picker("", selection: $methodFilter) {
                ForEach(Self.methodFilterOptions, id: \.self) { m in
                    Text(m).tag(m)
                }
            }
            .labelsHidden()
            .frame(width: 82)

            Picker("", selection: $statusFilter) {
                ForEach(StatusFilter.allCases) { s in
                    Text(s.rawValue).tag(s)
                }
            }
            .labelsHidden()
            .frame(width: 82)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(.quaternary.opacity(0.15))
        .onChange(of: searchText) { _, _ in triggerFullTextSearchIfNeeded() }
        .onChange(of: fullTextSearch) { _, _ in triggerFullTextSearchIfNeeded() }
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
            .contextMenu {
                Button("复制 URL") { copyText(record.url) }
                Button("复制响应正文") { copyResponseBody(for: record) }
                Button("复制为 cURL") { copyAsCURL(for: record) }
                Divider()
                Button("一键重放") { openReplay(for: record, autoSend: true) }
                Button("编辑重发…") { openReplay(for: record, autoSend: false) }
            }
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
            HStack(alignment: .top, spacing: 8) {
                Text("\(record.method) \(record.url)")
                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                    .textSelection(.enabled)
                Spacer()
                Button("复制 URL") { copyText(record.url) }
                    .font(.system(size: 10))
                Button("复制 cURL") { copyAsCURL(detail: detail) }
                    .font(.system(size: 10))
                if let respText = decodedResponseBody?.formatted.formattedText ?? decodedResponseBody?.formatted.rawText {
                    Button("复制响应") { copyText(respText) }
                        .font(.system(size: 10))
                }
                Button("重放") {
                    composerDraft = makeReplayDraft(detail, autoSend: true)
                }
                .font(.system(size: 10))
                Button("编辑重发") {
                    composerDraft = makeReplayDraft(detail, autoSend: false)
                }
                .font(.system(size: 10))
            }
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

    // MARK: - 导出 / 重放 / 删除会话 / 全文搜索

    private func copyAsCURL(detail: CaptureDetail) {
        let req = detail.record
        let reqHeaders = (detail.headers?.request ?? []).map { ($0.name, $0.value) }
        let reqBody = detail.requestBody
        let reqTE = detail.headers?.requestValue("Transfer-Encoding")
        let reqCE = req.requestBody?.contentEncoding ?? detail.headers?.requestValue("Content-Encoding")
        if reqBody == nil {
            let curl = HTTPBodyDecoder.buildCURL(
                method: req.method, url: req.url, headers: reqHeaders,
                body: nil, transferEncoding: reqTE, contentEncoding: reqCE
            )
            copyText(curl)
            notice = "已复制 cURL"
        } else {
            DispatchQueue.global(qos: .userInitiated).async {
                let curl = HTTPBodyDecoder.buildCURL(
                    method: req.method, url: req.url, headers: reqHeaders,
                    body: reqBody, transferEncoding: reqTE, contentEncoding: reqCE
                )
                DispatchQueue.main.async {
                    copyText(curl)
                    notice = "已复制 cURL"
                }
            }
        }
    }

    private func copyAsCURL(for record: CaptureRecord) {
        guard let dir = sessionDirectory else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            let loaded = CaptureReader.detail(of: record, in: dir)
            let curl = HTTPBodyDecoder.buildCURL(
                method: record.method,
                url: record.url,
                headers: (loaded.headers?.request ?? []).map { ($0.name, $0.value) },
                body: loaded.requestBody,
                transferEncoding: loaded.headers?.requestValue("Transfer-Encoding"),
                contentEncoding: record.requestBody?.contentEncoding ?? loaded.headers?.requestValue("Content-Encoding")
            )
            DispatchQueue.main.async {
                copyText(curl)
                notice = "已复制 cURL"
            }
        }
    }

    private func copyResponseBody(for record: CaptureRecord) {
        guard let dir = sessionDirectory else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            let loaded = CaptureReader.detail(of: record, in: dir)
            guard let raw = loaded.responseBody, !raw.isEmpty else {
                DispatchQueue.main.async { notice = "该记录没有响应正文" }
                return
            }
            let formatted = HTTPBodyDecoder.format(
                raw,
                contentType: record.responseBody?.contentType ?? record.contentType,
                transferEncoding: loaded.headers?.responseValue("Transfer-Encoding"),
                contentEncoding: record.responseBody?.contentEncoding ?? loaded.headers?.responseValue("Content-Encoding"),
                isChunkedHint: record.chunked == true
            )
            if case .image = formatted.kind {
                DispatchQueue.main.async { notice = "图片正文无法以文本复制" }
                return
            }
            let text = formatted.formattedText ?? formatted.rawText ?? ""
            DispatchQueue.main.async {
                if !text.isEmpty {
                    copyText(text)
                    notice = "已复制响应正文"
                } else {
                    notice = "响应正文为空"
                }
            }
        }
    }

    private func openReplay(for record: CaptureRecord, autoSend: Bool) {
        guard let dir = sessionDirectory else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            let loaded = CaptureReader.detail(of: record, in: dir)
            var bodyStr: String? = nil
            var rawBinary: Data? = nil
            if let raw = loaded.requestBody, !raw.isEmpty {
                let dec = HTTPBodyDecoder.decodePayload(
                    raw,
                    transferEncoding: loaded.headers?.requestValue("Transfer-Encoding"),
                    contentEncoding: record.requestBody?.contentEncoding ?? loaded.headers?.requestValue("Content-Encoding")
                )
                if let utf8 = String(data: dec.data, encoding: .utf8) {
                    bodyStr = utf8
                } else {
                    rawBinary = dec.data
                }
            }
            let headers = loaded.headers?.request ?? []
            let hasRedacted = !(loaded.headers?.redactedNames ?? []).isEmpty
                || headers.contains { $0.value == "***" }
            let draft = ReplayRequestDraft(
                method: record.method,
                url: record.url,
                headers: headers,
                body: bodyStr,
                rawBinaryBody: rawBinary,
                hasRedactedHeaders: hasRedacted,
                isBodyTruncated: record.requestBody?.truncated ?? false,
                autoSend: autoSend
            )
            DispatchQueue.main.async {
                composerDraft = draft
            }
        }
    }

    private func deleteCurrentSession() {
        guard let dir = sessionDirectory, !isSelectedSessionActive else { return }
        let removedName = sessionName
        MergedTunnel.captureCommand("capture-status") { text in
            let liveActive = Self.jsonString(from: text, key: "session") ?? ""
            if !liveActive.isEmpty {
                activeSessionName = liveActive
                capturing = true
                if liveActive == removedName {
                    notice = "该会话正在抓包中，请先停止抓包"
                    return
                }
            }
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    try FileManager.default.removeItem(at: dir)
                    DispatchQueue.main.async {
                        notice = "已删除会话：\(removedName)"
                        reloadSessions()
                    }
                } catch {
                    DispatchQueue.main.async {
                        notice = "删除失败：\(error.localizedDescription)"
                    }
                }
            }
        }
    }

    private func triggerFullTextSearchIfNeeded() {
        fullTextTask?.cancel()
        fullTextGeneration += 1
        let gen = fullTextGeneration
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard fullTextSearch, !q.isEmpty, let dir = sessionDirectory, !records.isEmpty else {
            fullTextMatches = nil
            fullTextScanning = false
            return
        }
        fullTextScanning = true
        let methodSnapshot = methodFilter
        let statusSnapshot = statusFilter
        let snapshot = records.filter { record in
            if methodSnapshot != "全部方法", record.method.uppercased() != methodSnapshot {
                return false
            }
            switch statusSnapshot {
            case .all: return true
            case .s2xx: return record.status.map { (200..<300).contains($0) } ?? false
            case .s3xx: return record.status.map { (300..<400).contains($0) } ?? false
            case .s4xx: return record.status.map { (400..<500).contains($0) } ?? false
            case .s5xx: return record.status.map { (500..<600).contains($0) } ?? false
            case .error: return record.error != nil || record.status == nil
            }
        }
        let existingIndex = fullTextIndex
        fullTextTask = Task.detached(priority: .utility) {
            try? await Task.sleep(for: .milliseconds(150))
            guard !Task.isCancelled else { return }
            var matched = Set<Int>()
            var newIndexEntries: [Int: String] = [:]
            for record in snapshot {
                if Task.isCancelled { return }
                if let cachedText = existingIndex[record.sequence] {
                    if cachedText.range(of: q, options: .caseInsensitive) != nil {
                        matched.insert(record.sequence)
                    }
                    continue
                }
                let detail = CaptureReader.detail(of: record, in: dir)
                var parts: [String] = []
                if let headers = detail.headers {
                    for h in headers.request + headers.response {
                        parts.append("\(h.name): \(h.value)")
                    }
                }
                if record.requestBody?.isText != false, let reqBody = detail.requestBody, !reqBody.isEmpty {
                    let dec = HTTPBodyDecoder.decodePayload(
                        reqBody,
                        transferEncoding: detail.headers?.requestValue("Transfer-Encoding"),
                        contentEncoding: record.requestBody?.contentEncoding ?? detail.headers?.requestValue("Content-Encoding"),
                        maxOutputBytes: 1024 * 1024
                    )
                    if let text = String(data: dec.data, encoding: .utf8) {
                        parts.append(text)
                    }
                }
                if record.responseBody?.isText != false, let respBody = detail.responseBody, !respBody.isEmpty {
                    let dec = HTTPBodyDecoder.decodePayload(
                        respBody,
                        transferEncoding: detail.headers?.responseValue("Transfer-Encoding"),
                        contentEncoding: record.responseBody?.contentEncoding ?? detail.headers?.responseValue("Content-Encoding"),
                        isChunkedHint: record.chunked == true,
                        maxOutputBytes: 1024 * 1024
                    )
                    if let text = String(data: dec.data, encoding: .utf8) {
                        parts.append(text)
                    }
                }
                let combined = parts.joined(separator: "\n")
                newIndexEntries[record.sequence] = combined
                if combined.range(of: q, options: .caseInsensitive) != nil {
                    matched.insert(record.sequence)
                }
            }
            guard !Task.isCancelled else { return }
            await MainActor.run {
                guard gen == fullTextGeneration else { return }
                if !newIndexEntries.isEmpty {
                    fullTextIndex.merge(newIndexEntries) { _, new in new }
                }
                fullTextMatches = matched
                fullTextScanning = false
            }
        }
    }

    // MARK: - 抓包会话启停

    private func refreshCaptureStatus() {
        MergedTunnel.captureCommand("capture-status") { text in
            let name = Self.jsonString(from: text, key: "session") ?? ""
            activeSessionName = name
            capturing = !name.isEmpty
        }
    }

    private func toggleCapture() {
        guard !captureBusy else { return }
        captureBusy = true
        let start = !capturing
        MergedTunnel.captureCommand(start ? "capture-start" : "capture-stop") { text in
            captureBusy = false
            if start {
                if let name = Self.jsonString(from: text, key: "session"), !name.isEmpty {
                    capturing = true
                    activeSessionName = name
                    reloadSessions(selecting: name)
                    notice = "正在抓包：\(name)"
                } else {
                    capturing = false
                    activeSessionName = ""
                    notice = "抓包未开始：隧道未连接或会话目录不可用"
                }
            } else {
                capturing = false
                activeSessionName = ""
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

    private func togglePcap() {
        guard !pcapBusy else { return }
        pcapBusy = true
        let start = !pcapActive
        MergedTunnel.captureCommand(start ? "pcap-start" : "pcap-stop") { text in
            pcapBusy = false
            if start {
                if let name = Self.jsonString(from: text, key: "file"), !name.isEmpty {
                    pcapActive = true
                    notice = "数据包正在写入：\(name)（原始 IP 流量）"
                } else {
                    pcapActive = false
                    notice = "数据包录制未开始：隧道未连接或目录不可用"
                }
            } else {
                pcapActive = false
                let bytes = Self.jsonInt(from: text, key: "bytes") ?? 0
                let dropped = Self.jsonInt(from: text, key: "dropped") ?? 0
                notice = "数据包录制已停止（\(bytes / 1024)KB，丢弃 \(dropped) 包）"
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
                triggerFullTextSearchIfNeeded()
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
                let img: NSImage? = {
                    if case .image = formatted.kind { return NSImage(data: formatted.decodedData) }
                    return nil
                }()
                return DecodedHTTPBodySnapshot(
                    formatted: formatted,
                    originalSize: record.requestBody?.originalSize ?? raw.count,
                    truncated: record.requestBody?.truncated ?? false,
                    contentType: reqCT,
                    contentEncoding: reqCE,
                    previewImage: img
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
                let img: NSImage? = {
                    if case .image = formatted.kind { return NSImage(data: formatted.decodedData) }
                    return nil
                }()
                return DecodedHTTPBodySnapshot(
                    formatted: formatted,
                    originalSize: record.responseBody?.originalSize ?? raw.count,
                    truncated: record.responseBody?.truncated ?? false,
                    contentType: respCT,
                    contentEncoding: respCE,
                    previewImage: img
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

    private func makeReplayDraft(_ d: CaptureDetail, autoSend: Bool) -> ReplayRequestDraft {
        let headers = d.headers?.request ?? []
        let hasRedacted = !(d.headers?.redactedNames ?? []).isEmpty || headers.contains { $0.value == "***" }
        let rawText = decodedRequestBody?.formatted.rawText
        let rawBin: Data? = (rawText == nil) ? decodedRequestBody?.formatted.decodedData : nil
        return ReplayRequestDraft(
            method: d.record.method,
            url: d.record.url,
            headers: headers,
            body: rawText,
            rawBinaryBody: rawBin,
            hasRedactedHeaders: hasRedacted,
            isBodyTruncated: d.record.requestBody?.truncated ?? false,
            autoSend: autoSend
        )
    }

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
        Self.binaryByteFormatter.string(fromByteCount: Int64(bytes))
    }
}
