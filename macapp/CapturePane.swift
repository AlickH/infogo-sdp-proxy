import SwiftUI
import FlameShared
import AppKit
import Combine

/// 解密抓包：浏览 MITM 落盘会话、查看单条事务、全文搜索、重放与导出 HAR。
///
/// ## 数据从哪来
///
/// 落盘会话由 NE 写在共享容器（`mitm-capture/<时间戳>/`），主 App 只读。
/// 复用 `CaptureReader` 的读侧，不重新实现目录格式；头/body 的脱敏发生在
/// 写入时，所以这里看到的、导出的都是脱敏后的内容。
struct CapturePane: View {
    /// 是否嵌入抓包主页「流量」Tab 中（嵌入时由外层统一承载标题栏、搜索栏与筛选菜单）。
    var embeddedInHub: Bool = false
    /// 嵌入抓包主页时由外层工具栏传入的共享搜索与筛选模型。
    var toolbarFilter: CaptureToolbarFilterModel? = nil

    private typealias StatusFilter = CaptureStatusFilter

    private enum ReqSubTab: String, CaseIterable, Identifiable {
        case header = "Header"
        case query = "Query"
        case body = "Body"

        var id: String { rawValue }
    }

    private enum RespSubTab: String, CaseIterable, Identifiable {
        case header = "Header"
        case body = "Body"

        var id: String { rawValue }
    }

    private struct CaptureTableRow: Identifiable {
        let record: CaptureRecord
        var id: Int { record.sequence }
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
    @State private var appFilter = "全部应用"
    @State private var expression: CaptureFilter = {
        var filter = CaptureFilter()
        filter.hideApple = false
        filter.hideCrashReporters = false
        return filter
    }()
    @State private var savedFilters: [SavedCaptureFilter] = []
    @State private var appliedSavedName = "未应用保存过滤器"
    @State private var showSaveFilterDialog = false
    @State private var saveFilterName = ""
    @State private var headerIndex: [Int: (request: [String], response: [String])] = [:]
    @State private var headerIndexGeneration = 0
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
    @ObservedObject private var diffStore = MITMDiffStore.shared
    @State private var exportingHAR = false
    @State private var sessionsGeneration = 0
    @State private var recordsGeneration = 0
    @State private var detailGeneration = 0
    @State private var inspectorHeight: CGFloat = 280
    @State private var dragStartHeight: CGFloat? = nil
    @State private var isHoveringDivider = false
    @State private var reqSubTab: ReqSubTab = .header
    @State private var respSubTab: RespSubTab = .body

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

    /// 自动刷新任务键：抓包状态、活动会话或当前会话变化时重启轮询；
    /// 页面离场时 `.task` 自动取消。
    private var autoRefreshID: String {
        "\(capturing)|\(activeSessionName)|\(sessionName)"
    }

    private var availableApps: [String] {
        var seen = Set<String>()
        var out: [String] = []
        for record in records {
            guard let name = record.processName, !name.isEmpty, seen.insert(name).inserted else { continue }
            out.append(name)
        }
        return out.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    /// 界面表达式评估时关闭噪声隐藏（落盘口径由 NE 配置决定，界面只做二次筛选）。
    private func uiExpression(from filter: CaptureFilter) -> CaptureFilter {
        var copy = filter
        copy.hideApple = false
        copy.hideCrashReporters = false
        return copy
    }

    private func probe(for record: CaptureRecord) -> CaptureFilterProbe {
        var probe = CaptureFilterProbe()
        probe.url = record.url
        probe.host = record.host
        if let question = record.path.firstIndex(of: "?") {
            probe.query = String(record.path[record.path.index(after: question)...])
        }
        probe.method = record.method
        probe.scheme = record.scheme
        probe.status = record.status
        probe.durationMs = record.durationMs
        probe.requestBodySize = record.requestBody?.originalSize
        probe.responseBodySize = record.responseBody?.originalSize
        probe.processName = record.processName
        if let lines = headerIndex[record.sequence] {
            probe.requestHeaders = lines.request
            probe.responseHeaders = lines.response
        }
        return probe
    }

    /// 头维度生效时异步补齐全部记录的头行索引（只读头文件经 detail）。
    private func loadHeaderIndexIfNeeded() {
        guard expression.hasActiveExpression,
              !expression.requestHeaderContains.isEmpty || !expression.responseHeaderContains.isEmpty,
              let dir = sessionDirectory, !records.isEmpty else { return }
        let missing = records.filter { headerIndex[$0.sequence] == nil }
        guard !missing.isEmpty else { return }
        headerIndexGeneration += 1
        let gen = headerIndexGeneration
        let snapshot = missing
        DispatchQueue.global(qos: .userInitiated).async {
            var loaded: [Int: (request: [String], response: [String])] = [:]
            for record in snapshot {
                let detail = CaptureReader.detail(of: record, in: dir)
                loaded[record.sequence] = (
                    detail.headers?.request.map { "\($0.name): \($0.value)" } ?? [],
                    detail.headers?.response.map { "\($0.name): \($0.value)" } ?? []
                )
            }
            DispatchQueue.main.async {
                guard gen == headerIndexGeneration else { return }
                headerIndex.merge(loaded) { _, new in new }
            }
        }
    }

    private func optionalIntBinding(_ keyPath: WritableKeyPath<CaptureFilter, Int?>) -> Binding<String> {
        Binding(
            get: { expression[keyPath: keyPath].map(String.init) ?? "" },
            set: { text in
                let trimmed = text.trimmingCharacters(in: .whitespaces)
                expression[keyPath: keyPath] = trimmed.isEmpty ? nil : Int(trimmed)
            }
        )
    }

    private func saveCurrentFilter() {
        let name = saveFilterName.trimmingCharacters(in: .whitespaces)
        let finalName = name.isEmpty ? "过滤器 \(savedFilters.count + 1)" : name
        let entry = SavedCaptureFilter(name: finalName, filter: expression)
        savedFilters.append(entry)
        MITMSettings.setSavedCaptureFilters(savedFilters)
        toolbarFilter?.savedFilters = savedFilters
        appliedSavedName = finalName
        saveFilterName = ""
    }

    private func deleteAppliedSavedFilter() {
        guard let entry = savedFilters.first(where: { $0.name == appliedSavedName }) else { return }
        savedFilters.removeAll { $0.id == entry.id }
        MITMSettings.setSavedCaptureFilters(savedFilters)
        toolbarFilter?.savedFilters = savedFilters
        appliedSavedName = "未应用保存过滤器"
    }

    private var filteredRecords: [CaptureRecord] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return records.filter { record in
            if methodFilter != "全部方法", record.method.uppercased() != methodFilter {
                return false
            }
            if appFilter != "全部应用", record.processName != appFilter {
                return false
            }
            if expression.hasActiveExpression,
               !expression.matches(probe: probe(for: record)) {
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
                    || (record.processName?.range(of: q, options: .caseInsensitive) != nil)
                    || (record.processPath?.range(of: q, options: .caseInsensitive) != nil)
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
                if !embeddedInHub {
                    filterBar
                    Divider()
                } else if fullTextScanning {
                    activeFilterBanner
                    Divider()
                }

                recordTable
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                if selection != nil {
                    inspectorResizeHandle
                    detailInspectorPane
                        .frame(maxWidth: .infinity)
                        .frame(height: inspectorHeight)
                        .clipped()
                }

                captureStatusBar
            }
        }
        .clipped()
        .navigationTitle(embeddedInHub ? "抓包" : "解密抓包")
        .onAppear {
            syncFromToolbarFilter()
            savedFilters = MITMSettings.savedCaptureFilters
            reloadSessions()
            refreshCaptureStatus()
            if !embeddedInHub {
                refreshPcapStatus()
            }
        }
        .onReceive(toolbarFilter?.$searchText.eraseToAnyPublisher() ?? Empty().eraseToAnyPublisher()) { text in
            if searchText != text {
                searchText = text
                triggerFullTextSearchIfNeeded()
            }
        }
        .onReceive(toolbarFilter?.$fullTextSearch.eraseToAnyPublisher() ?? Empty().eraseToAnyPublisher()) { flag in
            if fullTextSearch != flag {
                fullTextSearch = flag
                triggerFullTextSearchIfNeeded()
            }
        }
        .onReceive(toolbarFilter?.$methodFilter.eraseToAnyPublisher() ?? Empty().eraseToAnyPublisher()) { method in
            if methodFilter != method { methodFilter = method }
        }
        .onReceive(toolbarFilter?.$appFilter.eraseToAnyPublisher() ?? Empty().eraseToAnyPublisher()) { app in
            if appFilter != app { appFilter = app }
        }
        .onReceive(toolbarFilter?.$appliedSavedFilter.eraseToAnyPublisher() ?? Empty().eraseToAnyPublisher()) { saved in
            if let saved {
                expression = uiExpression(from: saved.filter)
                appliedSavedName = saved.name
            } else {
                expression = uiExpression(from: CaptureFilter())
                appliedSavedName = "未应用保存过滤器"
            }
        }
        .onChange(of: expression.requestHeaderContains) { _, _ in loadHeaderIndexIfNeeded() }
        .onChange(of: expression.responseHeaderContains) { _, _ in loadHeaderIndexIfNeeded() }
        .onChange(of: records.count) { _, _ in loadHeaderIndexIfNeeded() }
        .onChange(of: availableApps) { _, apps in
            if let toolbarFilter, toolbarFilter.availableApps != apps {
                toolbarFilter.availableApps = apps
            }
        }
        .onReceive(toolbarFilter?.$statusFilter.eraseToAnyPublisher() ?? Empty().eraseToAnyPublisher()) { status in
            if statusFilter != status { statusFilter = status }
        }
        .onReceive(toolbarFilter?.refreshRequested.eraseToAnyPublisher() ?? Empty().eraseToAnyPublisher()) { target in
            guard target == .traffic else { return }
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
        .task(id: autoRefreshID) {
            guard capturing, isSelectedSessionActive else { return }
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                guard !Task.isCancelled else { return }
                autoRefreshTick()
            }
        }
        .sheet(item: $composerDraft) { draft in
            RequestComposerSheet(draft: draft)
        }
        .alert("保存当前过滤器", isPresented: $showSaveFilterDialog) {
            TextField("过滤器名称", text: $saveFilterName)
            Button("保存") { saveCurrentFilter() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将当前多维表达式保存为命名过滤器，抓包页与请求页均可应用，重启后保留。")
        }
        .sheet(item: $diffStore.activeComparison) { pair in
            MITMDiffSheet(initialPair: pair)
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
        HStack(spacing: 8) {
            Picker("会话", selection: $sessionName) {
                ForEach(sessions) { session in
                    Text(label(for: session)).tag(session.name)
                }
            }
            .labelsHidden()
            .frame(minWidth: 150, maxWidth: 220)
            .onChange(of: sessionName) { _, _ in
                fullTextMatches = nil
                fullTextIndex.removeAll()
                loadRecords()
            }

            if let summary = sessions.first(where: { $0.name == sessionName }) {
                Text(summaryText(summary))
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            Spacer(minLength: 4)
            if let notice {
                Text(notice)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            Button {
                toggleCapture()
            } label: {
                HStack(spacing: 5) {
                    Circle()
                        .fill(capturing ? Color.red : Color.secondary.opacity(0.45))
                        .frame(width: 7, height: 7)
                    Text(capturing ? "停止抓包" : "开始抓包")
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(capturing ? .red : .accentColor)
            .controlSize(.small)
            .disabled(captureBusy)
            if !embeddedInHub {
                Button(pcapActive ? "停止录制数据包" : "录制数据包") { togglePcap() }
                    .controlSize(.small)
                    .disabled(pcapBusy)
                    .help("录制原始网络数据包（PCAP），可用 Wireshark 分析")
                Button {
                    reloadSessions()
                    refreshCaptureStatus()
                    refreshPcapStatus()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .controlSize(.small)
                .help("刷新会话列表")
            }

            Menu {
                Button {
                    openSessionDirectory()
                } label: {
                    Label("在访达中打开目录", systemImage: "folder")
                }
                .disabled(sessionDirectory == nil)

                Button {
                    exportHAR()
                } label: {
                    Label(exportingHAR ? "正在导出 HAR…" : "导出 HAR…", systemImage: "square.and.arrow.up")
                }
                .disabled(records.isEmpty || exportingHAR)

                Divider()

                Button(role: .destructive) {
                    showDeleteConfirm = true
                } label: {
                    Label("删除当前会话", systemImage: "trash")
                }
                .disabled(sessionDirectory == nil || isSelectedSessionActive)
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .help("更多会话操作")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private func syncFromToolbarFilter() {
        guard let toolbarFilter else { return }
        searchText = toolbarFilter.searchText
        fullTextSearch = toolbarFilter.fullTextSearch
        methodFilter = toolbarFilter.methodFilter
        statusFilter = toolbarFilter.statusFilter
    }

    private var activeFilterTags: [String] {
        var tags: [String] = []
        if methodFilter != "全部方法" { tags.append(methodFilter) }
        if statusFilter != .all { tags.append(statusFilter.rawValue) }
        if fullTextSearch { tags.append("全文检索") }
        return tags
    }

    /// 嵌入模式下当工具栏筛选生效或正在全文检索时，在列表顶部展示轻量状态条（可一键清除）。
    private var activeFilterBanner: some View {
        HStack(spacing: 6) {
            if fullTextScanning {
                ProgressView().controlSize(.mini)
                Text("正在检索正文…")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
            } else {
                Image(systemName: "line.3.horizontal.decrease.circle.fill")
                    .font(.system(size: 10))
                    .foregroundStyle(Color.accentColor)
                Text("筛选：\(activeFilterTags.joined(separator: " · "))")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            Button("清除") {
                toolbarFilter?.clearTrafficFilters()
                methodFilter = "全部方法"
                statusFilter = .all
                fullTextSearch = false
                fullTextMatches = nil
            }
            .buttonStyle(.borderless)
            .font(.system(size: 10.5))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(.quaternary.opacity(0.18))
    }

    /// 多维表达式编辑行：主机/响应头包含、时长与响应大小区间、AND/OR、保存与应用。
    private var expressionRow: some View {
        HStack(spacing: 8) {
            TextField("主机包含", text: $expression.hostContains)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 10.5, design: .monospaced))
                .frame(width: 110)
                .help("按 Host 子串筛选（不区分大小写）")
            TextField("响应头包含，如 token", text: $expression.responseHeaderContains)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 10.5, design: .monospaced))
                .frame(width: 170)
                .help("匹配响应头行（Name: Value）")
            TextField("时长 ≥ ms", text: optionalIntBinding(\CaptureFilter.minDurationMs))
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 10.5, design: .monospaced))
                .frame(width: 92)
                .help("最小耗时（毫秒），留空不限")
            TextField("大小 ≥ KB", text: Binding(
                get: { (expression.minResponseBodyBytes ?? 0) > 0 ? String((expression.minResponseBodyBytes ?? 0) / 1024) : "" },
                set: { text in
                    let trimmed = text.trimmingCharacters(in: .whitespaces)
                    expression.minResponseBodyBytes = trimmed.isEmpty ? nil : Int(trimmed).map { $0 * 1024 }
                }))
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 10.5, design: .monospaced))
                .frame(width: 86)
                .help("响应正文最小大小（KB），留空不限")
            TextField("大小 ≤ KB", text: Binding(
                get: { (expression.maxResponseBodyBytes ?? 0) > 0 ? String((expression.maxResponseBodyBytes ?? 0) / 1024) : "" },
                set: { text in
                    let trimmed = text.trimmingCharacters(in: .whitespaces)
                    expression.maxResponseBodyBytes = trimmed.isEmpty ? nil : Int(trimmed).map { $0 * 1024 }
                }))
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 10.5, design: .monospaced))
                .frame(width: 86)
                .help("响应正文最大大小（KB），留空不限")
            Picker("", selection: $expression.logic) {
                Text("AND").tag(CaptureFilter.Logic.and)
                Text("OR").tag(CaptureFilter.Logic.or)
            }
            .labelsHidden()
            .frame(width: 74)
            .help("多维条件组合方式")
            Picker("", selection: $appliedSavedName) {
                Text("未应用保存过滤器").tag("未应用保存过滤器")
                ForEach(savedFilters) { saved in
                    Text(saved.name).tag(saved.name)
                }
            }
            .labelsHidden()
            .frame(width: 140)
            .onChange(of: appliedSavedName) { _, name in
                if let saved = savedFilters.first(where: { $0.name == name }) {
                    expression = uiExpression(from: saved.filter)
                }
            }
            .help("应用已保存的过滤器")
            Button("保存过滤器") {
                saveFilterName = ""
                showSaveFilterDialog = true
            }
            .buttonStyle(.borderless)
            .font(.system(size: 10.5))
            if appliedSavedName != "未应用保存过滤器" {
                Button {
                    deleteAppliedSavedFilter()
                } label: {
                    Image(systemName: "trash")
                }
                .buttonStyle(.borderless)
                .help("删除当前应用的保存过滤器")
            }
            if expression.hasActiveExpression {
                Button("清除表达式") {
                    expression = uiExpression(from: CaptureFilter())
                    appliedSavedName = "未应用保存过滤器"
                }
                .buttonStyle(.borderless)
                .font(.system(size: 10.5))
            }
        }
    }

    // MARK: - 列表筛选栏（含会话内全文搜索）

    private var filterBar: some View {
        VStack(alignment: .leading, spacing: 6) {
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
            .help("按发起应用筛选")

            Picker("", selection: $appFilter) {
                Text("全部应用").tag("全部应用")
                ForEach(availableApps, id: \.self) { app in
                    Text(app).tag(app)
                }
            }
            .labelsHidden()
            .frame(width: 110)
            .help("按发起应用筛选")
        }
        expressionRow
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(.quaternary.opacity(0.15))
        .onChange(of: searchText) { _, _ in triggerFullTextSearchIfNeeded() }
        .onChange(of: fullTextSearch) { _, _ in triggerFullTextSearchIfNeeded() }
    }

    // MARK: - 记录表格（与请求页一致的上半区表格式列表）

    private var recordTable: some View {
        let shown = filteredRecords
        let rows = shown.map { CaptureTableRow(record: $0) }
        return Table(rows, selection: $selection) {
            TableColumn("状态") { row in
                Text(row.record.status.map(String.init) ?? (row.record.error != nil ? "ERR" : "-"))
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(statusColor(row.record.status))
            }
            .width(min: 44, ideal: 52, max: 64)

            TableColumn("方法") { row in
                Text(row.record.method)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundStyle(.primary)
            }
            .width(min: 48, ideal: 58, max: 72)

            TableColumn("URL") { row in
                Text("\(row.record.host)\(row.record.path)")
                    .font(.system(size: 11))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(row.record.url)
            }
            .width(min: 200, ideal: 360)

            TableColumn("应用") { row in
                Text(row.record.processName ?? "-")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .help(row.record.processPath ?? row.record.processName ?? "")
            }
            .width(min: 64, ideal: 92, max: 140)

            TableColumn("类型") { row in
                Text(shortContentType(row.record.contentType))
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .help(row.record.contentType ?? "")
            }
            .width(min: 60, ideal: 88, max: 130)

            TableColumn("大小") { row in
                Text(byteText(row.record.bytesDown))
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .trailing)
                    .help("上行 \(byteText(row.record.bytesUp)) · 下行 \(byteText(row.record.bytesDown))")
            }
            .width(min: 56, ideal: 72, max: 92)

            TableColumn("耗时") { row in
                Text(row.record.durationMs.map { "\($0)ms" } ?? "-")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .trailing)
            }
            .width(min: 50, ideal: 64, max: 80)

            TableColumn("规则") { row in
                if let err = row.record.error, !err.isEmpty {
                    Text(err)
                        .font(.system(size: 10.5))
                        .foregroundStyle(.red)
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help(err)
                } else {
                    Text(row.record.rule ?? "-")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
            }
            .width(min: 68, ideal: 110, max: 160)
        }
        .tableStyle(.inset(alternatesRowBackgrounds: true))
        .onChange(of: selection) { _, _ in loadDetail() }
        .contextMenu(forSelectionType: Int.self) { items in
            if let seq = items.first, let record = records.first(where: { $0.sequence == seq }) {
                Button("复制 URL") { copyText(record.url) }
                Button("复制响应正文") { copyResponseBody(for: record) }
                Button("复制为 cURL") { copyAsCURL(for: record) }
                Divider()
                Button("一键重放") { openReplay(for: record, autoSend: true) }
                Button("编辑重发…") { openReplay(for: record, autoSend: false) }
            }
        }
        .overlay {
            if shown.isEmpty {
                Text(records.isEmpty ? "这个会话没有记录" : "没有符合筛选条件的记录")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func shortContentType(_ raw: String?) -> String {
        guard let raw, !raw.isEmpty else { return "-" }
        let mime = raw.split(separator: ";").first.map { String($0).trimmingCharacters(in: .whitespaces) } ?? raw
        if let slash = mime.firstIndex(of: "/") {
            let sub = String(mime[mime.index(after: slash)...])
            if !sub.isEmpty { return sub }
        }
        return mime
    }

    // MARK: - 底部详情拖拽分隔条与双栏 Inspector（与请求页一致）

    private var inspectorResizeHandle: some View {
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
    }

    @ViewBuilder
    private var detailInspectorPane: some View {
        if let detail {
            VStack(spacing: 0) {
                detailTopActionBar(detail)
                Divider()
                if let error = detail.record.error, !error.isEmpty {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 10))
                        Text(error)
                            .font(.system(size: 10.5))
                            .textSelection(.enabled)
                    }
                    .foregroundStyle(.red)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.08))
                    Divider()
                }
                CaptureInspectorTwoColumnSplit {
                    requestSplitPane(detail)
                } right: {
                    responseSplitPane(detail)
                }
            }
        } else {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("正在加载请求详情…")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func detailTopActionBar(_ detail: CaptureDetail) -> some View {
        let record = detail.record
        return HStack(spacing: 8) {
            HStack(spacing: 5) {
                badgePill(record.method, color: .accentColor)
                if let status = record.status {
                    Text("\(status)")
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .foregroundStyle(statusColor(status))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1.5)
                        .background(statusColor(status).opacity(0.14), in: RoundedRectangle(cornerRadius: 4))
                }
                Text(record.url)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                    .help(record.url)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            HStack(spacing: 8) {
                if let duration = record.durationMs {
                    Text("\(duration)ms")
                }
                if let ttfb = record.ttfbMs {
                    Text("TTFB \(ttfb)ms")
                }
            }
            .font(.system(size: 10, design: .monospaced))
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: true, vertical: false)

            Menu {
                Button("复制 URL") { copyText(record.url) }
                Button("复制 cURL") { copyAsCURL(detail: detail) }
                if let respText = decodedResponseBody?.formatted.formattedText ?? decodedResponseBody?.formatted.rawText {
                    Button("复制响应正文") { copyText(respText) }
                }
                Divider()
                Button("重放请求") {
                    composerDraft = makeReplayDraft(detail, autoSend: true)
                }
                Button("编辑重发") {
                    composerDraft = makeReplayDraft(detail, autoSend: false)
                }
                Divider()
                Button("设为对比基准") {
                    let snap = MITMDiffSnapshot.fromCapture(
                        sessionID: sessionName,
                        detail: detail,
                        requestBody: decodedRequestBody,
                        responseBody: decodedResponseBody
                    )
                    diffStore.setBaseline(snap)
                    notice = "已设为对比基准"
                }
                if diffStore.baseline != nil {
                    Button("与基准对比") {
                        let snap = MITMDiffSnapshot.fromCapture(
                            sessionID: sessionName,
                            detail: detail,
                            requestBody: decodedRequestBody,
                            responseBody: decodedResponseBody
                        )
                        diffStore.compareWithBaseline(snap)
                    }
                }
            } label: {
                Image(systemName: "ellipsis.circle")
                    .font(.system(size: 12))
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .help("更多操作")

            Button {
                selection = nil
                self.detail = nil
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 11))
            }
            .buttonStyle(.borderless)
            .fixedSize()
            .help("关闭详情面板")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(.quaternary.opacity(0.2))
    }

    private func requestSplitPane(_ detail: CaptureDetail) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Text("请求")
                    .font(.system(size: 11, weight: .semibold))
                ForEach(ReqSubTab.allCases) { tab in
                    let label = (tab == .query && !queryItems.isEmpty) ? "Query (\(queryItems.count))" : tab.rawValue
                    inspectorSubTabButton(label, isActive: reqSubTab == tab) {
                        reqSubTab = tab
                    }
                }
                Spacer(minLength: 4)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(.quaternary.opacity(0.12))
            Divider()

            if reqSubTab == .body, let decodedRequestBody {
                MITMDecodedBodySectionView(
                    title: "请求正文",
                    snapshot: decodedRequestBody,
                    onCopyBody: copyText,
                    fillAvailableHeight: true
                )
                .padding(10)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        switch reqSubTab {
                        case .header:
                            MITMHeadersSectionView(
                                title: "请求头",
                                fields: detail.headers?.request ?? [],
                                redactedNames: Set(detail.headers?.redactedNames ?? [])
                            )
                        case .query:
                            if queryItems.isEmpty {
                                Text("该请求没有 URL Query 参数")
                                    .font(.system(size: 10.5))
                                    .foregroundStyle(.secondary)
                            } else {
                                MITMQuerySectionView(items: queryItems)
                            }
                        case .body:
                            Text("该请求没有携带正文")
                                .font(.system(size: 10.5))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .scrollIndicators(.hidden)
            }
        }
    }

    private func responseSplitPane(_ detail: CaptureDetail) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Text("响应")
                    .font(.system(size: 11, weight: .semibold))
                ForEach(RespSubTab.allCases) { tab in
                    inspectorSubTabButton(tab.rawValue, isActive: respSubTab == tab) {
                        respSubTab = tab
                    }
                }
                Spacer(minLength: 4)
                if let type = detail.record.contentType, !type.isEmpty {
                    Text(shortContentType(type))
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(.quaternary.opacity(0.12))
            Divider()

            if respSubTab == .body, let decodedResponseBody {
                MITMDecodedBodySectionView(
                    title: "响应正文",
                    snapshot: decodedResponseBody,
                    onCopyBody: copyText,
                    fillAvailableHeight: true
                )
                .padding(10)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        switch respSubTab {
                        case .header:
                            MITMHeadersSectionView(
                                title: "响应头",
                                fields: detail.headers?.response ?? [],
                                redactedNames: Set(detail.headers?.redactedNames ?? [])
                            )
                        case .body:
                            Text("该响应没有携带正文")
                                .font(.system(size: 10.5))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .scrollIndicators(.hidden)
            }
            if respSubTab == .body, let wsFrames = detail.record.wsFrames, !wsFrames.isEmpty {
                Divider()
                ScrollView {
                    MITMWebSocketSectionView(
                        frames: wsFrames.map {
                            WSFramePayload(direction: $0.direction, offsetMs: $0.offsetMs,
                                           opcode: $0.opcode, fin: $0.fin, rsv1: $0.rsv1,
                                           payloadBase64: $0.payloadBase64,
                                           payloadSize: $0.payloadSize, truncated: $0.truncated)
                        },
                        messages: (detail.record.wsMessages ?? []).map {
                            WSMessagePayload(direction: $0.direction, offsetMs: $0.offsetMs,
                                             opcode: $0.opcode, payloadBase64: $0.payloadBase64,
                                             payloadSize: $0.payloadSize,
                                             compressed: $0.compressed, truncated: $0.truncated)
                        }
                    )
                    .padding(10)
                }
                .frame(maxHeight: 340)
            }
        }
    }

    private func inspectorSubTabButton(_ title: String, isActive: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 10.5, weight: isActive ? .semibold : .regular))
                .foregroundStyle(isActive ? Color.accentColor : Color.secondary)
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(
                    isActive ? Color.accentColor.opacity(0.14) : Color.clear,
                    in: RoundedRectangle(cornerRadius: 4)
                )
        }
        .buttonStyle(.plain)
    }

    private func badgePill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold, design: .monospaced))
            .foregroundStyle(color)
            .padding(.horizontal, 5)
            .padding(.vertical, 1.5)
            .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: 4))
    }

    // MARK: - 底部状态栏（与请求页 RequestsStatusBarLeaf 一致）

    private var captureStatusBar: some View {
        let shown = filteredRecords
        let okCount = records.filter { ($0.status.map { (200..<300).contains($0) }) == true }.count
        let warnCount = records.filter { ($0.status.map { (400..<600).contains($0) }) == true }.count
        let errCount = records.filter { $0.error != nil || $0.status == nil }.count
        let isFiltered = !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || methodFilter != "全部方法"
            || statusFilter != .all
            || fullTextSearch

        return HStack(spacing: 10) {
            HStack(spacing: 10) {
                statusCountItem("2xx", okCount, .green)
                statusCountItem("4xx/5xx", warnCount, .orange)
                if errCount > 0 {
                    statusCountItem("错误", errCount, .red)
                }
            }
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)

            if methodFilter != "全部方法" {
                filterTagCapsule(methodFilter, tint: .accentColor) {
                    methodFilter = "全部方法"
                    toolbarFilter?.methodFilter = "全部方法"
                }
            }
            if statusFilter != .all {
                filterTagCapsule(statusFilter.rawValue, tint: .teal) {
                    statusFilter = .all
                    toolbarFilter?.statusFilter = .all
                }
            }
            if fullTextSearch {
                filterTagCapsule("全文检索", tint: .purple) {
                    fullTextSearch = false
                    fullTextMatches = nil
                    toolbarFilter?.fullTextSearch = false
                }
            }

            Spacer(minLength: 6)

            Text(isFiltered ? "显示 \(shown.count) / 共 \(records.count) 条" : "共 \(records.count) 条")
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

    private func statusCountItem(_ label: String, _ value: Int, _ tint: Color) -> some View {
        HStack(spacing: 4) {
            Circle().fill(tint).frame(width: 5, height: 5)
            Text(label).foregroundStyle(.secondary)
            Text("\(value)")
        }
    }

    private func filterTagCapsule(_ title: String, tint: Color, onClear: @escaping () -> Void) -> some View {
        Button(action: onClear) {
            HStack(spacing: 4) {
                Text(title)
                Image(systemName: "xmark")
                    .font(.system(size: 8, weight: .bold))
                    .opacity(0.75)
            }
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(tint.opacity(0.16), in: Capsule())
            .foregroundStyle(tint)
        }
        .buttonStyle(.plain)
        .help("点击取消「\(title)」筛选")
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

    /// 轮询节拍：先同步抓包状态（外部停止时状态键变化会终止本任务），
    /// 再比对会话目录记录文件数，变化时才全量重读列表。
    private func autoRefreshTick() {
        refreshCaptureStatus()
        guard capturing, isSelectedSessionActive, let dir = sessionDirectory else { return }
        let entries = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        let recordFileCount = entries.filter { name in
            name.hasSuffix(".json") && name != "meta.json" && name.first?.isNumber == true
        }.count
        if recordFileCount != records.count {
            loadRecords()
        }
    }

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
                    // 同步持久化开关，保证概览页与菜单栏的「流量抓包」状态与抓包页一致
                    if !MITMSettings.isCaptureEnabled {
                        MITMSettings.setCaptureEnabled(true)
                    }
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
                // 同步关闭持久化的「启动时自动抓包」开关，避免下次重启/热重载时抓包再次自动打开
                if MITMSettings.isCaptureEnabled {
                    MITMSettings.setCaptureEnabled(false)
                    MergedTunnel.shared.refreshMITMConfig()
                }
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
                    nextSelection = nil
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
        panel.nameFieldStringValue = "flame-capture-\(sessionName).har"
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

/// 底部详情双栏容器（左：请求 / 右：响应），支持拖拽中线调整左右比例，样式与请求页 Inspector 一致。
private struct CaptureInspectorTwoColumnSplit<Left: View, Right: View>: View {
    @ViewBuilder let left: () -> Left
    @ViewBuilder let right: () -> Right

    @State private var splitRatio: CGFloat = 0.5
    @State private var dragStartRatio: CGFloat? = nil
    @State private var isHoveringDivider = false

    var body: some View {
        GeometryReader { geo in
            let dividerWidth: CGFloat = 10
            let available = max(120, geo.size.width - dividerWidth)
            let minPane = min(180, available * 0.35)
            let leftWidth = min(max(minPane, available * splitRatio), max(minPane, available - minPane))
            let rightWidth = max(0, available - leftWidth)

            HStack(spacing: 0) {
                left()
                    .frame(width: leftWidth, height: geo.size.height, alignment: .topLeading)
                    .clipped()

                ZStack {
                    Capsule()
                        .fill(Color.primary.opacity((isHoveringDivider || dragStartRatio != nil) ? 0.55 : 0.30))
                        .frame(width: 3.5, height: 32)
                }
                .frame(width: dividerWidth, height: geo.size.height)
                .background(.bar)
                .overlay(alignment: .leading) {
                    Rectangle().fill(Color.primary.opacity(0.08)).frame(width: 0.5)
                }
                .overlay(alignment: .trailing) {
                    Rectangle().fill(Color.primary.opacity(0.08)).frame(width: 0.5)
                }
                .contentShape(Rectangle())
                .onHover { inside in
                    if inside && !isHoveringDivider {
                        isHoveringDivider = true
                        NSCursor.resizeLeftRight.push()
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
                            if dragStartRatio == nil {
                                dragStartRatio = splitRatio
                            }
                            let base = dragStartRatio ?? splitRatio
                            let deltaRatio = value.translation.width / max(1, available)
                            splitRatio = min(0.8, max(0.2, base + deltaRatio))
                        }
                        .onEnded { _ in
                            dragStartRatio = nil
                        }
                )

                right()
                    .frame(width: rightWidth, height: geo.size.height, alignment: .topLeading)
                    .clipped()
            }
        }
    }
}
