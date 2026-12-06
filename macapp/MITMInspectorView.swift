import SwiftUI
import AppKit

/// 实时 MITM 事务详情（由 NE `mitm-transaction-detail:<uuid>` 返回）。
struct MITMTransactionDetailPayload: Decodable, Sendable {
    let id: String
    let method: String
    let scheme: String
    let host: String
    let port: Int
    let path: String
    let url: String?
    let startedAt: Double?
    let endedAt: Double?
    let durationMs: Int?
    let ttfbMs: Int?
    let bytesUp: Int?
    let bytesDown: Int?
    let status: Int?
    let contentType: String?
    let contentLength: Int?
    let chunked: Bool?
    let rule: String?
    let policy: String?
    let error: String?
    let notes: [String]?
    let hasPreview: Bool?
    let requestHeaders: [HeaderField]?
    let responseHeaders: [HeaderField]?
    let redactedNames: [String]?
    let requestBodyBase64: String?
    let requestBodySize: Int?
    let requestBodyOriginalSize: Int?
    let requestBodyTruncated: Bool?
    let requestContentType: String?
    let requestContentEncoding: String?
    let requestChunked: Bool?
    let responseBodyBase64: String?
    let responseBodySize: Int?
    let responseBodyOriginalSize: Int?
    let responseBodyTruncated: Bool?
    let responseContentType: String?
    let responseContentEncoding: String?
    let responseChunked: Bool?

    var fullURL: String {
        if let url, !url.isEmpty { return url }
        let defaultPort = scheme == "https" ? 443 : 80
        let authority = port == defaultPort ? host : "\(host):\(port)"
        return "\(scheme)://\(authority)\(path)"
    }

    var requestBodyData: Data? {
        requestBodyBase64.flatMap { Data(base64Encoded: $0) }
    }

    var responseBodyData: Data? {
        responseBodyBase64.flatMap { Data(base64Encoded: $0) }
    }
}

/// 后台解码后的单条事务展示快照（RequestsPane 与 CapturePane 共用）。
struct DecodedHTTPBodySnapshot: Equatable, Sendable {
    let id = UUID()
    let formatted: HTTPBodyDecoder.FormattedBody
    let originalSize: Int
    let truncated: Bool
    let contentType: String?
    let contentEncoding: String?
    var previewImage: NSImage? = nil

    static func == (lhs: DecodedHTTPBodySnapshot, rhs: DecodedHTTPBodySnapshot) -> Bool {
        lhs.id == rhs.id
            && lhs.formatted == rhs.formatted
            && lhs.originalSize == rhs.originalSize
            && lhs.truncated == rhs.truncated
            && lhs.contentType == rhs.contentType
            && lhs.contentEncoding == rhs.contentEncoding
    }
}

/// 共享的头部列表展示组件。
struct MITMHeadersSectionView: View {
    let title: String
    let fields: [HeaderField]
    let redactedNames: Set<String>

    var body: some View {
        if !fields.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(title)
                        .font(.system(size: 11, weight: .semibold))
                    Text("\(fields.count)")
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                    if !redactedNames.isEmpty {
                        Text("已脱敏敏感头")
                            .font(.system(size: 9))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Color.orange.opacity(0.14), in: Capsule())
                            .foregroundStyle(.orange)
                    }
                }
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(Array(fields.enumerated()), id: \.offset) { _, field in
                        HStack(alignment: .top, spacing: 6) {
                            Text(field.name + ":")
                                .font(.system(size: 10, weight: .medium, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                            Text(field.value)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(redactedNames.contains(field.name.lowercased()) ? .orange : .primary)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .padding(8)
                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
            }
        }
    }
}

/// 共享的 Query 参数展示组件。
struct MITMQuerySectionView: View {
    let items: [HTTPBodyDecoder.NameValue]

    var body: some View {
        if !items.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text("Query 参数")
                        .font(.system(size: 11, weight: .semibold))
                    Text("\(items.count)")
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(items) { item in
                        HStack(alignment: .top, spacing: 6) {
                            Text(item.name + ":")
                                .font(.system(size: 10, weight: .medium, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                            Text(item.value)
                                .font(.system(size: 10, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .padding(8)
                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
            }
        }
    }
}

/// 基于 AppKit `NSTextView`（TextKit 2 视口按需排版）的高性能只读等宽文本视图。
/// 相比 SwiftUI `Text`，可无截断展示数 MB 正文/Hex 而不阻塞主线程，并原生支持 `⌘F` 页内搜索。
private struct MonospacedReadOnlyTextView: NSViewRepresentable {
    let text: String
    var fontSize: CGFloat = 10

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView()
        scroll.drawsBackground = false
        scroll.borderType = .noBorder
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        scroll.autohidesScrollers = true

        if let tv = scroll.documentView as? NSTextView {
            tv.isEditable = false
            tv.isSelectable = true
            tv.isRichText = false
            tv.importsGraphics = false
            tv.font = NSFont.monospacedSystemFont(ofSize: fontSize, weight: .regular)
            tv.textColor = .labelColor
            tv.drawsBackground = false
            tv.textContainerInset = NSSize(width: 4, height: 6)
            tv.usesFindBar = true
            tv.isIncrementalSearchingEnabled = true
            tv.isAutomaticQuoteSubstitutionEnabled = false
            tv.isAutomaticDashSubstitutionEnabled = false
            tv.isAutomaticTextReplacementEnabled = false
            tv.isAutomaticSpellingCorrectionEnabled = false
            tv.isAutomaticLinkDetectionEnabled = false
            tv.isAutomaticDataDetectionEnabled = false
            tv.isVerticallyResizable = true
            tv.isHorizontallyResizable = false
            tv.textContainer?.widthTracksTextView = true
            tv.textContainer?.containerSize = NSSize(width: 0, height: CGFloat.greatestFiniteMagnitude)
            tv.string = text
            context.coordinator.lastText = text
        }
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let tv = scroll.documentView as? NSTextView else { return }
        if context.coordinator.lastText != text {
            tv.string = text
            context.coordinator.lastText = text
            tv.scrollToBeginningOfDocument(nil)
        }
    }

    final class Coordinator {
        var lastText: String = ""
    }

    /// 仅扫描前若干字符估算显示高度（O(1) 复杂度，不遍历大字符串），
    /// 短正文紧贴内容高度，长正文固定视口高度以启用 TextKit 2 按需排版。
    static func preferredHeight(for text: String, minHeight: CGFloat = 68, maxHeight: CGFloat = 380) -> CGFloat {
        var lines = 1
        var inspected = 0
        let sampleLimit = 4096
        for byte in text.utf8 {
            inspected += 1
            if byte == 0x0A {
                lines += 1
                if lines >= 26 { return maxHeight }
            }
            if inspected >= sampleLimit {
                return maxHeight
            }
        }
        // 粗略计入单行较长导致的软换行
        let wrappedEstimate = max(lines, (inspected + 79) / 80)
        let estimated = CGFloat(wrappedEstimate) * 14.5 + 18
        return min(maxHeight, max(minHeight, estimated))
    }
}

/// 共享的解码正文展示组件（JSON / Form / 文本 / 图片 / Hex；使用 AppKit NSTextView 无截断展示并支持 ⌘F 搜索）。
struct MITMDecodedBodySectionView: View {
    enum ViewMode: String, CaseIterable, Identifiable {
        case formatted = "格式化"
        case raw = "原文"
        case hex = "Hex"

        var id: String { rawValue }
    }

    let title: String
    let snapshot: DecodedHTTPBodySnapshot?
    let onCopyBody: ((String) -> Void)?

    @State private var mode: ViewMode = .formatted
    @State private var cachedHex: (id: UUID, text: String)?
    @State private var hexTask: Task<Void, Never>?
    @State private var asyncImage: (id: UUID, image: NSImage?)?

    private static let binaryByteFormatter: ByteCountFormatter = {
        let f = ByteCountFormatter()
        f.countStyle = .binary
        return f
    }()

    init(title: String, snapshot: DecodedHTTPBodySnapshot?, onCopyBody: ((String) -> Void)? = nil) {
        self.title = title
        self.snapshot = snapshot
        self.onCopyBody = onCopyBody
    }

    var body: some View {
        if let snapshot, snapshot.formatted.kind != .empty {
            let body = snapshot.formatted
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text(title)
                        .font(.system(size: 11, weight: .semibold))
                    kindBadge(body.kind)
                    if body.wasChunked {
                        tagBadge("chunked", color: .blue)
                    }
                    ForEach(body.appliedEncodings, id: \.self) { enc in
                        tagBadge(enc, color: .purple)
                    }
                    if snapshot.truncated {
                        tagBadge("已截断", color: .orange)
                    }
                    Text(sizeSummary(snapshot))
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if let textToCopy = copyableText(body, snapshotID: snapshot.id), let onCopyBody {
                        Button("复制正文") {
                            onCopyBody(textToCopy)
                        }
                        .buttonStyle(.borderless)
                        .font(.system(size: 10))
                    }
                    Picker("", selection: $mode) {
                        ForEach(ViewMode.allCases) { m in
                            Text(m.rawValue).tag(m)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 150)
                }

                if let note = body.note, !note.isEmpty {
                    Text(note)
                        .font(.system(size: 9.5))
                        .foregroundStyle(.orange)
                }

                contentView(body, snapshot: snapshot)
            }
            .onAppear {
                prepareAsyncAssetsIfNeeded(for: snapshot)
            }
            .onChange(of: snapshot.id) { _, _ in
                prepareAsyncAssetsIfNeeded(for: snapshot)
            }
            .onChange(of: mode) { _, _ in
                prepareAsyncAssetsIfNeeded(for: snapshot)
            }
            .onDisappear {
                hexTask?.cancel()
                hexTask = nil
            }
        }
    }

    private func prepareAsyncAssetsIfNeeded(for snapshot: DecodedHTTPBodySnapshot) {
        let body = snapshot.formatted
        let snapID = snapshot.id
        if case .image = body.kind, snapshot.previewImage == nil, asyncImage?.id != snapID {
            let data = body.decodedData
            Task.detached(priority: .userInitiated) {
                let img = NSImage(data: data)
                await MainActor.run {
                    asyncImage = (snapID, img)
                }
            }
        }
        let needsHex = mode == .hex || body.kind == .binary
            || (mode == .formatted && (body.formattedText ?? body.rawText) == nil)
        if needsHex, body.hexPreview == nil, cachedHex?.id != snapID {
            hexTask?.cancel()
            let data = body.decodedData
            hexTask = Task.detached(priority: .userInitiated) {
                let text = HTTPBodyDecoder.hexDump(data)
                guard !Task.isCancelled else { return }
                await MainActor.run {
                    cachedHex = (snapID, text)
                }
            }
        }
    }

    @ViewBuilder
    private func contentView(_ body: HTTPBodyDecoder.FormattedBody, snapshot: DecodedHTTPBodySnapshot) -> some View {
        switch mode {
        case .formatted:
            switch body.kind {
            case .image(let format):
                imagePreview(data: body.decodedData, format: format, snapshot: snapshot)
            case .form where !body.formItems.isEmpty:
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(body.formItems) { item in
                        HStack(alignment: .top, spacing: 6) {
                            Text(item.name + ":")
                                .font(.system(size: 10, weight: .medium, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                            Text(item.value)
                                .font(.system(size: 10, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .padding(8)
                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
            case .json, .text, .form:
                if let text = body.formattedText ?? body.rawText {
                    monospaceTextBox(text)
                } else {
                    hexView(body, snapshotID: snapshot.id)
                }
            case .binary:
                hexView(body, snapshotID: snapshot.id)
            case .empty:
                EmptyView()
            }
        case .raw:
            if let raw = body.rawText {
                monospaceTextBox(raw)
            } else {
                Text("（非 UTF-8 文本，可切换至 Hex 模式查看）")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
            }
        case .hex:
            hexView(body, snapshotID: snapshot.id)
        }
    }

    @ViewBuilder
    private func imagePreview(data: Data, format: String, snapshot: DecodedHTTPBodySnapshot) -> some View {
        let decoded = snapshot.previewImage
            ?? (asyncImage?.id == snapshot.id ? asyncImage?.image : nil)
        if let nsImage = decoded {
            VStack(alignment: .leading, spacing: 6) {
                Image(nsImage: nsImage)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 360, maxHeight: 260)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.primary.opacity(0.1), lineWidth: 0.5))
                Text("\(format) 图片 · \(Int(nsImage.size.width)) × \(Int(nsImage.size.height)) · \(byteText(data.count))")
                    .font(.system(size: 9.5, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            .padding(8)
            .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
        } else if asyncImage?.id == snapshot.id {
            Text("（\(format) 图片解码失败，共 \(byteText(data.count))）")
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
        } else {
            ProgressView().controlSize(.small).padding(8)
        }
    }

    @ViewBuilder
    private func monospaceTextBox(_ text: String) -> some View {
        MonospacedReadOnlyTextView(text: text)
            .frame(maxWidth: .infinity)
            .frame(height: MonospacedReadOnlyTextView.preferredHeight(for: text))
            .padding(4)
            .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
    }

    @ViewBuilder
    private func hexView(_ body: HTTPBodyDecoder.FormattedBody, snapshotID: UUID) -> some View {
        if let hex = body.hexPreview ?? (cachedHex?.id == snapshotID ? cachedHex?.text : nil) {
            monospaceTextBox(hex)
        } else {
            ProgressView().controlSize(.small).padding(8)
        }
    }

    private func kindBadge(_ kind: HTTPBodyDecoder.ContentKind) -> some View {
        let label: String
        let color: Color
        switch kind {
        case .json: label = "JSON"; color = .green
        case .form: label = "Form"; color = .teal
        case .text: label = "Text"; color = .secondary
        case .image(let fmt): label = fmt; color = .indigo
        case .binary: label = "Binary"; color = .gray
        case .empty: label = ""; color = .secondary
        }
        return tagBadge(label, color: color)
    }

    private func tagBadge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 9, weight: .medium, design: .monospaced))
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(color.opacity(0.14), in: Capsule())
            .foregroundStyle(color)
    }

    private func sizeSummary(_ snapshot: DecodedHTTPBodySnapshot) -> String {
        let decoded = byteText(snapshot.formatted.decodedSize)
        if snapshot.formatted.rawSize != snapshot.formatted.decodedSize {
            return "\(byteText(snapshot.formatted.rawSize)) → \(decoded)"
        }
        if snapshot.originalSize > snapshot.formatted.rawSize {
            return "\(decoded) / 总计 \(byteText(snapshot.originalSize))"
        }
        return decoded
    }

    private func copyableText(_ body: HTTPBodyDecoder.FormattedBody, snapshotID: UUID) -> String? {
        switch mode {
        case .formatted: return body.formattedText ?? body.rawText ?? body.hexPreview
        case .raw: return body.rawText ?? body.hexPreview
        case .hex:
            return body.hexPreview
                ?? (cachedHex?.id == snapshotID ? cachedHex?.text : nil)
        }
    }

    private func byteText(_ bytes: Int) -> String {
        Self.binaryByteFormatter.string(fromByteCount: Int64(bytes))
    }
}

/// 实时 MITM 事务详情抽屉（叶视图隔离：仅随选中 ID 按需 IPC 加载与后台解码，不随每秒列表刷新重绘）。
struct MITMTransactionInspectorView: View {
    let transactionID: String
    let fallbackSummary: String
    let onClose: () -> Void
    let onCopyText: (String) -> Void

    private nonisolated static let jsonDecoder = JSONDecoder()

    @State private var loading = true
    @State private var loadError: String?
    @State private var detail: MITMTransactionDetailPayload?
    @State private var queryItems: [HTTPBodyDecoder.NameValue] = []
    @State private var requestBody: DecodedHTTPBodySnapshot?
    @State private var responseBody: DecodedHTTPBodySnapshot?
    @State private var generation = 0
    @State private var composerDraft: ReplayRequestDraft?
    @State private var actionNotice: String?
    @State private var noticeTask: Task<Void, Never>?
    @State private var events: [RequestTimelineEvent] = []
    @State private var eventsGeneration = 0

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Text("MITM 请求详情")
                    .font(.system(size: 11.5, weight: .semibold))
                if let actionNotice {
                    Text(actionNotice)
                        .font(.system(size: 9.5))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if let detail {
                    Button("复制 URL") {
                        onCopyText(detail.fullURL)
                        actionNotice = "已复制 URL"
                    }
                    .buttonStyle(.borderless)
                    .font(.system(size: 10))

                    Button("复制 cURL") {
                        let reqMethod = detail.method
                        let reqURL = detail.fullURL
                        let reqHeaders = (detail.requestHeaders ?? []).map { ($0.name, $0.value) }
                        let reqBody = detail.requestBodyData
                        let reqTE = detail.requestChunked == true ? "chunked" : nil
                        let reqCE = detail.requestContentEncoding
                        if reqBody == nil {
                            let curl = HTTPBodyDecoder.buildCURL(
                                method: reqMethod, url: reqURL, headers: reqHeaders,
                                body: nil, transferEncoding: reqTE, contentEncoding: reqCE
                            )
                            onCopyText(curl)
                            actionNotice = "已复制 cURL"
                        } else {
                            Task.detached(priority: .userInitiated) {
                                let curl = HTTPBodyDecoder.buildCURL(
                                    method: reqMethod, url: reqURL, headers: reqHeaders,
                                    body: reqBody, transferEncoding: reqTE, contentEncoding: reqCE
                                )
                                await MainActor.run {
                                    onCopyText(curl)
                                    actionNotice = "已复制 cURL"
                                }
                            }
                        }
                    }
                    .buttonStyle(.borderless)
                    .font(.system(size: 10))

                    if let respText = responseBody?.formatted.formattedText ?? responseBody?.formatted.rawText {
                        Button("复制响应") {
                            onCopyText(respText)
                            actionNotice = "已复制响应正文"
                        }
                        .buttonStyle(.borderless)
                        .font(.system(size: 10))
                    }

                    Button("重放") {
                        composerDraft = makeReplayDraft(detail, autoSend: true)
                    }
                    .buttonStyle(.borderless)
                    .font(.system(size: 10))

                    Button("编辑重发") {
                        composerDraft = makeReplayDraft(detail, autoSend: false)
                    }
                    .buttonStyle(.borderless)
                    .font(.system(size: 10))
                }
                Button {
                    loadDetail()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11))
                }
                .buttonStyle(.borderless)
                .help("重新拉取详情")
                Button {
                    onClose()
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 11))
                }
                .buttonStyle(.borderless)
                .help("关闭详情面板")
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(.quaternary.opacity(0.2))

            Divider()

            if loading && detail == nil {
                VStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("正在拉取并解码…")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let detail {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        headerSummary(detail)
                        MITMQuerySectionView(items: queryItems)
                        MITMHeadersSectionView(
                            title: "请求头",
                            fields: detail.requestHeaders ?? [],
                            redactedNames: Set(detail.redactedNames ?? [])
                        )
                        MITMHeadersSectionView(
                            title: "响应头",
                            fields: detail.responseHeaders ?? [],
                            redactedNames: Set(detail.redactedNames ?? [])
                        )
                        MITMDecodedBodySectionView(
                            title: "请求正文",
                            snapshot: requestBody,
                            onCopyBody: onCopyText
                        )
                        MITMDecodedBodySectionView(
                            title: "响应正文",
                            snapshot: responseBody,
                            onCopyBody: onCopyText
                        )
                        if detail.hasPreview == false {
                            Text("该事务的内存预览已被淘汰（超出最近 200 条或 8 MiB 预算）")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                VStack(spacing: 8) {
                    Text(loadError ?? "无法加载事务详情")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    if !fallbackSummary.isEmpty {
                        Text(fallbackSummary)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.tertiary)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(20)
            }
        }
        .onAppear { loadDetail() }
        .onChange(of: transactionID) { _, _ in
            actionNotice = nil
            detail = nil
            queryItems = []
            requestBody = nil
            responseBody = nil
            loadDetail()
        }
        .sheet(item: $composerDraft) { draft in
            RequestComposerSheet(draft: draft)
        }
    }

    private func headerSummary(_ d: MITMTransactionDetailPayload) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(d.method)
                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(Color.accentColor.opacity(0.15), in: RoundedRectangle(cornerRadius: 4))
                    .foregroundStyle(Color.accentColor)
                if let status = d.status {
                    Text("\(status)")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(statusColor(status))
                }
                Text(d.fullURL)
                    .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                    .textSelection(.enabled)
                    .lineLimit(3)
            }
            HStack(spacing: 10) {
                if let duration = d.durationMs {
                    Text("耗时 \(duration)ms")
                }
                if let ttfb = d.ttfbMs {
                    Text("TTFB \(ttfb)ms")
                }
                if let up = d.bytesUp {
                    Text("↗ \(ByteCountFormatter.string(fromByteCount: Int64(up), countStyle: .binary))")
                }
                if let down = d.bytesDown {
                    Text("↘ \(ByteCountFormatter.string(fromByteCount: Int64(down), countStyle: .binary))")
                }
                if let ct = d.contentType, !ct.isEmpty {
                    Text(ct)
                }
            }
            .font(.system(size: 10, design: .monospaced))
            .foregroundStyle(.secondary)
            if let rule = d.rule, !rule.isEmpty {
                Text("规则：\(rule) → \(d.policy ?? "-")")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            if let notes = d.notes, !notes.isEmpty {
                Text(notes.joined(separator: " · "))
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            }
            if let error = d.error, !error.isEmpty {
                Text(error)
                    .font(.system(size: 10))
                    .foregroundStyle(.red)
            }
        }
    }

    private func loadDetail() {
        generation += 1
        let gen = generation
        loading = true
        loadError = nil
        let targetID = transactionID

        MergedTunnel.fetchMITMTransactionDetail(id: targetID) { data in
            guard let data else {
                Task { @MainActor in
                    guard gen == generation else { return }
                    loading = false
                    loadError = "隧道未连接，无法拉取 MITM 事务详情"
                }
                return
            }
            Task.detached(priority: .userInitiated) {
                guard let decoded = try? Self.jsonDecoder.decode(MITMTransactionDetailPayload.self, from: data) else {
                    await MainActor.run {
                        guard gen == generation else { return }
                        loading = false
                        loadError = "事务已过期或不在内存缓存中"
                    }
                    return
                }
                let q = HTTPBodyDecoder.parseQuery(fromURLString: decoded.fullURL)
                let reqSnap: DecodedHTTPBodySnapshot? = decoded.requestBodyData.map { raw in
                    let formatted = HTTPBodyDecoder.format(
                        raw,
                        contentType: decoded.requestContentType,
                        transferEncoding: decoded.requestChunked == true ? "chunked" : nil,
                        contentEncoding: decoded.requestContentEncoding,
                        isChunkedHint: decoded.requestChunked == true
                    )
                    let img: NSImage? = {
                        if case .image = formatted.kind { return NSImage(data: formatted.decodedData) }
                        return nil
                    }()
                    return DecodedHTTPBodySnapshot(
                        formatted: formatted,
                        originalSize: decoded.requestBodyOriginalSize ?? raw.count,
                        truncated: decoded.requestBodyTruncated ?? false,
                        contentType: decoded.requestContentType,
                        contentEncoding: decoded.requestContentEncoding,
                        previewImage: img
                    )
                }
                let respSnap: DecodedHTTPBodySnapshot? = decoded.responseBodyData.map { raw in
                    let formatted = HTTPBodyDecoder.format(
                        raw,
                        contentType: decoded.responseContentType ?? decoded.contentType,
                        transferEncoding: decoded.responseChunked == true ? "chunked" : nil,
                        contentEncoding: decoded.responseContentEncoding,
                        isChunkedHint: decoded.responseChunked == true
                    )
                    let img: NSImage? = {
                        if case .image = formatted.kind { return NSImage(data: formatted.decodedData) }
                        return nil
                    }()
                    return DecodedHTTPBodySnapshot(
                        formatted: formatted,
                        originalSize: decoded.responseBodyOriginalSize ?? raw.count,
                        truncated: decoded.responseBodyTruncated ?? false,
                        contentType: decoded.responseContentType ?? decoded.contentType,
                        contentEncoding: decoded.responseContentEncoding,
                        previewImage: img
                    )
                }
                await MainActor.run {
                    guard gen == generation else { return }
                    detail = decoded
                    queryItems = q
                    requestBody = reqSnap
                    responseBody = respSnap
                    loading = false
                }
            }
        }
    }

    private func makeReplayDraft(_ d: MITMTransactionDetailPayload, autoSend: Bool) -> ReplayRequestDraft {
        let headers = d.requestHeaders ?? []
        let hasRedacted = !(d.redactedNames ?? []).isEmpty || headers.contains { $0.value == "***" }
        let rawText = requestBody?.formatted.rawText
        let rawBin: Data? = (rawText == nil) ? requestBody?.formatted.decodedData : nil
        return ReplayRequestDraft(
            method: d.method,
            url: d.fullURL,
            headers: headers,
            body: rawText,
            rawBinaryBody: rawBin,
            hasRedactedHeaders: hasRedacted,
            isBodyTruncated: d.requestBodyTruncated ?? false,
            autoSend: autoSend
        )
    }

    private func statusColor(_ status: Int) -> Color {
        switch status {
        case 200..<300: return .green
        case 300..<400: return .blue
        case 400..<500: return .orange
        default: return .red
        }
    }
}

/// 统一请求详情抽屉（对标 Surge / Proxyman：所有选中行均可查看链路、时序与连接信息；
/// 若为 MITM HTTPS 或明文 HTTP，则进一步按需展示请求/响应头、解码正文与重放）。
/// 单条连接的生命周期事件（由 NE `request-events:<uuid>` 按需返回）。
struct RequestTimelineEvent: Decodable, Equatable, Sendable {
    let offsetMs: Int
    let category: String
    let message: String
}

/// 显式宽度双栏分割视图（替代嵌套 NSSplitView / HSplitView，避免 macOS 26 侧边栏安全区溢出）。
private struct InspectorTwoColumnSplit<Left: View, Right: View>: View {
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
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .clipped()
    }
}

/// 统一请求 / 连接详情检查器（适用于任意选中的连接或 HTTP / MITM 请求）。
struct RequestDetailInspectorView: View {
    private enum InspectorViewMode: String, CaseIterable, Identifiable {
        case http = "请求 / 响应"
        case overview = "事件概览"

        var id: String { rawValue }
    }

    private enum ReqSubTab: String, CaseIterable, Identifiable {
        case header = "Header"
        case query = "Query"
        case body = "Body"
        case raw = "Raw"

        var id: String { rawValue }
    }

    private enum RespSubTab: String, CaseIterable, Identifiable {
        case header = "Header"
        case body = "Body"
        case raw = "Raw"

        var id: String { rawValue }
    }

    let row: RequestRow
    let onClose: () -> Void
    let onCopyText: (String) -> Void
    let onAddRule: (_ host: String, _ exit: String) -> Void
    let onEnableMITM: (String) -> Void
    let onCloseConnection: (String) -> Void

    private nonisolated static let jsonDecoder = JSONDecoder()
    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss.SSS"
        return f
    }()

    @State private var viewMode: InspectorViewMode = .overview
    @State private var reqSubTab: ReqSubTab = .header
    @State private var respSubTab: RespSubTab = .body
    @State private var loading = false
    @State private var loadError: String?
    @State private var detail: MITMTransactionDetailPayload?
    @State private var loadedTransactionID: String?
    @State private var queryItems: [HTTPBodyDecoder.NameValue] = []
    @State private var requestBody: DecodedHTTPBodySnapshot?
    @State private var responseBody: DecodedHTTPBodySnapshot?
    @State private var generation = 0
    @State private var composerDraft: ReplayRequestDraft?
    @State private var actionNotice: String?
    @State private var noticeTask: Task<Void, Never>?
    @State private var events: [RequestTimelineEvent] = []
    @State private var eventsGeneration = 0

    private var copyAddressText: String {
        row.fullURL ?? row.url?.absoluteString ?? "\(row.host):\(row.port)"
    }

    private var isUnencryptedOrEncryptedHTTPS: Bool {
        !row.hasHTTPDetail && (row.protoText.uppercased().contains("HTTPS") || row.port == 443)
    }

    var body: some View {
        VStack(spacing: 0) {
            topActionBar
            Divider()
            if row.hasHTTPDetail && viewMode == .http {
                httpSplitContent
            } else {
                overviewSplitContent
            }
        }
        .clipped()
        .onAppear {
            viewMode = row.hasHTTPDetail ? .http : .overview
            syncHTTPDetailIfNeeded(force: false)
            loadEventsIfNeeded()
        }
        .onChange(of: row.id) { _, _ in
            actionNotice = nil
            events = []
            viewMode = row.hasHTTPDetail ? .http : .overview
            syncHTTPDetailIfNeeded(force: false)
            loadEventsIfNeeded()
        }
        .onChange(of: row.httpTransactionID) { _, newTxID in
            if newTxID != nil {
                viewMode = .http
            }
            syncHTTPDetailIfNeeded(force: false)
            loadEventsIfNeeded()
        }
        .onChange(of: row.hasPreview) { _, hasPreview in
            if hasPreview && detail == nil && !loading {
                syncHTTPDetailIfNeeded(force: true)
            }
        }
        .onChange(of: row.ended) { _, _ in
            loadEventsIfNeeded()
        }
        .onChange(of: row.connectMs) { _, _ in
            loadEventsIfNeeded()
        }
        .onChange(of: row.firstByteMs) { _, _ in
            loadEventsIfNeeded()
        }
        .onChange(of: row.protoText) { _, _ in
            loadEventsIfNeeded()
        }
        .onChange(of: row.statusCode) { _, _ in
            loadEventsIfNeeded()
        }
        .sheet(item: $composerDraft) { draft in
            RequestComposerSheet(draft: draft)
        }
    }

    // MARK: - 顶部操作栏

    private var topActionBar: some View {
        let displayURL = detail?.fullURL ?? row.fullURL ?? "\(row.host):\(row.port)"
        return HStack(spacing: 8) {
            HStack(spacing: 5) {
                if let method = row.method {
                    badgePill(method, color: .accentColor)
                } else {
                    badgePill(row.protoText, color: .secondary)
                }
                if let status = row.statusCode {
                    Text("\(status)")
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .foregroundStyle(statusColor(status))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1.5)
                        .background(statusColor(status).opacity(0.14), in: RoundedRectangle(cornerRadius: 4))
                } else {
                    badgePill(stateTitle(row.state), color: stateColor(row.state))
                }
                if row.isMITM {
                    badgePill("MITM", color: .purple)
                } else if row.hasHTTPDetail {
                    badgePill("HTTP", color: .blue)
                } else if isUnencryptedOrEncryptedHTTPS {
                    badgePill("未解密", color: .orange)
                        .help("TLS 加密透传，无法解析明文内容；可在右上角菜单中对该域名开启 MITM")
                }
                Text(displayURL)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                    .help(displayURL)
            }
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

            if let actionNotice {
                Text(actionNotice)
                    .font(.system(size: 9.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }

            if row.hasHTTPDetail {
                Picker("", selection: $viewMode) {
                    ForEach(InspectorViewMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 158)
                .fixedSize()
            }

            if row.hasHTTPDetail {
                Button {
                    syncHTTPDetailIfNeeded(force: true)
                    loadEventsIfNeeded()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11))
                }
                .buttonStyle(.borderless)
                .fixedSize()
                .help("重新拉取 HTTP 详情")
            }

            Menu {
                if !row.host.isEmpty {
                    Button(row.hasHTTPDetail ? "复制 URL" : "复制地址") {
                        onCopyText(detail?.fullURL ?? copyAddressText)
                        showNotice(row.hasHTTPDetail ? "已复制 URL" : "已复制地址")
                    }
                }
                if let detail {
                    Button("复制 cURL") {
                        copyCURL(from: detail)
                    }
                    if let respText = responseBody?.formatted.formattedText ?? responseBody?.formatted.rawText {
                        Button("复制响应正文") {
                            onCopyText(respText)
                            showNotice("已复制响应正文")
                        }
                    }
                    Divider()
                    Button("重放请求") {
                        composerDraft = makeReplayDraft(detail, autoSend: true)
                    }
                    Button("编辑重发") {
                        composerDraft = makeReplayDraft(detail, autoSend: false)
                    }
                }
                if row.state == .active, let relayID = row.relayID {
                    Divider()
                    Button("打断连接", role: .destructive) {
                        onCloseConnection(relayID)
                        showNotice("已发送断开指令")
                    }
                }
                if isUnencryptedOrEncryptedHTTPS, !row.host.isEmpty, !Self.isIPLiteral(row.host) {
                    Divider()
                    Button("对 \(row.host) 开启 MITM") {
                        onEnableMITM(row.host)
                        showNotice("已加入解密名单")
                    }
                }
                if !row.host.isEmpty {
                    Button("增加代理规则") {
                        onAddRule(row.host, row.exit)
                        showNotice("已添加规则")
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
                onClose()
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

    private func copyCURL(from detail: MITMTransactionDetailPayload) {
        let reqMethod = detail.method
        let reqURL = detail.fullURL
        let reqHeaders = (detail.requestHeaders ?? []).map { ($0.name, $0.value) }
        let reqBody = detail.requestBodyData
        let reqTE = detail.requestChunked == true ? "chunked" : nil
        let reqCE = detail.requestContentEncoding
        if reqBody == nil {
            let curl = HTTPBodyDecoder.buildCURL(
                method: reqMethod, url: reqURL, headers: reqHeaders,
                body: nil, transferEncoding: reqTE, contentEncoding: reqCE
            )
            onCopyText(curl)
            showNotice("已复制 cURL")
        } else {
            Task.detached(priority: .userInitiated) {
                let curl = HTTPBodyDecoder.buildCURL(
                    method: reqMethod, url: reqURL, headers: reqHeaders,
                    body: reqBody, transferEncoding: reqTE, contentEncoding: reqCE
                )
                await MainActor.run {
                    onCopyText(curl)
                    showNotice("已复制 cURL")
                }
            }
        }
    }

    private func showNotice(_ text: String) {
        noticeTask?.cancel()
        actionNotice = text
        noticeTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            actionNotice = nil
        }
    }

    // MARK: - 概览双栏（左：事件链路 / 右：时序与连接元信息，系统列表 + 吸顶标题）

    private var overviewSplitContent: some View {
        let startTimeText = Self.timeFormatter.string(from: Date(timeIntervalSince1970: row.startedAt))
        return InspectorTwoColumnSplit {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0, pinnedViews: [.sectionHeaders]) {
                    if let err = row.error, !err.isEmpty {
                        HStack(spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 10))
                            Text(err)
                                .font(.system(size: 10.5))
                                .textSelection(.enabled)
                        }
                        .foregroundStyle(.red)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.red.opacity(0.08))
                    }
                    Section {
                        groupedCard {
                            eventTimelineRows
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                    } header: {
                        stickySectionHeader("事件链路", trailing: startTimeText)
                    }
                }
            }
            .scrollIndicators(.hidden)
        } right: {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0, pinnedViews: [.sectionHeaders]) {
                    Section {
                        groupedCard {
                            timingWaterfallRows
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                    } header: {
                        stickySectionHeader("请求时序", trailing: "开始于 \(startTimeText)")
                    }

                    Section {
                        groupedCard {
                            connectionMetadataRows
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                    } header: {
                        stickySectionHeader("连接与流量信息")
                    }
                }
            }
            .scrollIndicators(.hidden)
        }
    }

    private func groupedCard<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(Color.primary.opacity(0.09), lineWidth: 0.5)
        )
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func stickySectionHeader(_ title: String, trailing: String? = nil) -> some View {
        HStack(spacing: 8) {
            Text(title)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.primary)
            Spacer(minLength: 6)
            if let trailing {
                Text(trailing)
                    .font(.system(size: 9.5, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.bar)
        .overlay(alignment: .top) {
            Rectangle().fill(Color.primary.opacity(0.08)).frame(height: 0.5)
        }
        .overlay(alignment: .bottom) {
            Rectangle().fill(Color.primary.opacity(0.08)).frame(height: 0.5)
        }
    }

    @ViewBuilder
    private var eventTimelineRows: some View {
        let items = displayedEvents
        ForEach(Array(items.enumerated()), id: \.offset) { idx, ev in
            eventTimelineRow(
                ev,
                isFirst: idx == 0,
                isLast: idx == items.count - 1
            )
            .padding(.horizontal, 12)
            .background(idx.isMultiple(of: 2) ? Color.clear : Color.primary.opacity(0.02))
            if idx < items.count - 1 {
                Divider()
                    .padding(.leading, 34)
                    .opacity(0.45)
            }
        }
    }

    private func eventTimelineRow(_ ev: RequestTimelineEvent, isFirst: Bool, isLast: Bool) -> some View {
        let tint = eventCategoryColor(ev.category)
        return HStack(alignment: .top, spacing: 10) {
            ZStack {
                VStack(spacing: 0) {
                    Rectangle()
                        .fill(isFirst ? Color.clear : Color.primary.opacity(0.15))
                        .frame(width: 1.5, height: 10)
                    Spacer(minLength: 0)
                    Rectangle()
                        .fill(isLast ? Color.clear : Color.primary.opacity(0.15))
                        .frame(width: 1.5)
                }
                VStack {
                    Circle()
                        .fill(tint)
                        .frame(width: 7, height: 7)
                        .padding(.top, 7)
                    Spacer(minLength: 0)
                }
            }
            .frame(width: 12)

            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(ev.category)
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(tint)
                    Spacer(minLength: 6)
                    Text(formatOffsetMs(ev.offsetMs))
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                Text(ev.message)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
            .padding(.vertical, 7)
        }
    }

    private var displayedEvents: [RequestTimelineEvent] {
        if !events.isEmpty {
            return events
        }
        var out: [RequestTimelineEvent] = []
        let sourceDesc: String = {
            var parts = ["Handled by VIF"]
            if let port = row.localPort,
               let app = AppAttributionStore.shared.ports[port],
               !app.displayName.isEmpty,
               app.displayName != "FlameNE", app.displayName != "Flame",
               app.displayName != "FlameHelper", app.displayName != "FlameHelperApp" {
                parts.append(app.displayName)
            }
            if let local = row.localAddress { parts.append(local) }
            return parts.joined(separator: " · ")
        }()
        out.append(RequestTimelineEvent(offsetMs: 0, category: "Connection", message: sourceDesc))
        if row.isMITM {
            out.append(RequestTimelineEvent(offsetMs: 0, category: "TLS", message: "MITM TLS intercepted (\(row.host):\(row.port))"))
        } else if row.protoText.uppercased().contains("HTTPS") {
            out.append(RequestTimelineEvent(offsetMs: 0, category: "TLS", message: "TLS Client Hello SNI: \(row.host)"))
        }
        if let rule = row.rule, !rule.isEmpty {
            out.append(RequestTimelineEvent(offsetMs: 0, category: "Rule", message: "Rule matched: \(rule)"))
        }
        if !row.policyText.isEmpty && row.policyText != "—" {
            out.append(RequestTimelineEvent(offsetMs: 0, category: "Rule", message: "Policy selected: \(row.policyText)"))
        }
        if let proxyMs = row.proxyMs {
            out.append(RequestTimelineEvent(offsetMs: proxyMs, category: "Proxy", message: "Proxy handshake completed (\(proxyMs) ms)"))
        }
        let targetAddr = row.remoteText.isEmpty ? "\(row.host):\(row.port)" : row.remoteText
        if let connectMs = row.connectMs {
            out.append(RequestTimelineEvent(offsetMs: connectMs, category: "Socket", message: "Connected to \(targetAddr) (\(connectMs) ms)"))
        } else {
            out.append(RequestTimelineEvent(offsetMs: 0, category: "Socket", message: "Connecting with address: \(targetAddr)"))
        }
        if let firstByteMs = row.firstByteMs {
            out.append(RequestTimelineEvent(offsetMs: firstByteMs, category: "Socket", message: "First response byte received (\(firstByteMs) ms)"))
        }
        if let method = row.method, let fullURL = row.fullURL {
            out.append(RequestTimelineEvent(offsetMs: row.firstByteMs ?? row.connectMs ?? 0, category: "HTTP", message: "\(method) \(fullURL)"))
        }
        if let status = row.statusCode {
            let ct = row.contentType.map { " (\($0))" } ?? ""
            out.append(RequestTimelineEvent(offsetMs: row.firstByteMs ?? 0, category: "HTTP", message: "HTTP \(status)\(ct)"))
        }
        let endMs = max(0, Int((row.duration * 1000).rounded()))
        if let err = row.error, !err.isEmpty {
            out.append(RequestTimelineEvent(offsetMs: endMs, category: "Error", message: "Connection failed: \(err)"))
        } else if row.ended {
            out.append(RequestTimelineEvent(offsetMs: endMs, category: "Finish", message: "Connection completed (↑ \(row.bytesOutText) · ↓ \(row.bytesInText))"))
        }
        return out
    }

    private func eventCategoryColor(_ category: String) -> Color {
        switch category {
        case "Connection": return .red
        case "TLS": return .teal
        case "Rule": return .pink
        case "DNS": return .indigo
        case "Proxy", "Socket": return .cyan
        case "HTTP", "MITM": return .purple
        case "Finish": return .green
        case "Error": return .orange
        default: return .secondary
        }
    }

    private func formatOffsetMs(_ ms: Int) -> String {
        if ms < 1000 { return "+\(max(0, ms)) ms" }
        let s = Double(ms) / 1000.0
        if s < 60 { return String(format: "+%.2f s", s) }
        return String(format: "+%.1f s", s)
    }

    private func loadEventsIfNeeded() {
        guard !row.isMITM, let reqUUID = row.requestUUID, !reqUUID.isEmpty else { return }
        eventsGeneration &+= 1
        let gen = eventsGeneration
        let targetRowID = row.id
        MergedTunnel.fetchRequestEvents(id: reqUUID) { data in
            guard let data, !data.isEmpty else { return }
            Task.detached(priority: .utility) {
                let decoded = (try? Self.jsonDecoder.decode([RequestTimelineEvent].self, from: data)) ?? []
                await MainActor.run {
                    guard gen == eventsGeneration, row.id == targetRowID, !decoded.isEmpty else { return }
                    if decoded != events {
                        events = decoded
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var timingWaterfallRows: some View {
        let totalMs = max(1, Int((row.duration * 1000).rounded()))
        let stages: [(label: String, ms: Int, color: Color)] = [
            row.proxyMs.map { ("代理握手", max(0, $0), .purple) },
            row.connectMs.map { ("建连完成", max(0, $0), .blue) },
            row.firstByteMs.map { ("首字节 TTFB", max(0, $0), .orange) },
            row.ended ? ("总耗时", Int((row.duration * 1000).rounded()), .green) : nil,
        ].compactMap { $0 }

        if stages.isEmpty {
            HStack {
                Text("持续时间")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                Spacer()
                Text(row.durationText)
                    .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                    .monospacedDigit()
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
        } else {
            ForEach(stages, id: \.label) { stage in
                let ratio = min(1.0, max(0.04, Double(stage.ms) / Double(max(totalMs, stage.ms))))
                HStack(spacing: 8) {
                    Text(stage.label)
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                        .frame(width: 72, alignment: .leading)
                    Canvas { ctx, size in
                        let track = Path(roundedRect: CGRect(origin: .zero, size: size), cornerRadius: 3)
                        ctx.fill(track, with: .color(Color.primary.opacity(0.07)))
                        let barW = max(4, size.width * ratio)
                        let fill = Path(roundedRect: CGRect(x: 0, y: 0, width: barW, height: size.height), cornerRadius: 3)
                        ctx.fill(fill, with: .color(stage.color.opacity(0.78)))
                    }
                    .frame(height: 7)
                    Text(formatDurationMs(stage.ms))
                        .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                        .monospacedDigit()
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                if stage.label != stages.last?.label {
                    Divider()
                        .padding(.leading, 12)
                        .opacity(0.45)
                }
            }
        }
    }

    private func formatDurationMs(_ ms: Int) -> String {
        if ms < 1000 { return "\(ms) ms" }
        let sec = Double(ms) / 1000.0
        if sec < 60 { return String(format: "%.2f s", sec) }
        let mins = ms / 60_000
        let remSec = Double(ms % 60_000) / 1000.0
        return String(format: "%dm %.1fs", mins, remSec)
    }

    @ViewBuilder
    private var connectionMetadataRows: some View {
        let items: [(String, String)] = [
            ("状态", stateTitle(row.state)),
            ("协议", row.protoText),
            ("域名 / 端口", "\(row.host):\(row.port)"),
            row.localAddress.map { ("本地来源", $0) },
            !row.remoteText.isEmpty ? ("对端地址", row.remoteText) : nil,
            row.countryText != "—" ? ("国家 / 地区", [row.flagText, row.countryText].compactMap { $0 }.joined(separator: " ")) : nil,
            ("命中规则", row.rule ?? "—"),
            ("策略出口", row.policyText),
            ("已上传", "\(row.bytesOutText)  (\(row.uploadRateText))"),
            ("已下载", "\(row.bytesInText)  (\(row.downloadRateText))"),
            row.contentType.map { ("Content-Type", $0) },
            !row.notes.isEmpty ? ("处理备注", row.notes.joined(separator: " · ")) : nil,
        ].compactMap { $0 }

        ForEach(items, id: \.0) { pair in
            HStack(alignment: .top, spacing: 8) {
                Text(pair.0)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .frame(width: 82, alignment: .leading)
                Text(pair.1)
                    .font(.system(size: 10.5, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            if pair.0 != items.last?.0 {
                Divider()
                    .padding(.leading, 12)
                    .opacity(0.45)
            }
        }
    }

    // MARK: - Proxyman 风格 Request | Response 双栏

    @ViewBuilder
    private var httpSplitContent: some View {
        if loading && detail == nil {
            VStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("正在拉取并解码 HTTP 内容…")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if let detail {
            InspectorTwoColumnSplit {
                requestSplitPane(detail)
            } right: {
                responseSplitPane(detail)
            }
        } else {
            VStack(spacing: 8) {
                Text(loadError ?? "无法加载 HTTP 详情")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                Button("重试") {
                    syncHTTPDetailIfNeeded(force: true)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .padding(20)
        }
    }

    private func requestSplitPane(_ detail: MITMTransactionDetailPayload) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Text("Request")
                    .font(.system(size: 11, weight: .semibold))
                ForEach(ReqSubTab.allCases) { tab in
                    let label = (tab == .query && !queryItems.isEmpty) ? "Query (\(queryItems.count))" : tab.rawValue
                    subTabButton(label, isActive: reqSubTab == tab) {
                        reqSubTab = tab
                    }
                }
                Spacer(minLength: 4)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(.quaternary.opacity(0.12))
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    switch reqSubTab {
                    case .header:
                        MITMHeadersSectionView(
                            title: "请求头",
                            fields: detail.requestHeaders ?? [],
                            redactedNames: Set(detail.redactedNames ?? [])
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
                        if let requestBody {
                            MITMDecodedBodySectionView(
                                title: "请求正文",
                                snapshot: requestBody,
                                onCopyBody: onCopyText
                            )
                        } else {
                            Text("该请求没有携带正文预览")
                                .font(.system(size: 10.5))
                                .foregroundStyle(.secondary)
                        }
                    case .raw:
                        rawTextView(rawRequestText(detail))
                    }
                    if detail.hasPreview == false {
                        Text("该事务的内存预览已被淘汰（超出最近 200 条或 8 MiB 预算）")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .scrollIndicators(.hidden)
        }
    }

    private func responseSplitPane(_ detail: MITMTransactionDetailPayload) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Text("Response")
                    .font(.system(size: 11, weight: .semibold))
                ForEach(RespSubTab.allCases) { tab in
                    subTabButton(tab.rawValue, isActive: respSubTab == tab) {
                        respSubTab = tab
                    }
                }
                Spacer(minLength: 4)
                if let badge = responseFormatLabel {
                    Text(badge)
                        .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1.5)
                        .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 4))
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(.quaternary.opacity(0.12))
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    switch respSubTab {
                    case .header:
                        MITMHeadersSectionView(
                            title: "响应头",
                            fields: detail.responseHeaders ?? [],
                            redactedNames: Set(detail.redactedNames ?? [])
                        )
                    case .body:
                        if let responseBody {
                            MITMDecodedBodySectionView(
                                title: "响应正文",
                                snapshot: responseBody,
                                onCopyBody: onCopyText
                            )
                        } else {
                            Text(row.ended ? "该响应没有正文或暂无响应正文预览" : "正在等待服务端响应…")
                                .font(.system(size: 10.5))
                                .foregroundStyle(.secondary)
                        }
                    case .raw:
                        rawTextView(rawResponseText(detail))
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .scrollIndicators(.hidden)
        }
    }

    private func subTabButton(_ title: String, isActive: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 10.5, weight: isActive ? .semibold : .regular))
                .foregroundStyle(isActive ? Color.accentColor : .secondary)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(
                    isActive ? Color.accentColor.opacity(0.14) : Color.clear,
                    in: RoundedRectangle(cornerRadius: 4)
                )
        }
        .buttonStyle(.plain)
        .fixedSize()
    }

    private func rawTextView(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 10.5, design: .monospaced))
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8)
            .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
    }

    private func rawRequestText(_ d: MITMTransactionDetailPayload) -> String {
        var lines = ["\(d.method) \(d.path) HTTP/1.1"]
        for h in d.requestHeaders ?? [] {
            lines.append("\(h.name): \(h.value)")
        }
        if let bodyText = requestBody?.formatted.formattedText ?? requestBody?.formatted.rawText, !bodyText.isEmpty {
            lines.append("")
            lines.append(bodyText)
        }
        return lines.joined(separator: "\n")
    }

    private func rawResponseText(_ d: MITMTransactionDetailPayload) -> String {
        let code = d.status.map(String.init) ?? "-"
        var lines = ["HTTP/1.1 \(code)"]
        for h in d.responseHeaders ?? [] {
            lines.append("\(h.name): \(h.value)")
        }
        if let bodyText = responseBody?.formatted.formattedText ?? responseBody?.formatted.rawText, !bodyText.isEmpty {
            lines.append("")
            lines.append(bodyText)
        }
        return lines.joined(separator: "\n")
    }

    private var responseFormatLabel: String? {
        guard let kind = responseBody?.formatted.kind else { return nil }
        switch kind {
        case .json: return "JSON"
        case .form: return "Form"
        case .text: return "Text"
        case .image: return "Image"
        case .binary: return "Hex"
        default: return nil
        }
    }

    // MARK: - 异步拉取与解码

    private func syncHTTPDetailIfNeeded(force: Bool) {
        guard let targetID = row.httpTransactionID else {
            generation += 1
            loading = false
            loadError = nil
            detail = nil
            loadedTransactionID = nil
            queryItems = []
            requestBody = nil
            responseBody = nil
            return
        }
        if !force, loadedTransactionID == targetID, (detail != nil || loading) {
            return
        }

        generation += 1
        let gen = generation
        loadedTransactionID = targetID
        loading = true
        loadError = nil
        if detail?.id != targetID {
            detail = nil
            queryItems = []
            requestBody = nil
            responseBody = nil
        }

        MergedTunnel.fetchMITMTransactionDetail(id: targetID) { data in
            guard let data else {
                Task { @MainActor in
                    guard gen == generation else { return }
                    loading = false
                    loadError = "隧道未连接，无法拉取 HTTP 详情"
                }
                return
            }
            Task.detached(priority: .userInitiated) {
                guard let decoded = try? Self.jsonDecoder.decode(MITMTransactionDetailPayload.self, from: data) else {
                    await MainActor.run {
                        guard gen == generation else { return }
                        loading = false
                        loadError = "事务已过期或不在内存缓存中"
                    }
                    return
                }
                let q = HTTPBodyDecoder.parseQuery(fromURLString: decoded.fullURL)
                let reqSnap: DecodedHTTPBodySnapshot? = decoded.requestBodyData.map { raw in
                    let formatted = HTTPBodyDecoder.format(
                        raw,
                        contentType: decoded.requestContentType,
                        transferEncoding: decoded.requestChunked == true ? "chunked" : nil,
                        contentEncoding: decoded.requestContentEncoding,
                        isChunkedHint: decoded.requestChunked == true
                    )
                    let img: NSImage? = {
                        if case .image = formatted.kind { return NSImage(data: formatted.decodedData) }
                        return nil
                    }()
                    return DecodedHTTPBodySnapshot(
                        formatted: formatted,
                        originalSize: decoded.requestBodyOriginalSize ?? raw.count,
                        truncated: decoded.requestBodyTruncated ?? false,
                        contentType: decoded.requestContentType,
                        contentEncoding: decoded.requestContentEncoding,
                        previewImage: img
                    )
                }
                let respSnap: DecodedHTTPBodySnapshot? = decoded.responseBodyData.map { raw in
                    let formatted = HTTPBodyDecoder.format(
                        raw,
                        contentType: decoded.responseContentType ?? decoded.contentType,
                        transferEncoding: decoded.responseChunked == true ? "chunked" : nil,
                        contentEncoding: decoded.responseContentEncoding,
                        isChunkedHint: decoded.responseChunked == true
                    )
                    let img: NSImage? = {
                        if case .image = formatted.kind { return NSImage(data: formatted.decodedData) }
                        return nil
                    }()
                    return DecodedHTTPBodySnapshot(
                        formatted: formatted,
                        originalSize: decoded.responseBodyOriginalSize ?? raw.count,
                        truncated: decoded.responseBodyTruncated ?? false,
                        contentType: decoded.responseContentType ?? decoded.contentType,
                        contentEncoding: decoded.responseContentEncoding,
                        previewImage: img
                    )
                }
                await MainActor.run {
                    guard gen == generation else { return }
                    detail = decoded
                    queryItems = q
                    requestBody = reqSnap
                    responseBody = respSnap
                    loading = false
                }
            }
        }
    }

    private func makeReplayDraft(_ d: MITMTransactionDetailPayload, autoSend: Bool) -> ReplayRequestDraft {
        let headers = d.requestHeaders ?? []
        let hasRedacted = !(d.redactedNames ?? []).isEmpty || headers.contains { $0.value == "***" }
        let rawText = requestBody?.formatted.rawText
        let rawBin: Data? = (rawText == nil) ? requestBody?.formatted.decodedData : nil
        return ReplayRequestDraft(
            method: d.method,
            url: d.fullURL,
            headers: headers,
            body: rawText,
            rawBinaryBody: rawBin,
            hasRedactedHeaders: hasRedacted,
            isBodyTruncated: d.requestBodyTruncated ?? false,
            autoSend: autoSend
        )
    }

    private func badgePill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 10, weight: .bold, design: .monospaced))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: 4))
            .foregroundStyle(color)
    }

    private func stateTitle(_ s: RequestRow.State) -> String {
        switch s {
        case .active: return "进行中"
        case .completed: return "已完成"
        case .rejected: return "已拒绝"
        case .blocked: return "已阻断"
        case .failed: return "失败"
        }
    }

    private func stateColor(_ s: RequestRow.State) -> Color {
        switch s {
        case .active: return .accentColor
        case .completed: return .green
        case .rejected, .blocked: return .orange
        case .failed: return .red
        }
    }

    private static func isIPLiteral(_ host: String) -> Bool {
        var addr4 = in_addr()
        if inet_pton(AF_INET, host, &addr4) == 1 { return true }
        var addr6 = in6_addr()
        return inet_pton(AF_INET6, host, &addr6) == 1
    }

    private func statusColor(_ status: Int) -> Color {
        switch status {
        case 200..<300: return .green
        case 300..<400: return .blue
        case 400..<500: return .orange
        default: return .red
        }
    }
}
