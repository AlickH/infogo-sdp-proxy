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
