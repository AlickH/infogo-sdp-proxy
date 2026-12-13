import SwiftUI
import AppKit
import CryptoKit

/// WebSocket 帧详情（NE 旁路记录回传）。
struct WSFramePayload: Decodable, Sendable, Identifiable {
    let direction: String
    let offsetMs: Int
    let opcode: Int
    let fin: Bool?
    let rsv1: Bool?
    let payloadBase64: String
    let payloadSize: Int?
    let truncated: Bool?

    var id: String { "f-\(direction)-\(offsetMs)-\(opcode)-\(payloadSize ?? 0)" }
    var data: Data? { Data(base64Encoded: payloadBase64) }
    var isUp: Bool { direction == "up" }
}

/// WebSocket 重组消息详情（分片合并后；压缩消息为解压后字节）。
struct WSMessagePayload: Decodable, Sendable, Identifiable {
    let direction: String
    let offsetMs: Int
    let opcode: Int
    let payloadBase64: String
    let payloadSize: Int?
    let compressed: Bool?
    let truncated: Bool?

    var id: String { "m-\(direction)-\(offsetMs)-\(opcode)-\(payloadSize ?? 0)" }
    var data: Data? { Data(base64Encoded: payloadBase64) }
    var isUp: Bool { direction == "up" }
}

/// WebSocket 帧/消息列表段：方向过滤、消息/帧切换、选中载荷解码查看。
struct MITMWebSocketSectionView: View {
    let frames: [WSFramePayload]
    let messages: [WSMessagePayload]

    @State private var directionFilter = "全部"
    @State private var showMessages = true
    @State private var selectedData: Data?
    @State private var selectedOpcode = 1
    @State private var selectedTitle = ""

    private static let directionOptions = ["全部", "发送", "接收"]

    private var visibleFrames: [WSFramePayload] {
        frames.filter { directionFilter == "全部" || ($0.isUp && directionFilter == "发送") || (!$0.isUp && directionFilter == "接收") }
    }

    private var visibleMessages: [WSMessagePayload] {
        messages.filter { directionFilter == "全部" || ($0.isUp && directionFilter == "发送") || (!$0.isUp && directionFilter == "接收") }
    }

    private func opcodeLabel(_ opcode: Int) -> String {
        switch opcode {
        case 0: return "续帧"
        case 1: return "文本"
        case 2: return "二进制"
        case 8: return "关闭"
        case 9: return "Ping"
        case 10: return "Pong"
        default: return "opcode \(opcode)"
        }
    }

    private var selectedSnapshot: DecodedHTTPBodySnapshot? {
        guard let selectedData else { return nil }
        let formatted = HTTPBodyDecoder.format(
            selectedData,
            contentType: selectedOpcode == 1 ? "text/plain; charset=utf-8" : "application/octet-stream"
        )
        return DecodedHTTPBodySnapshot(
            formatted: formatted,
            originalSize: selectedData.count,
            truncated: false,
            contentType: selectedOpcode == 1 ? "text/plain; charset=utf-8" : "application/octet-stream",
            contentEncoding: nil,
            previewImage: { if case .image = formatted.kind { return NSImage(data: formatted.decodedData) }; return nil }()
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text("WebSocket")
                    .font(.system(size: 11, weight: .semibold))
                Text("\(messages.count) 条消息 · \(frames.count) 帧")
                    .font(.system(size: 9, design: .monospaced))
                    .foregroundStyle(.secondary)
                Spacer()
                Picker("", selection: $directionFilter) {
                    ForEach(Self.directionOptions, id: \.self) { option in
                        Text(option).tag(option)
                    }
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(width: 150)
                Picker("", selection: $showMessages) {
                    Text("消息").tag(true)
                    Text("帧").tag(false)
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(width: 110)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    if showMessages {
                        if visibleMessages.isEmpty {
                            Text("没有符合方向条件的消息")
                                .font(.system(size: 10.5))
                                .foregroundStyle(.secondary)
                        }
                        ForEach(Array(visibleMessages.enumerated()), id: \.element.id) { index, message in
                            Button {
                                selectedData = message.data
                                selectedOpcode = message.opcode
                                selectedTitle = "\(message.isUp ? "发送" : "接收") · \(opcodeLabel(message.opcode))消息"
                            } label: {
                                rowLabel(directionUp: message.isUp, offsetMs: message.offsetMs,
                                         title: opcodeLabel(message.opcode),
                                         size: message.payloadSize ?? message.data?.count ?? 0,
                                         badges: messageBadges(message))
                            }
                            .buttonStyle(.plain)
                            .listRowBackground(index % 2 == 0 ? Color.clear : Color.primary.opacity(0.04))
                        }
                    } else {
                        if visibleFrames.isEmpty {
                            Text("没有符合方向条件的帧")
                                .font(.system(size: 10.5))
                                .foregroundStyle(.secondary)
                        }
                        ForEach(Array(visibleFrames.enumerated()), id: \.element.id) { index, frame in
                            Button {
                                selectedData = frame.data
                                selectedOpcode = frame.opcode == 0 ? 2 : frame.opcode
                                selectedTitle = "\(frame.isUp ? "发送" : "接收") · \(opcodeLabel(frame.opcode))帧"
                            } label: {
                                rowLabel(directionUp: frame.isUp, offsetMs: frame.offsetMs,
                                         title: opcodeLabel(frame.opcode) + (frame.fin == false ? "（未结束）" : ""),
                                         size: frame.payloadSize ?? frame.data?.count ?? 0,
                                         badges: frameBadges(frame))
                            }
                            .buttonStyle(.plain)
                            .listRowBackground(index % 2 == 0 ? Color.clear : Color.primary.opacity(0.04))
                        }
                    }
                }
            }
            .frame(maxHeight: 220)
            if selectedData != nil {
                MITMDecodedBodySectionView(title: selectedTitle, snapshot: selectedSnapshot)
            }
        }
        .padding(10)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8))
    }

    private func messageBadges(_ message: WSMessagePayload) -> [String] {
        var badges: [String] = []
        if message.compressed == true { badges.append("deflate") }
        if message.truncated == true { badges.append("截断") }
        if let preview = previewText(message.data), !preview.isEmpty {
            badges.append(preview)
        }
        return badges
    }

    private func frameBadges(_ frame: WSFramePayload) -> [String] {
        var badges: [String] = []
        if frame.rsv1 == true { badges.append("RSV1") }
        if frame.truncated == true { badges.append("截断") }
        return badges
    }

    private func previewText(_ data: Data?) -> String? {
        guard let data, let text = String(data: data.prefix(60), encoding: .utf8) else { return nil }
        return text.replacingOccurrences(of: "\n", with: " ").trimmingCharacters(in: .whitespaces)
    }

    private func rowLabel(directionUp: Bool, offsetMs: Int, title: String, size: Int, badges: [String]) -> some View {
        HStack(spacing: 6) {
            Text(directionUp ? "↑ 发送" : "↓ 接收")
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(directionUp ? Color.accentColor : Color.secondary)
                .frame(width: 52, alignment: .leading)
            Text("+\(offsetMs)ms")
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.secondary)
                .frame(width: 64, alignment: .leading)
            Text(title)
                .font(.system(size: 10.5))
                .lineLimit(1)
            ForEach(badges, id: \.self) { badge in
                Text(badge)
                    .font(.system(size: 9, design: .monospaced))
                    .padding(.horizontal, 4)
                    .padding(.vertical, 1)
                    .background(Color.orange.opacity(0.14), in: Capsule())
                    .foregroundStyle(.orange)
            }
            Spacer()
            Text(ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .binary))
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.secondary)
        }
        .contentShape(Rectangle())
    }
}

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
    let processName: String?
    let processPath: String?
    let processPid: Int?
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
    let wsFrames: [WSFramePayload]?
    let wsMessages: [WSMessagePayload]?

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

/// 共享的解码正文展示组件（JSON / Tree / JWT / Protobuf / Form / 文本 / 图片 / Hex；使用 AppKit NSTextView 无截断展示并支持 ⌘F 搜索）。
struct MITMDecodedBodySectionView: View {
    enum ViewMode: String, CaseIterable, Identifiable {
        case formatted = "格式化"
        case tree = "Tree"
        case jwt = "JWT"
        case protobuf = "Protobuf"
        case raw = "原文"
        case hex = "Hex"

        var id: String { rawValue }
    }

    let title: String
    let snapshot: DecodedHTTPBodySnapshot?
    let onCopyBody: ((String) -> Void)?
    let fillAvailableHeight: Bool

    @State private var mode: ViewMode = .formatted
    @State private var cachedHex: (id: UUID, text: String)?
    @State private var hexTask: Task<Void, Never>?
    @State private var asyncImage: (id: UUID, image: NSImage?)?

    private static let binaryByteFormatter: ByteCountFormatter = {
        let f = ByteCountFormatter()
        f.countStyle = .binary
        return f
    }()

    init(
        title: String,
        snapshot: DecodedHTTPBodySnapshot?,
        onCopyBody: ((String) -> Void)? = nil,
        fillAvailableHeight: Bool = false
    ) {
        self.title = title
        self.snapshot = snapshot
        self.onCopyBody = onCopyBody
        self.fillAvailableHeight = fillAvailableHeight
    }

    var body: some View {
        if let snapshot, snapshot.formatted.kind != .empty {
            let body = snapshot.formatted
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text(title)
                        .font(.system(size: 11, weight: .semibold))
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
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
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 4)
                    if let textToCopy = copyableText(body, snapshotID: snapshot.id), let onCopyBody {
                        Button("复制正文") {
                            onCopyBody(textToCopy)
                        }
                        .buttonStyle(.borderless)
                        .font(.system(size: 10))
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                    }
                    Picker("", selection: $mode) {
                        ForEach(ViewMode.allCases) { m in
                            Text(m.rawValue).tag(m)
                        }
                    }
                    .pickerStyle(.menu)
                    .controlSize(.small)
                    .labelsHidden()
                    .fixedSize()
                }

                if let note = body.note, !note.isEmpty {
                    Text(note)
                        .font(.system(size: 9.5))
                        .foregroundStyle(.orange)
                }

                contentView(body, snapshot: snapshot)
            }
            .frame(maxWidth: .infinity, maxHeight: fillAvailableHeight ? .infinity : nil, alignment: .topLeading)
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
        let needsHex = mode == .hex || mode == .jwt || mode == .protobuf || body.kind == .binary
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
        case .tree:
            if let root = MITMBodyDecoders.parseJSONTree(body.decodedData) {
                JSONTreeSectionView(nodes: root, fillAvailableHeight: fillAvailableHeight)
            } else {
                fallbackNoticeBox("当前正文不是有效的 JSON，无法构建 Tree 视图；已回落至 Hex 模式。")
                hexView(body, snapshotID: snapshot.id)
            }
        case .jwt:
            if let jwt = MITMBodyDecoders.decodeJWT(from: body.rawText ?? body.formattedText, data: body.decodedData) {
                JWTDecodedSectionView(jwt: jwt)
            } else {
                fallbackNoticeBox("未检测到合法的三段式 JWT（header.payload.signature），已回落至 Hex 模式。")
                hexView(body, snapshotID: snapshot.id)
            }
        case .protobuf:
            if let fields = MITMBodyDecoders.decodeProtobuf(body.decodedData), !fields.isEmpty {
                ProtobufTreeSectionView(fields: fields, fillAvailableHeight: fillAvailableHeight)
            } else {
                fallbackNoticeBox("无法按 Protobuf wire-format 解析当前正文，已回落至 Hex 模式。")
                hexView(body, snapshotID: snapshot.id)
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
        if fillAvailableHeight {
            MonospacedReadOnlyTextView(text: text)
                .frame(maxWidth: .infinity, minHeight: 80, maxHeight: .infinity)
                .padding(4)
                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
        } else {
            MonospacedReadOnlyTextView(text: text)
                .frame(maxWidth: .infinity)
                .frame(height: MonospacedReadOnlyTextView.preferredHeight(for: text))
                .padding(4)
                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
        }
    }

    @ViewBuilder
    private func fallbackNoticeBox(_ message: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: "info.circle")
                .font(.system(size: 10))
                .foregroundStyle(.orange)
            Text(message)
                .font(.system(size: 10))
                .foregroundStyle(.orange)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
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
            .lineLimit(1)
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(color.opacity(0.14), in: Capsule())
            .foregroundStyle(color)
            .fixedSize(horizontal: true, vertical: false)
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
        case .formatted, .tree: return body.formattedText ?? body.rawText ?? body.hexPreview
        case .jwt:
            if let jwt = MITMBodyDecoders.decodeJWT(from: body.rawText ?? body.formattedText, data: body.decodedData) {
                return jwt.copyableSummary
            }
            return body.rawText ?? body.hexPreview
        case .protobuf:
            if let fields = MITMBodyDecoders.decodeProtobuf(body.decodedData), !fields.isEmpty {
                return MITMBodyDecoders.renderProtobufText(fields)
            }
            return body.hexPreview ?? (cachedHex?.id == snapshotID ? cachedHex?.text : nil)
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
    @ObservedObject private var diffStore = MITMDiffStore.shared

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

                    Button("设为对比基准") {
                        let snap = MITMDiffSnapshot.fromLive(
                            detail: detail,
                            requestBody: requestBody,
                            responseBody: responseBody
                        )
                        diffStore.setBaseline(snap)
                        actionNotice = "已设为对比基准"
                    }
                    .buttonStyle(.borderless)
                    .font(.system(size: 10))

                    if diffStore.baseline != nil {
                        Button("与基准对比") {
                            let snap = MITMDiffSnapshot.fromLive(
                                detail: detail,
                                requestBody: requestBody,
                                responseBody: responseBody
                            )
                            diffStore.compareWithBaseline(snap)
                        }
                        .buttonStyle(.borderless)
                        .font(.system(size: 10))
                    }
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
                        if let wsFrames = detail.wsFrames, !wsFrames.isEmpty {
                            MITMWebSocketSectionView(
                                frames: wsFrames,
                                messages: detail.wsMessages ?? []
                            )
                        }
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
        .sheet(item: $diffStore.activeComparison) { pair in
            MITMDiffSheet(initialPair: pair)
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
            if let processName = d.processName, !processName.isEmpty {
                Text("发起应用：\(processName)\(d.processPid.map { " (pid \($0))" } ?? "")")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .help(d.processPath ?? processName)
                    .textSelection(.enabled)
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
    @ObservedObject private var diffStore = MITMDiffStore.shared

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
        .sheet(item: $diffStore.activeComparison) { pair in
            MITMDiffSheet(initialPair: pair)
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
                .pickerStyle(.menu)
                .controlSize(.small)
                .labelsHidden()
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
                    Divider()
                    Button("设为对比基准") {
                        let snap = MITMDiffSnapshot.fromLive(
                            detail: detail,
                            requestBody: requestBody,
                            responseBody: responseBody
                        )
                        diffStore.setBaseline(snap)
                        showNotice("已设为对比基准")
                    }
                    if let base = diffStore.baseline {
                        Button("与基准对比（\(base.shortLabel)）") {
                            let snap = MITMDiffSnapshot.fromLive(
                                detail: detail,
                                requestBody: requestBody,
                                responseBody: responseBody
                            )
                            diffStore.compareWithBaseline(snap)
                        }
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
               app.displayName != "FlameNE", app.displayName != "FlameHelper" {
                parts.append(app.displayName)
            }
            if let local = row.localAddress { parts.append(local) }
            return parts.joined(separator: " · ")
        }()
        out.append(RequestTimelineEvent(offsetMs: 0, category: "连接", message: sourceDesc))
        if row.isMITM {
            out.append(RequestTimelineEvent(offsetMs: 0, category: "TLS", message: "HTTPS 解密已接管（\(row.host):\(row.port)）"))
        } else if row.protoText.uppercased().contains("HTTPS") {
            out.append(RequestTimelineEvent(offsetMs: 0, category: "TLS", message: "TLS 握手 SNI：\(row.host)"))
        }
        if let rule = row.rule, !rule.isEmpty {
            out.append(RequestTimelineEvent(offsetMs: 0, category: "规则", message: "命中规则：\(rule)"))
        }
        if !row.policyText.isEmpty && row.policyText != "—" {
            out.append(RequestTimelineEvent(offsetMs: 0, category: "规则", message: "选定策略：\(row.policyText)"))
        }
        if let proxyMs = row.proxyMs {
            out.append(RequestTimelineEvent(offsetMs: proxyMs, category: "代理", message: "代理握手完成（\(proxyMs) ms）"))
        }
        let targetAddr = row.remoteText.isEmpty ? "\(row.host):\(row.port)" : row.remoteText
        if let connectMs = row.connectMs {
            out.append(RequestTimelineEvent(offsetMs: connectMs, category: "网络", message: "已连接至 \(targetAddr)（\(connectMs) ms）"))
        } else {
            out.append(RequestTimelineEvent(offsetMs: 0, category: "网络", message: "正在连接：\(targetAddr)"))
        }
        if let firstByteMs = row.firstByteMs {
            out.append(RequestTimelineEvent(offsetMs: firstByteMs, category: "网络", message: "收到首个响应字节（\(firstByteMs) ms）"))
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
            out.append(RequestTimelineEvent(offsetMs: endMs, category: "错误", message: "连接失败：\(err)"))
        } else if row.ended {
            out.append(RequestTimelineEvent(offsetMs: endMs, category: "完成", message: "连接已完成（↑ \(row.bytesOutText) · ↓ \(row.bytesInText)）"))
        }
        return out
    }

    private func eventCategoryColor(_ category: String) -> Color {
        switch category {
        case "Connection", "连接": return .red
        case "TLS": return .teal
        case "Rule", "规则": return .pink
        case "DNS": return .indigo
        case "Proxy", "Socket", "代理", "网络": return .cyan
        case "HTTP", "MITM": return .purple
        case "Finish", "完成": return .green
        case "Error", "错误": return .orange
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
            row.processName.map { name in
                ("发起应用", row.processPath.map { "\(name)  ·  \($0)" } ?? name)
            },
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
                Text("请求")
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

            if reqSubTab == .body, let requestBody {
                VStack(alignment: .leading, spacing: 6) {
                    MITMDecodedBodySectionView(
                        title: "请求正文",
                        snapshot: requestBody,
                        onCopyBody: onCopyText,
                        fillAvailableHeight: true
                    )
                    if detail.hasPreview == false {
                        Text("该事务的内存预览已被淘汰（超出最近 200 条或 8 MiB 预算）")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            } else {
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
                            Text("该请求没有携带正文预览")
                                .font(.system(size: 10.5))
                                .foregroundStyle(.secondary)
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
    }

    private func responseSplitPane(_ detail: MITMTransactionDetailPayload) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Text("响应")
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

            if respSubTab == .body, let responseBody {
                MITMDecodedBodySectionView(
                    title: "响应正文",
                    snapshot: responseBody,
                    onCopyBody: onCopyText,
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
                                fields: detail.responseHeaders ?? [],
                                redactedNames: Set(detail.redactedNames ?? [])
                            )
                        case .body:
                            Text(row.ended ? "该响应没有正文或暂无响应正文预览" : "正在等待服务端响应…")
                                .font(.system(size: 10.5))
                                .foregroundStyle(.secondary)
                        case .raw:
                            rawTextView(rawResponseText(detail))
                        }
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .scrollIndicators(.hidden)
            }
            if respSubTab == .body, let wsFrames = detail.wsFrames, !wsFrames.isEmpty {
                Divider()
                ScrollView {
                    MITMWebSocketSectionView(
                        frames: wsFrames,
                        messages: detail.wsMessages ?? []
                    )
                    .padding(10)
                }
                .frame(maxHeight: 340)
            }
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

// MARK: - 检视器解码增强（JSON Tree / JWT / Protobuf wire-format）

struct JSONTreeNode: Identifiable, Sendable {
    enum ValueKind: Sendable {
        case object(count: Int)
        case array(count: Int)
        case string(String)
        case number(String)
        case bool(Bool)
        case null
    }

    let id: String
    let key: String
    let kind: ValueKind
    let children: [JSONTreeNode]?
}

struct DecodedJWT: Sendable {
    let rawToken: String
    let headerJSON: String
    let payloadJSON: String
    let timeNotes: [String]
    let signatureLength: Int
    let signatureSHA256Prefix: String

    var copyableSummary: String {
        """
        === JWT Header ===
        \(headerJSON)

        === JWT Payload ===
        \(payloadJSON)

        === JWT Signature ===
        bytes=\(signatureLength) sha256=\(signatureSHA256Prefix)…
        """
    }
}

struct ProtobufWireField: Identifiable, Sendable {
    let id: String
    let fieldNumber: UInt64
    let wireType: UInt8
    let typeLabel: String
    let valueSummary: String
    let children: [ProtobufWireField]?
}

enum MITMBodyDecoders {
    // MARK: JSON Tree

    static func parseJSONTree(_ data: Data) -> [JSONTreeNode]? {
        guard !data.isEmpty,
              let obj = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) else {
            return nil
        }
        return [buildJSONNode(key: "$", value: obj, path: "$", depth: 0)]
    }

    private static func buildJSONNode(key: String, value: Any, path: String, depth: Int) -> JSONTreeNode {
        if depth >= 32 {
            return JSONTreeNode(id: path, key: key, kind: .string("…（超过最大嵌套深度）"), children: nil)
        }
        if let dict = value as? [String: Any] {
            let sortedKeys = dict.keys.sorted()
            let children = sortedKeys.map { k in
                buildJSONNode(key: k, value: dict[k] as Any, path: "\(path).\(k)", depth: depth + 1)
            }
            return JSONTreeNode(
                id: path,
                key: key,
                kind: .object(count: dict.count),
                children: children.isEmpty ? nil : children
            )
        }
        if let arr = value as? [Any] {
            let children = arr.enumerated().map { idx, elem in
                buildJSONNode(key: "[\(idx)]", value: elem, path: "\(path)[\(idx)]", depth: depth + 1)
            }
            return JSONTreeNode(
                id: path,
                key: key,
                kind: .array(count: arr.count),
                children: children.isEmpty ? nil : children
            )
        }
        if let str = value as? String {
            return JSONTreeNode(id: path, key: key, kind: .string(str), children: nil)
        }
        if let num = value as? NSNumber {
            if CFGetTypeID(num) == CFBooleanGetTypeID() {
                return JSONTreeNode(id: path, key: key, kind: .bool(num.boolValue), children: nil)
            }
            return JSONTreeNode(id: path, key: key, kind: .number(num.stringValue), children: nil)
        }
        return JSONTreeNode(id: path, key: key, kind: .null, children: nil)
    }

    // MARK: JWT

    static func decodeJWT(from text: String?, data: Data) -> DecodedJWT? {
        let candidateRaw = text ?? String(data: data, encoding: .utf8)
        guard let candidateRaw else { return nil }
        guard let token = extractJWTToken(from: candidateRaw) else { return nil }

        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3,
              let headerData = base64URLDecode(String(parts[0])),
              let payloadData = base64URLDecode(String(parts[1])),
              let headerObj = try? JSONSerialization.jsonObject(with: headerData) as? [String: Any],
              let payloadObj = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else {
            return nil
        }

        let headerJSON = prettyJSONString(headerObj) ?? String(decoding: headerData, as: UTF8.self)
        let payloadJSON = prettyJSONString(payloadObj) ?? String(decoding: payloadData, as: UTF8.self)
        let sigData = base64URLDecode(String(parts[2])) ?? Data(String(parts[2]).utf8)
        let digest = SHA256.hash(data: sigData)
        let shaPrefix = digest.prefix(8).map { String(format: "%02x", $0) }.joined()

        var notes: [String] = []
        let df = ISO8601DateFormatter()
        df.formatOptions = [.withInternetDateTime]
        df.timeZone = .current
        for (claim, label) in [("iat", "签发 iat"), ("nbf", "生效 nbf"), ("exp", "过期 exp")] {
            if let ts = payloadObj[claim] as? Double ?? (payloadObj[claim] as? Int).map(Double.init) {
                let date = Date(timeIntervalSince1970: ts)
                let expiredTag = (claim == "exp" && date < Date()) ? "（已过期）" : ""
                notes.append("\(label)：\(df.string(from: date))\(expiredTag)")
            }
        }

        return DecodedJWT(
            rawToken: token,
            headerJSON: headerJSON,
            payloadJSON: payloadJSON,
            timeNotes: notes,
            signatureLength: sigData.count,
            signatureSHA256Prefix: shaPrefix
        )
    }

    private static func extractJWTToken(from raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.lowercased().hasPrefix("bearer ") {
            s = String(s.dropFirst(7)).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if s.hasPrefix("\""), s.hasSuffix("\""), s.count >= 2 {
            s = String(s.dropFirst().dropLast())
        }
        if isLikelyJWT(s) { return s }
        if let regex = try? NSRegularExpression(pattern: "eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*"),
           let match = regex.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)),
           let range = Range(match.range, in: s) {
            return String(s[range])
        }
        return nil
    }

    private static func isLikelyJWT(_ s: String) -> Bool {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, !parts[0].isEmpty, !parts[1].isEmpty else { return false }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=")
        return parts.allSatisfy { !$0.isEmpty && $0.unicodeScalars.allSatisfy { allowed.contains($0) } }
    }

    private static func base64URLDecode(_ input: String) -> Data? {
        var b64 = input
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem > 0 {
            b64.append(String(repeating: "=", count: 4 - rem))
        }
        return Data(base64Encoded: b64)
    }

    private static func prettyJSONString(_ obj: Any) -> String? {
        guard JSONSerialization.isValidJSONObject(obj),
              let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
              let str = String(data: data, encoding: .utf8) else {
            return nil
        }
        return str
    }

    // MARK: Protobuf wire-format

    static func decodeProtobuf(_ data: Data) -> [ProtobufWireField]? {
        guard !data.isEmpty else { return nil }
        if data.count >= 5 {
            let compressed = data[data.startIndex]
            if compressed == 0 {
                let len = (Int(data[data.startIndex + 1]) << 24)
                    | (Int(data[data.startIndex + 2]) << 16)
                    | (Int(data[data.startIndex + 3]) << 8)
                    | Int(data[data.startIndex + 4])
                if len > 0 && 5 + len == data.count {
                    let payload = data.subdata(in: (data.startIndex + 5)..<data.endIndex)
                    if let fields = decodeProtobufMessage(payload, pathPrefix: "grpc", depth: 0) {
                        return fields
                    }
                }
            }
        }
        return decodeProtobufMessage(data, pathPrefix: "pb", depth: 0)
    }

    private static func decodeProtobufMessage(_ data: Data, pathPrefix: String, depth: Int) -> [ProtobufWireField]? {
        guard !data.isEmpty, depth <= 16 else { return nil }
        var offset = data.startIndex
        let end = data.endIndex
        var fields: [ProtobufWireField] = []
        var index = 0

        while offset < end {
            guard let (tag, nextAfterTag) = readVarint(data, from: offset) else { return nil }
            offset = nextAfterTag
            let fieldNumber = tag >> 3
            let wireType = UInt8(tag & 0x07)
            guard fieldNumber > 0 && fieldNumber <= 536_870_911 else { return nil }
            let nodeID = "\(pathPrefix).\(index)#\(fieldNumber)"
            index += 1

            switch wireType {
            case 0:
                guard let (val, next) = readVarint(data, from: offset) else { return nil }
                offset = next
                let signed = Int64(bitPattern: val)
                let zigzag = Int64(bitPattern: (val >> 1) ^ (0 &- (val & 1)))
                var desc = "\(val)"
                if signed < 0 || zigzag != signed {
                    desc += " (int64: \(signed), sint64: \(zigzag))"
                }
                fields.append(ProtobufWireField(
                    id: nodeID,
                    fieldNumber: fieldNumber,
                    wireType: wireType,
                    typeLabel: "varint",
                    valueSummary: desc,
                    children: nil
                ))

            case 1:
                guard offset + 8 <= end else { return nil }
                var bits: UInt64 = 0
                for i in 0..<8 {
                    bits |= UInt64(data[offset + i]) << (UInt64(i) * 8)
                }
                offset += 8
                let dbl = Double(bitPattern: bits)
                let summary = dbl.isFinite ? "fixed64=\(bits), double=\(dbl)" : "fixed64=\(bits)"
                fields.append(ProtobufWireField(
                    id: nodeID,
                    fieldNumber: fieldNumber,
                    wireType: wireType,
                    typeLabel: "fixed64",
                    valueSummary: summary,
                    children: nil
                ))

            case 2:
                guard let (len64, nextAfterLen) = readVarint(data, from: offset),
                      len64 <= UInt64(end - nextAfterLen) else {
                    return nil
                }
                let len = Int(len64)
                let subStart = nextAfterLen
                let subEnd = subStart + len
                let subData = data.subdata(in: subStart..<subEnd)
                offset = subEnd

                if subData.isEmpty {
                    fields.append(ProtobufWireField(
                        id: nodeID,
                        fieldNumber: fieldNumber,
                        wireType: wireType,
                        typeLabel: "bytes",
                        valueSummary: "\"\" (0 B)",
                        children: nil
                    ))
                } else if let str = decodePrintableUTF8(subData) {
                    fields.append(ProtobufWireField(
                        id: nodeID,
                        fieldNumber: fieldNumber,
                        wireType: wireType,
                        typeLabel: "string",
                        valueSummary: "\"\(str)\"",
                        children: nil
                    ))
                } else if depth < 12,
                          let nested = decodeProtobufMessage(subData, pathPrefix: nodeID, depth: depth + 1),
                          !nested.isEmpty {
                    fields.append(ProtobufWireField(
                        id: nodeID,
                        fieldNumber: fieldNumber,
                        wireType: wireType,
                        typeLabel: "message",
                        valueSummary: "{\(nested.count) 字段 · \(subData.count) B}",
                        children: nested
                    ))
                } else {
                    let previewHex = subData.prefix(24).map { String(format: "%02x", $0) }.joined(separator: " ")
                    let suffix = subData.count > 24 ? " …" : ""
                    fields.append(ProtobufWireField(
                        id: nodeID,
                        fieldNumber: fieldNumber,
                        wireType: wireType,
                        typeLabel: "bytes",
                        valueSummary: "\(subData.count) B [\(previewHex)\(suffix)]",
                        children: nil
                    ))
                }

            case 5:
                guard offset + 4 <= end else { return nil }
                var bits: UInt32 = 0
                for i in 0..<4 {
                    bits |= UInt32(data[offset + i]) << (UInt32(i) * 8)
                }
                offset += 4
                let flt = Float(bitPattern: bits)
                let summary = flt.isFinite ? "fixed32=\(bits), float=\(flt)" : "fixed32=\(bits)"
                fields.append(ProtobufWireField(
                    id: nodeID,
                    fieldNumber: fieldNumber,
                    wireType: wireType,
                    typeLabel: "fixed32",
                    valueSummary: summary,
                    children: nil
                ))

            default:
                return nil
            }
        }
        return fields
    }

    private static func readVarint(_ data: Data, from start: Data.Index) -> (UInt64, Data.Index)? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        var idx = start
        while idx < data.endIndex && shift < 64 {
            let byte = data[idx]
            result |= UInt64(byte & 0x7f) << shift
            idx += 1
            if (byte & 0x80) == 0 {
                return (result, idx)
            }
            shift += 7
        }
        return nil
    }

    private static func decodePrintableUTF8(_ data: Data) -> String? {
        guard let str = String(data: data, encoding: .utf8) else { return nil }
        var controlCount = 0
        for scalar in str.unicodeScalars {
            let v = scalar.value
            if v < 0x20 && v != 0x09 && v != 0x0A && v != 0x0D {
                controlCount += 1
            } else if v == 0x7F {
                controlCount += 1
            }
        }
        return controlCount == 0 ? str : nil
    }

    static func renderProtobufText(_ fields: [ProtobufWireField], indent: Int = 0) -> String {
        let pad = String(repeating: "  ", count: indent)
        return fields.map { f in
            if let children = f.children, !children.isEmpty {
                let inner = renderProtobufText(children, indent: indent + 1)
                return "\(pad)#\(f.fieldNumber) (\(f.typeLabel)) {\n\(inner)\n\(pad)}"
            }
            return "\(pad)#\(f.fieldNumber) (\(f.typeLabel)): \(f.valueSummary)"
        }.joined(separator: "\n")
    }
}

private struct JSONTreeSectionView: View {
    let nodes: [JSONTreeNode]
    var fillAvailableHeight: Bool = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 2) {
                OutlineGroup(nodes, children: \.children) { node in
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(node.key)
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .foregroundStyle(.secondary)
                        nodeValueView(node.kind)
                            .textSelection(.enabled)
                    }
                }
            }
            .padding(8)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(minHeight: 80, maxHeight: fillAvailableHeight ? .infinity : 380)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
    }

    @ViewBuilder
    private func nodeValueView(_ kind: JSONTreeNode.ValueKind) -> some View {
        switch kind {
        case .object(let count):
            Text("{\(count)}")
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.tertiary)
        case .array(let count):
            Text("[\(count)]")
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.tertiary)
        case .string(let s):
            Text("\"\(s)\"")
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.green)
        case .number(let n):
            Text(n)
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.blue)
        case .bool(let b):
            Text(b ? "true" : "false")
                .font(.system(size: 10, weight: .medium, design: .monospaced))
                .foregroundStyle(.purple)
        case .null:
            Text("null")
                .font(.system(size: 10, weight: .medium, design: .monospaced))
                .foregroundStyle(.orange)
        }
    }
}

private struct JWTDecodedSectionView: View {
    let jwt: DecodedJWT

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Header")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.blue)
                Text(jwt.headerJSON)
                    .font(.system(size: 10, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.blue.opacity(0.05), in: RoundedRectangle(cornerRadius: 5))
            }
            VStack(alignment: .leading, spacing: 3) {
                Text("Payload")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.purple)
                Text(jwt.payloadJSON)
                    .font(.system(size: 10, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.purple.opacity(0.05), in: RoundedRectangle(cornerRadius: 5))
            }
            if !jwt.timeNotes.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(jwt.timeNotes, id: \.self) { note in
                        Text(note)
                            .font(.system(size: 9.5, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
            }
            HStack(spacing: 8) {
                Text("Signature")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.teal)
                Text("\(jwt.signatureLength) B · SHA-256 \(jwt.signatureSHA256Prefix)…")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
    }
}

private struct ProtobufTreeSectionView: View {
    let fields: [ProtobufWireField]
    var fillAvailableHeight: Bool = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 2) {
                OutlineGroup(fields, children: \.children) { field in
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text("#\(field.fieldNumber)")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(.indigo)
                        Text(field.typeLabel)
                            .font(.system(size: 9, design: .monospaced))
                            .padding(.horizontal, 4)
                            .padding(.vertical, 1)
                            .background(Color.indigo.opacity(0.12), in: Capsule())
                            .foregroundStyle(.indigo)
                        Text(field.valueSummary)
                            .font(.system(size: 10, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            }
            .padding(8)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(minHeight: 80, maxHeight: fillAvailableHeight ? .infinity : 380)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
    }
}

// MARK: - 流量 Diff 对比（跨会话支持并排 / 统一模式）

struct MITMDiffSnapshot: Identifiable, Sendable {
    enum BodyContent: Equatable, Sendable {
        case empty
        case text(String, size: Int, truncated: Bool)
        case binary(size: Int, contentType: String?, sha256Prefix: String, truncated: Bool)
    }

    let id: String
    let sourceLabel: String
    let method: String
    let url: String
    let status: Int?
    let requestHeaders: [HeaderField]
    let responseHeaders: [HeaderField]
    let requestBody: BodyContent
    let responseBody: BodyContent

    var shortLabel: String {
        let host = URL(string: url)?.host ?? url
        let path = URL(string: url)?.path ?? ""
        let combined = "\(method) \(host)\(path)"
        return combined.count > 36 ? String(combined.prefix(36)) + "…" : combined
    }

    static func bodyContent(from snapshot: DecodedHTTPBodySnapshot?) -> BodyContent {
        guard let snapshot, snapshot.formatted.kind != .empty else { return .empty }
        let body = snapshot.formatted
        if let text = body.formattedText ?? body.rawText {
            return .text(text, size: body.decodedSize, truncated: snapshot.truncated)
        }
        let digest = SHA256.hash(data: body.decodedData)
        let prefix = digest.prefix(8).map { String(format: "%02x", $0) }.joined()
        return .binary(
            size: body.decodedSize,
            contentType: snapshot.contentType,
            sha256Prefix: prefix,
            truncated: snapshot.truncated
        )
    }

    static func fromLive(
        detail: MITMTransactionDetailPayload,
        requestBody: DecodedHTTPBodySnapshot?,
        responseBody: DecodedHTTPBodySnapshot?
    ) -> MITMDiffSnapshot {
        MITMDiffSnapshot(
            id: detail.id,
            sourceLabel: "实时请求",
            method: detail.method,
            url: detail.fullURL,
            status: detail.status,
            requestHeaders: detail.requestHeaders ?? [],
            responseHeaders: detail.responseHeaders ?? [],
            requestBody: bodyContent(from: requestBody),
            responseBody: bodyContent(from: responseBody)
        )
    }

    static func fromCapture(
        sessionID: String,
        detail: CaptureDetail,
        requestBody: DecodedHTTPBodySnapshot?,
        responseBody: DecodedHTTPBodySnapshot?
    ) -> MITMDiffSnapshot {
        MITMDiffSnapshot(
            id: "\(sessionID)#\(detail.record.sequence)",
            sourceLabel: "会话 \(sessionID.prefix(8))",
            method: detail.record.method,
            url: detail.record.url,
            status: detail.record.status,
            requestHeaders: detail.headers?.request ?? [],
            responseHeaders: detail.headers?.response ?? [],
            requestBody: bodyContent(from: requestBody),
            responseBody: bodyContent(from: responseBody)
        )
    }
}

struct MITMDiffPair: Identifiable, Sendable {
    let id = UUID()
    var left: MITMDiffSnapshot
    var right: MITMDiffSnapshot
}

@MainActor
final class MITMDiffStore: ObservableObject {
    static let shared = MITMDiffStore()

    @Published var baseline: MITMDiffSnapshot?
    @Published var activeComparison: MITMDiffPair?

    private init() {}

    func setBaseline(_ snapshot: MITMDiffSnapshot) {
        baseline = snapshot
    }

    func compareWithBaseline(_ target: MITMDiffSnapshot) {
        guard let base = baseline else {
            baseline = target
            return
        }
        activeComparison = MITMDiffPair(left: base, right: target)
    }

    func clearBaseline() {
        baseline = nil
    }
}

enum MITMDiffEngine {
    enum ChangeKind: Equatable, Sendable {
        case unchanged
        case added
        case removed
        case modified
    }

    struct HeaderDiffRow: Identifiable, Sendable {
        let id: String
        let name: String
        let leftValue: String?
        let rightValue: String?
        let kind: ChangeKind
    }

    struct SideBySideLine: Identifiable, Sendable {
        let id: Int
        let leftLineNumber: Int?
        let leftText: String?
        let rightLineNumber: Int?
        let rightText: String?
        let kind: ChangeKind
    }

    static func diffHeaders(left: [HeaderField], right: [HeaderField]) -> [HeaderDiffRow] {
        var leftBuckets: [String: (display: String, values: [String])] = [:]
        var rightBuckets: [String: (display: String, values: [String])] = [:]
        var orderedKeys: [String] = []
        var seen: Set<String> = []

        for h in left {
            let k = h.name.lowercased()
            if seen.insert(k).inserted { orderedKeys.append(k) }
            var bucket = leftBuckets[k] ?? (h.name, [])
            bucket.values.append(h.value)
            leftBuckets[k] = bucket
        }
        for h in right {
            let k = h.name.lowercased()
            if seen.insert(k).inserted { orderedKeys.append(k) }
            var bucket = rightBuckets[k] ?? (h.name, [])
            bucket.values.append(h.value)
            rightBuckets[k] = bucket
        }

        var rows: [HeaderDiffRow] = []
        for k in orderedKeys {
            let lVals = leftBuckets[k]?.values ?? []
            let rVals = rightBuckets[k]?.values ?? []
            let display = leftBuckets[k]?.display ?? rightBuckets[k]?.display ?? k
            let count = max(lVals.count, rVals.count)
            for i in 0..<count {
                let lv = i < lVals.count ? lVals[i] : nil
                let rv = i < rVals.count ? rVals[i] : nil
                let kind: ChangeKind
                switch (lv, rv) {
                case (let l?, let r?):
                    kind = (l == r) ? .unchanged : .modified
                case (_?, nil):
                    kind = .removed
                case (nil, _?):
                    kind = .added
                case (nil, nil):
                    kind = .unchanged
                }
                rows.append(HeaderDiffRow(
                    id: "\(k)#\(i)",
                    name: display,
                    leftValue: lv,
                    rightValue: rv,
                    kind: kind
                ))
            }
        }
        return rows
    }

    static func diffLines(leftText: String, rightText: String, maxLines: Int = 1500) -> (sideBySide: [SideBySideLine], unified: String, truncated: Bool) {
        let allLeft = leftText.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let allRight = rightText.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let truncated = allLeft.count > maxLines || allRight.count > maxLines
        let left = truncated ? Array(allLeft.prefix(maxLines)) : allLeft
        let right = truncated ? Array(allRight.prefix(maxLines)) : allRight

        let diff = right.difference(from: left)
        var removedIdx: Set<Int> = []
        var insertedIdx: Set<Int> = []
        for change in diff {
            switch change {
            case .remove(let offset, _, _): removedIdx.insert(offset)
            case .insert(let offset, _, _): insertedIdx.insert(offset)
            }
        }

        var sbs: [SideBySideLine] = []
        var unifiedLines: [String] = []
        var li = 0
        var ri = 0
        var rowID = 0

        while li < left.count || ri < right.count {
            if li < left.count && !removedIdx.contains(li) && ri < right.count && !insertedIdx.contains(ri) {
                sbs.append(SideBySideLine(
                    id: rowID,
                    leftLineNumber: li + 1,
                    leftText: left[li],
                    rightLineNumber: ri + 1,
                    rightText: right[ri],
                    kind: .unchanged
                ))
                unifiedLines.append("  \(left[li])")
                rowID += 1
                li += 1
                ri += 1
                continue
            }

            var delBatch: [(Int, String)] = []
            while li < left.count && removedIdx.contains(li) {
                delBatch.append((li + 1, left[li]))
                unifiedLines.append("- \(left[li])")
                li += 1
            }
            var insBatch: [(Int, String)] = []
            while ri < right.count && insertedIdx.contains(ri) {
                insBatch.append((ri + 1, right[ri]))
                unifiedLines.append("+ \(right[ri])")
                ri += 1
            }

            let pairCount = max(delBatch.count, insBatch.count)
            for k in 0..<pairCount {
                let lItem = k < delBatch.count ? delBatch[k] : nil
                let rItem = k < insBatch.count ? insBatch[k] : nil
                let kind: ChangeKind
                switch (lItem, rItem) {
                case (_?, _?): kind = .modified
                case (_?, nil): kind = .removed
                case (nil, _?): kind = .added
                case (nil, nil): kind = .unchanged
                }
                sbs.append(SideBySideLine(
                    id: rowID,
                    leftLineNumber: lItem?.0,
                    leftText: lItem?.1,
                    rightLineNumber: rItem?.0,
                    rightText: rItem?.1,
                    kind: kind
                ))
                rowID += 1
            }
        }

        return (sbs, unifiedLines.joined(separator: "\n"), truncated)
    }

    static func buildUnifiedHeaderDiff(_ rows: [HeaderDiffRow], onlyChanges: Bool) -> String {
        var lines: [String] = []
        for row in rows {
            if onlyChanges && row.kind == .unchanged { continue }
            switch row.kind {
            case .unchanged:
                if let v = row.leftValue { lines.append("  \(row.name): \(v)") }
            case .removed:
                if let v = row.leftValue { lines.append("- \(row.name): \(v)") }
            case .added:
                if let v = row.rightValue { lines.append("+ \(row.name): \(v)") }
            case .modified:
                if let lv = row.leftValue { lines.append("- \(row.name): \(lv)") }
                if let rv = row.rightValue { lines.append("+ \(row.name): \(rv)") }
            }
        }
        return lines.isEmpty ? "（无差异）" : lines.joined(separator: "\n")
    }
}

struct MITMDiffSheet: View {
    private enum DisplayMode: String, CaseIterable, Identifiable {
        case sideBySide = "并排"
        case unified = "统一"
        var id: String { rawValue }
    }

    private enum Scope: String, CaseIterable, Identifiable {
        case all = "全部"
        case request = "请求"
        case response = "响应"
        var id: String { rawValue }
    }

    @Environment(\.dismiss) private var dismiss
    @State private var pair: MITMDiffPair
    @State private var displayMode: DisplayMode = .sideBySide
    @State private var scope: Scope = .all
    @State private var onlyChanges = false
    @State private var copyNotice: String?

    init(initialPair: MITMDiffPair) {
        _pair = State(initialValue: initialPair)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Text("流量对比")
                    .font(.system(size: 13, weight: .semibold))
                Picker("", selection: $displayMode) {
                    ForEach(DisplayMode.allCases) { m in Text(m.rawValue).tag(m) }
                }
                .pickerStyle(.menu)
                .controlSize(.small)
                .labelsHidden()
                .fixedSize()

                Picker("", selection: $scope) {
                    ForEach(Scope.allCases) { s in Text(s.rawValue).tag(s) }
                }
                .pickerStyle(.menu)
                .controlSize(.small)
                .labelsHidden()
                .fixedSize()

                Toggle("仅看差异", isOn: $onlyChanges)
                    .toggleStyle(.checkbox)
                    .font(.system(size: 10.5))

                Spacer()

                if let copyNotice {
                    Text(copyNotice)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }

                Button("交换 A/B") {
                    let oldLeft = pair.left
                    pair.left = pair.right
                    pair.right = oldLeft
                }
                Button("复制统一 Diff") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(buildFullUnifiedDiff(), forType: .string)
                    copyNotice = "已复制统一 Diff"
                }
                Button("关闭") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)

            Divider()

            HStack(spacing: 12) {
                diffEndpointBadge("A", snap: pair.left, color: .red)
                diffEndpointBadge("B", snap: pair.right, color: .green)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(.quaternary.opacity(0.15))

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if scope == .all || scope == .request {
                        headerDiffSection(
                            title: "请求头对比",
                            rows: MITMDiffEngine.diffHeaders(left: pair.left.requestHeaders, right: pair.right.requestHeaders)
                        )
                        bodyDiffSection(title: "请求正文对比", left: pair.left.requestBody, right: pair.right.requestBody)
                    }
                    if scope == .all || scope == .response {
                        headerDiffSection(
                            title: "响应头对比",
                            rows: MITMDiffEngine.diffHeaders(left: pair.left.responseHeaders, right: pair.right.responseHeaders)
                        )
                        bodyDiffSection(title: "响应正文对比", left: pair.left.responseBody, right: pair.right.responseBody)
                    }
                }
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .frame(minWidth: 900, minHeight: 600)
    }

    private func diffEndpointBadge(_ tag: String, snap: MITMDiffSnapshot, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                Text(tag)
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(color.opacity(0.15), in: RoundedRectangle(cornerRadius: 4))
                    .foregroundStyle(color)
                Text(snap.sourceLabel)
                    .font(.system(size: 9.5))
                    .foregroundStyle(.secondary)
                Text(snap.method)
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                if let status = snap.status {
                    Text("\(status)")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }
            Text(snap.url)
                .font(.system(size: 10, design: .monospaced))
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder
    private func headerDiffSection(title: String, rows: [MITMDiffEngine.HeaderDiffRow]) -> some View {
        let visible = onlyChanges ? rows.filter { $0.kind != .unchanged } : rows
        let changedCount = rows.filter { $0.kind != .unchanged }.count
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(title)
                    .font(.system(size: 11.5, weight: .semibold))
                Text(changedCount == 0 ? "完全一致" : "\(changedCount) 处差异")
                    .font(.system(size: 9.5, design: .monospaced))
                    .foregroundStyle(changedCount == 0 ? Color.secondary : Color.orange)
            }

            if visible.isEmpty {
                Text("（无差异）")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
            } else if displayMode == .unified {
                let text = MITMDiffEngine.buildUnifiedHeaderDiff(rows, onlyChanges: onlyChanges)
                MonospacedReadOnlyTextView(text: text)
                    .frame(maxWidth: .infinity)
                    .frame(height: MonospacedReadOnlyTextView.preferredHeight(for: text, minHeight: 56, maxHeight: 260))
                    .padding(4)
                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
            } else {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(visible) { row in
                        HStack(alignment: .top, spacing: 8) {
                            Text(row.name)
                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .frame(width: 150, alignment: .leading)
                                .textSelection(.enabled)
                            Text(row.leftValue ?? "—")
                                .font(.system(size: 10, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 4)
                                .padding(.vertical, 2)
                                .background(sideColor(row.kind, isLeft: true), in: RoundedRectangle(cornerRadius: 3))
                                .textSelection(.enabled)
                            Text(row.rightValue ?? "—")
                                .font(.system(size: 10, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 4)
                                .padding(.vertical, 2)
                                .background(sideColor(row.kind, isLeft: false), in: RoundedRectangle(cornerRadius: 3))
                                .textSelection(.enabled)
                        }
                    }
                }
                .padding(8)
                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
            }
        }
    }

    @ViewBuilder
    private func bodyDiffSection(title: String, left: MITMDiffSnapshot.BodyContent, right: MITMDiffSnapshot.BodyContent) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.system(size: 11.5, weight: .semibold))
            switch (left, right) {
            case (.empty, .empty):
                Text("（两侧均无正文）")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))

            case (.binary, _), (_, .binary):
                binarySummaryView(left: left, right: right)

            default:
                let leftStr: String = {
                    if case .text(let s, _, _) = left { return s }
                    return ""
                }()
                let rightStr: String = {
                    if case .text(let s, _, _) = right { return s }
                    return ""
                }()
                let computed = MITMDiffEngine.diffLines(leftText: leftStr, rightText: rightStr)
                let visibleRows = onlyChanges ? computed.sideBySide.filter { $0.kind != .unchanged } : computed.sideBySide

                if computed.truncated {
                    Text("正文行数超过 1500 行，仅对比前 1500 行")
                        .font(.system(size: 9.5))
                        .foregroundStyle(.orange)
                }

                if visibleRows.isEmpty {
                    Text("（正文完全一致）")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
                } else if displayMode == .unified {
                    let text: String = onlyChanges
                        ? computed.unified.split(separator: "\n").filter { $0.hasPrefix("+") || $0.hasPrefix("-") }.joined(separator: "\n")
                        : computed.unified
                    MonospacedReadOnlyTextView(text: text.isEmpty ? "（无差异）" : text)
                        .frame(maxWidth: .infinity)
                        .frame(height: MonospacedReadOnlyTextView.preferredHeight(for: text, minHeight: 80, maxHeight: 360))
                        .padding(4)
                        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 1) {
                            ForEach(visibleRows) { line in
                                HStack(alignment: .top, spacing: 6) {
                                    Text(line.leftLineNumber.map(String.init) ?? "")
                                        .font(.system(size: 9, design: .monospaced))
                                        .foregroundStyle(.tertiary)
                                        .frame(width: 30, alignment: .trailing)
                                    Text(line.leftText ?? "")
                                        .font(.system(size: 10, design: .monospaced))
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .padding(.horizontal, 4)
                                        .background(sideColor(line.kind, isLeft: true))
                                        .textSelection(.enabled)
                                    Text(line.rightLineNumber.map(String.init) ?? "")
                                        .font(.system(size: 9, design: .monospaced))
                                        .foregroundStyle(.tertiary)
                                        .frame(width: 30, alignment: .trailing)
                                    Text(line.rightText ?? "")
                                        .font(.system(size: 10, design: .monospaced))
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .padding(.horizontal, 4)
                                        .background(sideColor(line.kind, isLeft: false))
                                        .textSelection(.enabled)
                                }
                            }
                        }
                        .padding(6)
                    }
                    .frame(minHeight: 100, maxHeight: 360)
                    .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
                }
            }
        }
    }

    private func binarySummaryView(left: MITMDiffSnapshot.BodyContent, right: MITMDiffSnapshot.BodyContent) -> some View {
        let identical = (left == right)
        return VStack(alignment: .leading, spacing: 4) {
            Text(identical ? "二进制正文摘要一致" : "二进制正文存在差异")
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(identical ? .green : .orange)
            HStack(spacing: 12) {
                Text("A：\(describeBody(left))")
                    .font(.system(size: 10, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text("B：\(describeBody(right))")
                    .font(.system(size: 10, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .foregroundStyle(.secondary)
            .textSelection(.enabled)
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6))
    }

    private func describeBody(_ content: MITMDiffSnapshot.BodyContent) -> String {
        switch content {
        case .empty:
            return "空（0 B）"
        case .text(_, let size, let truncated):
            return "文本 · \(size) B\(truncated ? "（已截断）" : "")"
        case .binary(let size, let ct, let sha, let truncated):
            let typeText = ct ?? "application/octet-stream"
            return "二进制（\(typeText)）· \(size) B · SHA-256 \(sha)…\(truncated ? "（已截断）" : "")"
        }
    }

    private func sideColor(_ kind: MITMDiffEngine.ChangeKind, isLeft: Bool) -> Color {
        switch kind {
        case .unchanged: return .clear
        case .removed: return isLeft ? Color.red.opacity(0.14) : .clear
        case .added: return isLeft ? .clear : Color.green.opacity(0.14)
        case .modified: return isLeft ? Color.red.opacity(0.12) : Color.green.opacity(0.12)
        }
    }

    private func buildFullUnifiedDiff() -> String {
        var sections: [String] = [
            "--- A (\(pair.left.sourceLabel)): \(pair.left.method) \(pair.left.url)",
            "+++ B (\(pair.right.sourceLabel)): \(pair.right.method) \(pair.right.url)",
        ]
        if scope == .all || scope == .request {
            let hRows = MITMDiffEngine.diffHeaders(left: pair.left.requestHeaders, right: pair.right.requestHeaders)
            sections.append("\n@@ Request Headers @@\n" + MITMDiffEngine.buildUnifiedHeaderDiff(hRows, onlyChanges: onlyChanges))
            sections.append("\n@@ Request Body @@\n" + unifiedBodyText(left: pair.left.requestBody, right: pair.right.requestBody))
        }
        if scope == .all || scope == .response {
            let hRows = MITMDiffEngine.diffHeaders(left: pair.left.responseHeaders, right: pair.right.responseHeaders)
            sections.append("\n@@ Response Headers @@\n" + MITMDiffEngine.buildUnifiedHeaderDiff(hRows, onlyChanges: onlyChanges))
            sections.append("\n@@ Response Body @@\n" + unifiedBodyText(left: pair.left.responseBody, right: pair.right.responseBody))
        }
        return sections.joined(separator: "\n")
    }

    private func unifiedBodyText(left: MITMDiffSnapshot.BodyContent, right: MITMDiffSnapshot.BodyContent) -> String {
        switch (left, right) {
        case (.empty, .empty): return "（空）"
        case (.binary, _), (_, .binary):
            return "A: \(describeBody(left))\nB: \(describeBody(right))"
        default:
            let ls = { if case .text(let s, _, _) = left { return s }; return "" }()
            let rs = { if case .text(let s, _, _) = right { return s }; return "" }()
            return MITMDiffEngine.diffLines(leftText: ls, rightText: rs).unified
        }
    }
}
