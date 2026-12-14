import SwiftUI
import AppKit

/// 一键重放 / 编辑重发请求的初始载荷。
struct ReplayRequestDraft: Identifiable, Sendable {
    let id = UUID()
    var method: String
    var url: String
    var headersText: String
    var bodyText: String
    var rawBinaryBody: Data? = nil
    var hasRedactedHeaders: Bool = false
    var isBodyTruncated: Bool = false
    /// 为 true 时打开弹窗即自动发送一次（一键重放；存在脱敏头或截断正文时强制关闭防误发）。
    var autoSend: Bool = false

    init(
        method: String,
        url: String,
        headers: [HeaderField],
        body: String?,
        rawBinaryBody: Data? = nil,
        hasRedactedHeaders: Bool = false,
        isBodyTruncated: Bool = false,
        bodyWasDecoded: Bool = true,
        autoSend: Bool = false
    ) {
        var skip: Set<String> = [
            "host", "content-length", "transfer-encoding", "connection",
            "keep-alive", "proxy-connection", "accept-encoding",
        ]
        if bodyWasDecoded {
            skip.insert("content-encoding")
        }
        self.method = method.isEmpty ? "GET" : method.uppercased()
        self.url = url
        self.headersText = headers
            .filter { !skip.contains($0.name.lowercased()) }
            .map { "\($0.name): \($0.value)" }
            .joined(separator: "\n")
        self.bodyText = body ?? ""
        self.rawBinaryBody = rawBinaryBody
        let redacted = hasRedactedHeaders || headers.contains { $0.value == "***" }
        self.hasRedactedHeaders = redacted
        self.isBodyTruncated = isBodyTruncated
        self.autoSend = (redacted || isBodyTruncated) ? false : autoSend
    }
}

private final class ReplaySessionDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let skipServerCertVerify: Bool

    init(skipServerCertVerify: Bool) {
        self.skipServerCertVerify = skipServerCertVerify
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        // 不自动跟随 3xx 重定向，直接把真实 3xx 状态与 Location 呈现给用户。
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if skipServerCertVerify,
           challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }
}

/// 编辑重发 / 一键重放弹窗（RequestsPane 与 CapturePane 共用）。
struct RequestComposerSheet: View {
    let initialDraft: ReplayRequestDraft

    @Environment(\.dismiss) private var dismiss
    @State private var method: String
    @State private var urlText: String
    @State private var headersText: String
    @State private var bodyText: String

    @State private var sending = false
    @State private var errorMessage: String?
    @State private var responseStatus: Int?
    @State private var responseDurationMs: Int?
    @State private var responseHeaders: [HeaderField] = []
    @State private var responseBody: DecodedHTTPBodySnapshot?
    @State private var copyNotice: String?
    @State private var activeTask: Task<Void, Never>?
    @State private var activeSession: URLSession?
    @State private var showImportCURL = false
    @State private var curlInputText = ""
    @State private var curlImportError: String?
    @State private var showHistory = false
    @StateObject private var historyStore = ComposerHistoryStore.shared
    @State private var wsMode = false
    @State private var wsConnected = false
    @State private var wsTask: URLSessionWebSocketTask?
    @State private var wsLog: [String] = []

    private nonisolated static let maxResponseBytes = 4 * 1024 * 1024
    private static let defaultMethods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

    private var availableMethods: [String] {
        let normalized = method.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if !normalized.isEmpty && !Self.defaultMethods.contains(normalized) {
            return [normalized] + Self.defaultMethods
        }
        return Self.defaultMethods
    }

    init(draft: ReplayRequestDraft) {
        self.initialDraft = draft
        _method = State(initialValue: draft.method)
        _urlText = State(initialValue: draft.url)
        _headersText = State(initialValue: draft.headersText)
        _bodyText = State(initialValue: draft.bodyText)
    }

    var body: some View {
        VStack(spacing: 0) {
            // 顶部标题与操作栏
            HStack(spacing: 10) {
                Text("请求重放 / 编辑重发")
                    .font(.system(size: 13, weight: .semibold))
                Spacer()
                if let copyNotice {
                    Text(copyNotice)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                Button("导入 cURL") {
                    curlImportError = nil
                    if let clip = NSPasteboard.general.string(forType: .string),
                       clip.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("curl") {
                        curlInputText = clip
                    } else {
                        curlInputText = ""
                    }
                    showImportCURL = true
                }
                Button(historyStore.entries.isEmpty ? "历史" : "历史 (\(historyStore.entries.count))") {
                    showHistory.toggle()
                }
                .popover(isPresented: $showHistory, arrowEdge: .bottom) {
                    composerHistoryPopover
                }
                Button("复制为 cURL") {
                    let bodyData: Data? = !bodyText.isEmpty
                        ? Data(bodyText.utf8)
                        : initialDraft.rawBinaryBody
                    let curl = HTTPBodyDecoder.buildCURL(
                        method: method,
                        url: urlText.trimmingCharacters(in: .whitespacesAndNewlines),
                        headers: parsedHeaderPairs(),
                        body: bodyData
                    )
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(curl, forType: .string)
                    copyNotice = "已复制 cURL"
                }
                Button("关闭") {
                    cancelActiveRequest()
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
                if sending {
                    Button("取消发送") { cancelActiveRequest() }
                }
                if wsMode, wsConnected {
                    Button("断开") { disconnectWebSocket() }
                }
                Button(sending ? "发送中…" : (wsMode ? (wsConnected ? "发送消息" : "连接") : "发送请求")) { sendRequest() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(sending || urlText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            HSplitView {
                // 左侧：请求编辑区
                VStack(alignment: .leading, spacing: 10) {
                    if initialDraft.hasRedactedHeaders || initialDraft.isBodyTruncated {
                        HStack(spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(replayWarningText)
                                .font(.system(size: 10))
                                .foregroundStyle(.orange)
                        }
                        .padding(6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 6))
                    }
                    HStack(spacing: 8) {
                        Picker("", selection: $wsMode) {
                            Text("HTTP").tag(false)
                            Text("WebSocket").tag(true)
                        }
                        .labelsHidden()
                        .pickerStyle(.segmented)
                        .frame(width: 150)
                        .onChange(of: wsMode) { _, _ in
                            if wsConnected { disconnectWebSocket() }
                            errorMessage = nil
                        }

                        if wsMode {
                            Text("WS")
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .frame(width: 96, alignment: .center)
                        } else {
                            Picker("方法", selection: $method) {
                                ForEach(availableMethods, id: \.self) { m in
                                    Text(m).tag(m)
                                }
                            }
                            .labelsHidden()
                            .frame(width: 96)
                        }

                        TextField("", text: $urlText, prompt: Text(wsMode ? "wss://example.com/ws" : "https://example.com/api"))
                            .textFieldStyle(.roundedBorder)
                            .font(.system(size: 11, design: .monospaced))
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text("请求头（每行 Name: Value）")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(.secondary)
                        TextEditor(text: $headersText)
                            .font(.system(size: 10.5, design: .monospaced))
                            .frame(minHeight: 130)
                            .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.25)))
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Text(wsMode ? "发送消息（文本帧）" : "请求正文")
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundStyle(.secondary)
                            if bodyText.isEmpty, let bin = initialDraft.rawBinaryBody {
                                Text("已保留原始二进制载荷（\(bin.count) B），未编辑文本时将原样发送")
                                    .font(.system(size: 9.5))
                                    .foregroundStyle(.secondary)
                            }
                        }
                        TextEditor(text: $bodyText)
                            .font(.system(size: 10.5, design: .monospaced))
                            .frame(minHeight: 150)
                            .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.25)))
                    }
                }
                .padding(14)
                .frame(minWidth: 360, idealWidth: 420)

                // 右侧：重放响应区
                VStack(alignment: .leading, spacing: 0) {
                    HStack(spacing: 8) {
                        Text("响应结果")
                            .font(.system(size: 11, weight: .semibold))
                        if let status = responseStatus {
                            Text("\(status)")
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .foregroundStyle(statusColor(status))
                        }
                        if let ms = responseDurationMs {
                            Text("\(ms)ms")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if sending {
                            ProgressView().controlSize(.small)
                        }
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(.quaternary.opacity(0.15))

                    Divider()

                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            if wsMode {
                                wsLogContent
                            } else if let errorMessage {
                                Text(errorMessage)
                                    .font(.system(size: 11))
                                    .foregroundStyle(.red)
                                    .textSelection(.enabled)
                            }
                            if !wsMode {
                                if responseStatus == nil && errorMessage == nil && !sending {
                                    Text("点击右上角「发送请求」发起重放")
                                        .font(.system(size: 11))
                                        .foregroundStyle(.secondary)
                                        .frame(maxWidth: .infinity, alignment: .center)
                                        .padding(.top, 40)
                                }
                                MITMHeadersSectionView(
                                    title: "响应头",
                                    fields: responseHeaders,
                                    redactedNames: []
                                )
                                MITMDecodedBodySectionView(
                                    title: "响应正文",
                                    snapshot: responseBody,
                                    onCopyBody: { text in
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(text, forType: .string)
                                        copyNotice = "已复制响应正文"
                                    }
                                )
                            }
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .frame(minWidth: 380, idealWidth: 460)
            }
        }
        .frame(minWidth: 780, minHeight: 520)
        .onAppear {
            if initialDraft.autoSend {
                sendRequest()
            }
        }
        .onDisappear {
            cancelActiveRequest()
        }
        .sheet(isPresented: $showImportCURL) {
            importCURLSheet
        }
    }

    // MARK: - cURL 导入弹窗与历史列表

    private var importCURLSheet: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("导入 cURL 命令")
                    .font(.system(size: 13, weight: .semibold))
                Spacer()
                Button("从剪贴板粘贴") {
                    if let clip = NSPasteboard.general.string(forType: .string) {
                        curlInputText = clip
                        curlImportError = nil
                    }
                }
            }
            Text("支持常见 curl 参数（-X / -H / -d / --data-raw / --json / -b / -A / -u / -G 及多行反斜杠续行）")
                .font(.system(size: 10.5))
                .foregroundStyle(.secondary)
            TextEditor(text: $curlInputText)
                .font(.system(size: 10.5, design: .monospaced))
                .frame(minHeight: 160)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.25)))
            if let curlImportError {
                Text(curlImportError)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("取消") { showImportCURL = false }
                    .keyboardShortcut(.cancelAction)
                Button("解析并填入") {
                    applyImportedCURL(autoSend: false)
                }
                .disabled(curlInputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Button("解析并发送") {
                    applyImportedCURL(autoSend: true)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(curlInputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(16)
        .frame(width: 560, height: 300)
    }

    private func applyImportedCURL(autoSend: Bool) {
        switch CURLCommandParser.parse(curlInputText) {
        case .success(let parsed):
            method = parsed.method
            urlText = parsed.url
            headersText = parsed.headers
                .map { "\($0.name): \($0.value)" }
                .joined(separator: "\n")
            bodyText = parsed.body
            errorMessage = nil
            copyNotice = "已导入 cURL"
            showImportCURL = false
            if autoSend {
                sendRequest()
            }
        case .failure(let err):
            curlImportError = err.localizedDescription
        }
    }

    private var composerHistoryPopover: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("发送历史")
                    .font(.system(size: 12, weight: .semibold))
                Spacer()
                if !historyStore.entries.isEmpty {
                    Button("清空") {
                        historyStore.clear()
                    }
                    .buttonStyle(.borderless)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)

            Divider()

            if historyStore.entries.isEmpty {
                Text("暂无发送历史")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 100)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(historyStore.entries) { entry in
                            HStack(spacing: 8) {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(entry.method)
                                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                                            .foregroundStyle(.primary)
                                        if let status = entry.statusCode {
                                            Text("\(status)")
                                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                                .foregroundStyle(statusColor(status))
                                        }
                                        if let ms = entry.durationMs {
                                            Text("\(ms)ms")
                                                .font(.system(size: 9.5, design: .monospaced))
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        Text(entry.sentAt, style: .time)
                                            .font(.system(size: 9.5, design: .monospaced))
                                            .foregroundStyle(.tertiary)
                                    }
                                    Text(entry.url)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                        .foregroundStyle(.secondary)
                                }
                                .contentShape(Rectangle())
                                .onTapGesture {
                                    loadHistoryEntry(entry, autoSend: false)
                                }

                                Button("重发") {
                                    loadHistoryEntry(entry, autoSend: true)
                                }
                                .controlSize(.small)

                                Button {
                                    historyStore.remove(id: entry.id)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 9))
                                }
                                .buttonStyle(.borderless)
                                .foregroundStyle(.tertiary)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            Divider()
                        }
                    }
                }
                .frame(maxHeight: 320)
            }
        }
        .frame(width: 440)
    }

    private func loadHistoryEntry(_ entry: ComposerHistoryEntry, autoSend: Bool) {
        method = entry.method
        urlText = entry.url
        headersText = entry.headersText
        bodyText = entry.bodyText
        errorMessage = nil
        showHistory = false
        if autoSend {
            sendRequest()
        }
    }

    private var replayWarningText: String {
        var reasons: [String] = []
        if initialDraft.hasRedactedHeaders {
            reasons.append("请求头含脱敏占位符（***）")
        }
        if initialDraft.isBodyTruncated {
            reasons.append("请求正文预览已被截断")
        }
        return "注意：\(reasons.joined(separator: "、"))，已暂停自动发送，请确认后再发送。"
    }

    private func cancelActiveRequest() {
        activeTask?.cancel()
        activeTask = nil
        activeSession?.invalidateAndCancel()
        activeSession = nil
        sending = false
        disconnectWebSocket()
    }

    private func parsedHeaderPairs() -> [(name: String, value: String)] {
        var out: [(name: String, value: String)] = []
        for rawLine in headersText.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, let colon = line.firstIndex(of: ":") else { continue }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { continue }
            out.append((name: name, value: value))
        }
        return out
    }

    private var wsLogContent: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let errorMessage {
                Text(errorMessage)
                    .font(.system(size: 11))
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
            }
            if wsLog.isEmpty {
                Text(wsConnected ? "已连接，发送消息后回显将显示在这里" : "填写 ws/wss 地址后点击「连接」；正文为要发送的文本帧")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.top, 40)
            }
            ForEach(Array(wsLog.enumerated()), id: \.offset) { _, line in
                Text(line)
                    .font(.system(size: 10.5, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func wsTimestamp() -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss.SSS"
        return formatter.string(from: Date())
    }

    private func appendWSLog(_ line: String) {
        wsLog.append("[\(wsTimestamp())] \(line)")
        if wsLog.count > 500 {
            wsLog.removeFirst(wsLog.count - 500)
        }
    }

    private func disconnectWebSocket() {
        wsTask?.cancel(with: .goingAway, reason: nil)
        wsTask = nil
        wsConnected = false
    }

    private func sendWebSocket() {
        let trimmedURL = urlText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var components = URLComponents(string: trimmedURL),
              let scheme = components.scheme?.lowercased(),
              ["ws", "wss", "http", "https"].contains(scheme) else {
            errorMessage = "URL 无效，请填写 ws:// 或 wss:// 完整地址"
            return
        }
        components.scheme = (scheme == "https" || scheme == "wss") ? "wss" : "ws"
        guard let url = components.url else {
            errorMessage = "URL 无效，请填写 ws:// 或 wss:// 完整地址"
            return
        }
        errorMessage = nil
        let sentHeadersText = headersText
        let sentBodyText = bodyText
        if !wsConnected {
            var req = URLRequest(url: url)
            for h in parsedHeaderPairs() {
                let lower = h.name.lowercased()
                if lower.hasPrefix("sec-websocket") || lower == "host" || lower == "connection" || lower == "upgrade" {
                    continue
                }
                req.addValue(h.value, forHTTPHeaderField: h.name)
            }
            let session = URLSession(configuration: .ephemeral)
            let task = session.webSocketTask(with: req)
            wsTask = task
            activeSession = session
            task.resume()
            wsConnected = true
            appendWSLog("已连接 \(trimmedURL)")
            historyStore.record(method: "WS", url: trimmedURL,
                                headersText: sentHeadersText, bodyText: sentBodyText,
                                statusCode: nil, durationMs: nil)
            receiveNextWSMessage(task)
        }
        guard let task = wsTask else { return }
        let message = sentBodyText
        task.send(.string(message)) { error in
            DispatchQueue.main.async {
                if let error {
                    errorMessage = "发送失败：\(error.localizedDescription)"
                    appendWSLog("发送失败：\(error.localizedDescription)")
                } else {
                    appendWSLog("↑ 发送 \(message)")
                }
            }
        }
    }

    private func receiveNextWSMessage(_ task: URLSessionWebSocketTask) {
        task.receive { result in
            let wsTask = task
            DispatchQueue.main.async {
                guard self.wsTask === wsTask else { return }
                switch result {
                case .success(let message):
                    switch message {
                    case .string(let text):
                        appendWSLog("↓ 接收 \(text)")
                    case .data(let data):
                        let hex = data.prefix(64).map { String(format: "%02x", $0) }.joined()
                        appendWSLog("↓ 接收二进制 \(data.count) B \(hex)\(data.count > 64 ? "…" : "")")
                    @unknown default:
                        appendWSLog("↓ 接收未知消息")
                    }
                    if wsConnected {
                        receiveNextWSMessage(wsTask)
                    }
                case .failure(let error):
                    wsConnected = false
                    appendWSLog("连接关闭：\(error.localizedDescription)")
                }
            }
        }
    }

    private func sendRequest() {
        if wsMode {
            sendWebSocket()
            return
        }
        let trimmedURL = urlText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmedURL),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else {
            errorMessage = "URL 无效，请填写 http:// 或 https:// 完整地址"
            return
        }
        cancelActiveRequest()
        sending = true
        errorMessage = nil
        responseStatus = nil
        responseDurationMs = nil
        responseHeaders = []
        responseBody = nil

        var req = URLRequest(url: url)
        req.httpMethod = method
        req.timeoutInterval = 30
        let headers = parsedHeaderPairs()
        var cookies: [String] = []
        for h in headers {
            if h.name.lowercased() == "cookie" {
                cookies.append(h.value)
            } else {
                req.addValue(h.value, forHTTPHeaderField: h.name)
            }
        }
        if !cookies.isEmpty {
            req.setValue(cookies.joined(separator: "; "), forHTTPHeaderField: "Cookie")
        }
        if method != "GET" && method != "HEAD" {
            if !bodyText.isEmpty {
                req.httpBody = Data(bodyText.utf8)
            } else if let rawBin = initialDraft.rawBinaryBody {
                req.httpBody = rawBin
            }
        }

        let sentMethod = method
        let sentHeadersText = headersText
        let sentBodyText = bodyText
        let start = Date()
        let config = URLSessionConfiguration.ephemeral
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 60
        let delegate = ReplaySessionDelegate(skipServerCertVerify: MITMSettings.skipServerCertVerify)
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        activeSession = session

        activeTask = Task.detached(priority: .userInitiated) {
            defer { session.invalidateAndCancel() }
            do {
                let (asyncBytes, resp) = try await session.bytes(for: req)
                var data = Data()
                var truncated = false
                for try await byte in asyncBytes {
                    if Task.isCancelled { throw CancellationError() }
                    if data.count >= Self.maxResponseBytes {
                        truncated = true
                        break
                    }
                    data.append(byte)
                }
                let elapsed = Int((Date().timeIntervalSince(start) * 1000).rounded())
                let httpResp = resp as? HTTPURLResponse
                let status = httpResp?.statusCode
                var respHeaders: [HeaderField] = []
                if let all = httpResp?.allHeaderFields {
                    for (k, v) in all {
                        respHeaders.append(HeaderField(name: "\(k)", value: "\(v)"))
                    }
                    respHeaders.sort { $0.name.lowercased() < $1.name.lowercased() }
                }
                let ct = httpResp?.value(forHTTPHeaderField: "Content-Type")
                let formatted = HTTPBodyDecoder.format(data, contentType: ct)
                let previewImg: NSImage? = {
                    if case .image = formatted.kind { return NSImage(data: formatted.decodedData) }
                    return nil
                }()
                let snap = DecodedHTTPBodySnapshot(
                    formatted: formatted,
                    originalSize: data.count,
                    truncated: truncated,
                    contentType: ct,
                    contentEncoding: nil,
                    previewImage: previewImg
                )
                await MainActor.run {
                    sending = false
                    activeTask = nil
                    activeSession = nil
                    responseStatus = status
                    responseDurationMs = elapsed
                    responseHeaders = respHeaders
                    responseBody = snap
                    historyStore.record(
                        method: sentMethod,
                        url: trimmedURL,
                        headersText: sentHeadersText,
                        bodyText: sentBodyText,
                        statusCode: status,
                        durationMs: elapsed
                    )
                }
            } catch is CancellationError {
                await MainActor.run {
                    sending = false
                    activeTask = nil
                    activeSession = nil
                    errorMessage = "已取消重放"
                }
            } catch {
                let elapsed = Int((Date().timeIntervalSince(start) * 1000).rounded())
                await MainActor.run {
                    sending = false
                    activeTask = nil
                    activeSession = nil
                    responseDurationMs = elapsed
                    errorMessage = "请求失败：\(error.localizedDescription)"
                    historyStore.record(
                        method: sentMethod,
                        url: trimmedURL,
                        headersText: sentHeadersText,
                        bodyText: sentBodyText,
                        statusCode: nil,
                        durationMs: elapsed
                    )
                }
            }
        }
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

// MARK: - 发送历史存储

struct ComposerHistoryEntry: Identifiable, Codable, Equatable, Sendable {
    let id: UUID
    let sentAt: Date
    let method: String
    let url: String
    let headersText: String
    let bodyText: String
    let statusCode: Int?
    let durationMs: Int?
}

@MainActor
final class ComposerHistoryStore: ObservableObject {
    static let shared = ComposerHistoryStore()

    @Published private(set) var entries: [ComposerHistoryEntry] = []

    private static let storageKey = "flame.mitm.composer.history.v1"
    private static let maxEntries = 50
    private static let maxBodyChars = 64 * 1024

    private init() {
        load()
    }

    func record(
        method: String,
        url: String,
        headersText: String,
        bodyText: String,
        statusCode: Int?,
        durationMs: Int?
    ) {
        let clippedBody = bodyText.count > Self.maxBodyChars
            ? String(bodyText.prefix(Self.maxBodyChars))
            : bodyText
        let entry = ComposerHistoryEntry(
            id: UUID(),
            sentAt: Date(),
            method: method,
            url: url,
            headersText: headersText,
            bodyText: clippedBody,
            statusCode: statusCode,
            durationMs: durationMs
        )
        entries.insert(entry, at: 0)
        if entries.count > Self.maxEntries {
            entries.removeSubrange(Self.maxEntries...)
        }
        save()
    }

    func remove(id: UUID) {
        entries.removeAll { $0.id == id }
        save()
    }

    func clear() {
        entries.removeAll()
        save()
    }

    private func load() {
        guard let data = UserDefaults.standard.data(forKey: Self.storageKey),
              let decoded = try? JSONDecoder().decode([ComposerHistoryEntry].self, from: data) else {
            return
        }
        entries = decoded
    }

    private func save() {
        guard let data = try? JSONEncoder().encode(entries) else { return }
        UserDefaults.standard.set(data, forKey: Self.storageKey)
    }
}

// MARK: - cURL 命令解析器

struct ParsedCURLRequest: Equatable, Sendable {
    var method: String
    var url: String
    var headers: [(name: String, value: String)]
    var body: String

    static func == (lhs: ParsedCURLRequest, rhs: ParsedCURLRequest) -> Bool {
        lhs.method == rhs.method
            && lhs.url == rhs.url
            && lhs.body == rhs.body
            && lhs.headers.count == rhs.headers.count
            && zip(lhs.headers, rhs.headers).allSatisfy { $0.name == $1.name && $0.value == $1.value }
    }
}

enum CURLParseError: LocalizedError {
    case emptyInput
    case unclosedQuote
    case missingURL

    var errorDescription: String? {
        switch self {
        case .emptyInput: return "请输入 cURL 命令"
        case .unclosedQuote: return "引号未闭合，请检查命令格式"
        case .missingURL: return "未在命令中找到有效的 http:// 或 https:// URL"
        }
    }
}

enum CURLCommandParser {
    static func parse(_ raw: String) -> Result<ParsedCURLRequest, CURLParseError> {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .failure(.emptyInput) }

        let tokens: [String]
        switch tokenize(trimmed) {
        case .success(let t): tokens = t
        case .failure(let err): return .failure(err)
        }
        guard !tokens.isEmpty else { return .failure(.emptyInput) }

        var idx = 0
        // 兼容复制时带前置提示符 "$" 或 "curl" 命令名
        if tokens[idx] == "$" { idx += 1 }
        if idx < tokens.count {
            let cmd = URL(fileURLWithPath: tokens[idx]).lastPathComponent.lowercased()
            if cmd == "curl" { idx += 1 }
        }

        var explicitMethod: String?
        var forceGet = false
        var urlString: String?
        var headers: [(name: String, value: String)] = []
        var dataParts: [String] = []
        var jsonMode = false

        let skipArgFlags: Set<String> = [
            "-o", "--output", "-x", "--proxy", "-m", "--max-time",
            "--connect-timeout", "--resolve", "--cacert", "--cert", "--key",
            "--proxy-user", "-U", "--interface", "--max-redirs", "--retry",
            "-w", "--write-out", "-D", "--dump-header", "-c", "--cookie-jar",
            "--ciphers", "--tls-max", "--tlsv1.2", "--tlsv1.3", "--doh-url",
        ]

        func nextArg(_ flag: String, attached: String?) -> String? {
            if let attached, !attached.isEmpty { return attached }
            guard idx + 1 < tokens.count else { return nil }
            idx += 1
            return tokens[idx]
        }

        while idx < tokens.count {
            let tok = tokens[idx]
            if tok == "--" {
                idx += 1
                while idx < tokens.count {
                    if urlString == nil { urlString = tokens[idx] }
                    idx += 1
                }
                break
            }

            if tok == "-X" || tok == "--request" {
                if let val = nextArg(tok, attached: nil) {
                    explicitMethod = val.uppercased()
                }
            } else if tok.hasPrefix("-X"), tok.count > 2 {
                explicitMethod = String(tok.dropFirst(2)).uppercased()
            } else if tok.hasPrefix("--request=") {
                explicitMethod = String(tok.dropFirst("--request=".count)).uppercased()
            } else if tok == "-H" || tok == "--header" {
                if let val = nextArg(tok, attached: nil), let pair = splitHeader(val) {
                    headers.append(pair)
                }
            } else if tok.hasPrefix("-H"), tok.count > 2 {
                if let pair = splitHeader(String(tok.dropFirst(2))) {
                    headers.append(pair)
                }
            } else if tok.hasPrefix("--header=") {
                if let pair = splitHeader(String(tok.dropFirst("--header=".count))) {
                    headers.append(pair)
                }
            } else if tok == "-d" || tok == "--data" || tok == "--data-raw"
                        || tok == "--data-binary" || tok == "--data-ascii"
                        || tok == "--data-urlencode" {
                if let val = nextArg(tok, attached: nil) {
                    dataParts.append(val)
                }
            } else if tok.hasPrefix("-d"), tok.count > 2 {
                dataParts.append(String(tok.dropFirst(2)))
            } else if let prefix = ["--data=", "--data-raw=", "--data-binary=", "--data-ascii=", "--data-urlencode="]
                .first(where: { tok.hasPrefix($0) }) {
                dataParts.append(String(tok.dropFirst(prefix.count)))
            } else if tok == "--json" {
                if let val = nextArg(tok, attached: nil) {
                    dataParts.append(val)
                    jsonMode = true
                }
            } else if tok.hasPrefix("--json=") {
                dataParts.append(String(tok.dropFirst("--json=".count)))
                jsonMode = true
            } else if tok == "-G" || tok == "--get" {
                forceGet = true
            } else if tok == "-I" || tok == "--head" {
                explicitMethod = "HEAD"
            } else if tok == "-A" || tok == "--user-agent" {
                if let val = nextArg(tok, attached: nil) {
                    headers.append((name: "User-Agent", value: val))
                }
            } else if tok.hasPrefix("--user-agent=") {
                headers.append((name: "User-Agent", value: String(tok.dropFirst("--user-agent=".count))))
            } else if tok == "-e" || tok == "--referer" {
                if let val = nextArg(tok, attached: nil) {
                    headers.append((name: "Referer", value: val))
                }
            } else if tok.hasPrefix("--referer=") {
                headers.append((name: "Referer", value: String(tok.dropFirst("--referer=".count))))
            } else if tok == "-b" || tok == "--cookie" {
                if let val = nextArg(tok, attached: nil) {
                    headers.append((name: "Cookie", value: val))
                }
            } else if tok.hasPrefix("--cookie=") {
                headers.append((name: "Cookie", value: String(tok.dropFirst("--cookie=".count))))
            } else if tok == "-u" || tok == "--user" {
                if let val = nextArg(tok, attached: nil) {
                    let b64 = Data(val.utf8).base64EncodedString()
                    headers.append((name: "Authorization", value: "Basic \(b64)"))
                }
            } else if tok.hasPrefix("--user=") {
                let val = String(tok.dropFirst("--user=".count))
                let b64 = Data(val.utf8).base64EncodedString()
                headers.append((name: "Authorization", value: "Basic \(b64)"))
            } else if tok == "--url" {
                if let val = nextArg(tok, attached: nil) {
                    urlString = val
                }
            } else if tok.hasPrefix("--url=") {
                urlString = String(tok.dropFirst("--url=".count))
            } else if skipArgFlags.contains(tok) {
                _ = nextArg(tok, attached: nil)
            } else if tok.hasPrefix("-") {
                // 跳过无参短/长开关（如 -s, -L, -k, --compressed, --http2, -sSL）
            } else {
                if urlString == nil || tok.lowercased().hasPrefix("http://") || tok.lowercased().hasPrefix("https://") {
                    if urlString == nil {
                        urlString = tok
                    }
                }
            }
            idx += 1
        }

        guard var finalURL = urlString?.trimmingCharacters(in: .whitespacesAndNewlines),
              !finalURL.isEmpty else {
            return .failure(.missingURL)
        }
        if !finalURL.lowercased().hasPrefix("http://") && !finalURL.lowercased().hasPrefix("https://") {
            finalURL = "https://" + finalURL
        }
        guard URL(string: finalURL) != nil else {
            return .failure(.missingURL)
        }

        if jsonMode {
            if !headers.contains(where: { $0.name.lowercased() == "content-type" }) {
                headers.append((name: "Content-Type", value: "application/json"))
            }
            if !headers.contains(where: { $0.name.lowercased() == "accept" }) {
                headers.append((name: "Accept", value: "application/json"))
            }
        }

        var body = ""
        if !dataParts.isEmpty {
            let joined = dataParts.joined(separator: "&")
            if forceGet {
                let sep = finalURL.contains("?") ? "&" : "?"
                finalURL += sep + joined
            } else {
                body = joined
            }
        }

        let finalMethod: String
        if forceGet {
            finalMethod = explicitMethod ?? "GET"
        } else if let explicitMethod {
            finalMethod = explicitMethod
        } else if !dataParts.isEmpty {
            finalMethod = "POST"
        } else {
            finalMethod = "GET"
        }

        return .success(ParsedCURLRequest(
            method: finalMethod,
            url: finalURL,
            headers: headers,
            body: body
        ))
    }

    private static func splitHeader(_ raw: String) -> (name: String, value: String)? {
        guard let colon = raw.firstIndex(of: ":") else { return nil }
        let name = String(raw[..<colon]).trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return nil }
        let value = String(raw[raw.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        return (name: name, value: value)
    }

    /// POSIX shell 分词器：支持单引号、双引号、$'...' ANSI-C 引号与反斜杠续行。
    static func tokenize(_ input: String) -> Result<[String], CURLParseError> {
        var tokens: [String] = []
        var current = ""
        var inToken = false
        let chars = Array(input)
        var i = 0

        while i < chars.count {
            let c = chars[i]

            if c == "\\" && i + 1 < chars.count {
                let next = chars[i + 1]
                if next == "\n" {
                    i += 2
                    continue
                }
                if next == "\r" && i + 2 < chars.count && chars[i + 2] == "\n" {
                    i += 3
                    continue
                }
                current.append(next)
                inToken = true
                i += 2
                continue
            }

            if c.isWhitespace {
                if inToken {
                    tokens.append(current)
                    current = ""
                    inToken = false
                }
                i += 1
                continue
            }

            // ANSI-C $'...' 引号
            if c == "$", i + 1 < chars.count, chars[i + 1] == "'" {
                inToken = true
                i += 2
                var closed = false
                while i < chars.count {
                    let ch = chars[i]
                    if ch == "'" {
                        closed = true
                        i += 1
                        break
                    }
                    if ch == "\\", i + 1 < chars.count {
                        let esc = chars[i + 1]
                        switch esc {
                        case "n": current.append("\n"); i += 2
                        case "r": current.append("\r"); i += 2
                        case "t": current.append("\t"); i += 2
                        case "\\": current.append("\\"); i += 2
                        case "'": current.append("'"); i += 2
                        case "\"": current.append("\""); i += 2
                        default: current.append(esc); i += 2
                        }
                    } else {
                        current.append(ch)
                        i += 1
                    }
                }
                if !closed { return .failure(.unclosedQuote) }
                continue
            }

            if c == "'" {
                inToken = true
                i += 1
                var closed = false
                while i < chars.count {
                    if chars[i] == "'" {
                        closed = true
                        i += 1
                        break
                    }
                    current.append(chars[i])
                    i += 1
                }
                if !closed { return .failure(.unclosedQuote) }
                continue
            }

            if c == "\"" {
                inToken = true
                i += 1
                var closed = false
                while i < chars.count {
                    let ch = chars[i]
                    if ch == "\"" {
                        closed = true
                        i += 1
                        break
                    }
                    if ch == "\\", i + 1 < chars.count {
                        let esc = chars[i + 1]
                        if esc == "\n" {
                            i += 2
                            continue
                        }
                        if esc == "\"" || esc == "\\" || esc == "$" || esc == "`" {
                            current.append(esc)
                            i += 2
                            continue
                        }
                    }
                    current.append(ch)
                    i += 1
                }
                if !closed { return .failure(.unclosedQuote) }
                continue
            }

            current.append(c)
            inToken = true
            i += 1
        }

        if inToken {
            tokens.append(current)
        }
        return .success(tokens)
    }
}
