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

    private nonisolated static let maxResponseBytes = 4 * 1024 * 1024
    private static let methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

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
                Button(sending ? "发送中…" : "发送请求") { sendRequest() }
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
                        Picker("方法", selection: $method) {
                            ForEach(Self.methods, id: \.self) { m in
                                Text(m).tag(m)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 96)

                        TextField("https://example.com/api", text: $urlText)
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
                            Text("请求正文")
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
                            if let errorMessage {
                                Text(errorMessage)
                                    .font(.system(size: 11))
                                    .foregroundStyle(.red)
                                    .textSelection(.enabled)
                            }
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

    private func sendRequest() {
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
