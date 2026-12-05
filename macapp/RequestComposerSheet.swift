import SwiftUI
import AppKit

/// 一键重放 / 编辑重发请求的初始载荷。
struct ReplayRequestDraft: Identifiable, Sendable {
    let id = UUID()
    var method: String
    var url: String
    var headersText: String
    var bodyText: String
    /// 为 true 时打开弹窗即自动发送一次（一键重放）。
    var autoSend: Bool = false

    init(method: String, url: String, headers: [HeaderField], body: String?, autoSend: Bool = false) {
        let skip: Set<String> = [
            "host", "content-length", "transfer-encoding", "connection",
            "keep-alive", "proxy-connection", "accept-encoding",
        ]
        self.method = method.isEmpty ? "GET" : method.uppercased()
        self.url = url
        self.headersText = headers
            .filter { !skip.contains($0.name.lowercased()) }
            .map { "\($0.name): \($0.value)" }
            .joined(separator: "\n")
        self.bodyText = body ?? ""
        self.autoSend = autoSend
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
                    let curl = HTTPBodyDecoder.buildCURL(
                        method: method,
                        url: urlText.trimmingCharacters(in: .whitespacesAndNewlines),
                        headers: parsedHeaderPairs(),
                        body: bodyText.isEmpty ? nil : Data(bodyText.utf8)
                    )
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(curl, forType: .string)
                    copyNotice = "已复制 cURL"
                }
                Button("关闭") { dismiss() }
                    .keyboardShortcut(.cancelAction)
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
                        Text("请求正文")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(.secondary)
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
        for h in headers {
            req.addValue(h.value, forHTTPHeaderField: h.name)
        }
        if !bodyText.isEmpty && method != "GET" && method != "HEAD" {
            req.httpBody = Data(bodyText.utf8)
        }

        let start = Date()
        let config = URLSessionConfiguration.ephemeral
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let session = URLSession(configuration: config)

        Task.detached(priority: .userInitiated) {
            do {
                let (data, resp) = try await session.data(for: req)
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
                // URLSession 已自动解压，但若服务器返回未解压内容或 JSON/Form/Image，统一交 HTTPBodyDecoder 格式化
                let formatted = HTTPBodyDecoder.format(data, contentType: ct)
                let snap = DecodedHTTPBodySnapshot(
                    formatted: formatted,
                    originalSize: data.count,
                    truncated: false,
                    contentType: ct,
                    contentEncoding: nil
                )
                await MainActor.run {
                    sending = false
                    responseStatus = status
                    responseDurationMs = elapsed
                    responseHeaders = respHeaders
                    responseBody = snap
                }
            } catch {
                let elapsed = Int((Date().timeIntervalSince(start) * 1000).rounded())
                await MainActor.run {
                    sending = false
                    responseDurationMs = elapsed
                    errorMessage = "请求失败：\(error.localizedDescription)"
                }
            }
            session.finishTasksAndInvalidate()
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
