import SwiftUI
import AppKit

@main
struct FlameHelperApp: App {
    var body: some Scene {
        Window("Flame Helper", id: "main") {
            HelperMainView()
                .frame(width: 420)
        }
        .windowResizability(.contentSize)
    }
}

@MainActor
final class HelperServiceManager: ObservableObject {
    static let shared = HelperServiceManager()

    let label = "com.alick.flame.helper"
    let destDir = "/Library/Application Support/Flame"
    let destBinary = "/Library/Application Support/Flame/FlameHelper"
    let plistPath = "/Library/LaunchDaemons/com.alick.flame.helper.plist"
    private let endpoint = URL(string: "http://127.0.0.1:19517/mapping")!

    @Published private(set) var isInstalled = false
    @Published private(set) var isRunning = false
    @Published private(set) var portCount = 0
    @Published private(set) var appCount = 0
    @Published private(set) var busy = false
    @Published var notice: String?
    @Published var errorMessage: String?

    private var timer: Timer?
    private let session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 1.5
        cfg.timeoutIntervalForResource = 2.0
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return URLSession(configuration: cfg)
    }()

    private struct MappingResponse: Decodable {
        struct Entry: Decodable {
            let name: String
        }
        let ports: [String: Entry]
    }

    func startMonitoring() {
        refresh()
        guard timer == nil else { return }
        let t = Timer(timeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refresh()
            }
        }
        RunLoop.main.add(t, forMode: .default)
        timer = t
    }

    func stopMonitoring() {
        timer?.invalidate()
        timer = nil
    }

    func refresh() {
        let fm = FileManager.default
        isInstalled = fm.fileExists(atPath: plistPath) && fm.fileExists(atPath: destBinary)
        let req = URLRequest(url: endpoint)
        session.dataTask(with: req) { [weak self] data, resp, _ in
            let ok = (resp as? HTTPURLResponse)?.statusCode == 200
            var ports = 0
            var apps = 0
            if ok, let data, let decoded = try? JSONDecoder().decode(MappingResponse.self, from: data) {
                ports = decoded.ports.count
                let names = Set(decoded.ports.values.map(\.name).filter { !$0.isEmpty })
                apps = names.count
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isRunning = ok
                self.portCount = ports
                self.appCount = apps
            }
        }.resume()
    }

    func install() {
        guard !busy else { return }
        guard let srcPath = Bundle.main.resourceURL?.appendingPathComponent("FlameHelper").path,
              FileManager.default.isExecutableFile(atPath: srcPath) else {
            errorMessage = "未在应用包内找到 FlameHelper 守护进程二进制"
            return
        }

        busy = true
        notice = nil
        errorMessage = nil

        let qSrc = shellQuote(srcPath)
        let qDestDir = shellQuote(destDir)
        let qDest = shellQuote(destBinary)
        let qPlist = shellQuote(plistPath)
        let qLabel = shellQuote("system/\(label)")

        let plistContent = """
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>Label</key><string>\(label)</string>
\t<key>ProgramArguments</key><array><string>\(destBinary)</string></array>
\t<key>RunAtLoad</key><true/>
\t<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
\t<key>ProcessType</key><string>Background</string>
\t<key>LowPriorityIO</key><true/>
</dict>
</plist>
"""
        let qPlistContent = shellQuote(plistContent)
        let script = [
            "mkdir -p \(qDestDir) /Library/LaunchDaemons",
            "install -o root -g wheel -m 755 \(qSrc) \(qDest)",
            "printf '%s\\n' \(qPlistContent) > \(qPlist)",
            "chown root:wheel \(qPlist)",
            "chmod 644 \(qPlist)",
            "launchctl bootout \(qLabel) 2>/dev/null || true",
            "launchctl bootstrap system \(qPlist)",
        ].joined(separator: " && ")

        runElevated(script: script, prompt: "Flame 进程归属助手需要管理员权限以安装并启动后台服务。") { [weak self] result in
            guard let self else { return }
            self.busy = false
            switch result {
            case .success:
                self.notice = "已安装并启动，Flame 请求页将自动显示「应用程序」列"
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                    self.refresh()
                }
            case .canceled:
                self.notice = "已取消授权"
            case .failure(let msg):
                self.errorMessage = msg
            }
        }
    }

    func uninstall() {
        guard !busy else { return }
        busy = true
        notice = nil
        errorMessage = nil

        let qDest = shellQuote(destBinary)
        let qPlist = shellQuote(plistPath)
        let qLabel = shellQuote("system/\(label)")
        let script = "launchctl bootout \(qLabel) 2>/dev/null || true; rm -f \(qPlist) \(qDest)"

        runElevated(script: script, prompt: "Flame 进程归属助手需要管理员权限以停止并卸载后台服务。") { [weak self] result in
            guard let self else { return }
            self.busy = false
            switch result {
            case .success:
                self.notice = "已停止并卸载后台服务"
                self.refresh()
            case .canceled:
                self.notice = "已取消授权"
            case .failure(let msg):
                self.errorMessage = msg
            }
        }
    }

    private enum ElevatedResult {
        case success
        case canceled
        case failure(String)
    }

    private func runElevated(
        script: String,
        prompt: String,
        completion: @escaping @MainActor (ElevatedResult) -> Void
    ) {
        let escapedScript = appleScriptStringEscape(script)
        let escapedPrompt = appleScriptStringEscape(prompt)
        let appleScript = "do shell script \"\(escapedScript)\" with administrator privileges with prompt \"\(escapedPrompt)\""

        Task.detached(priority: .userInitiated) {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-e", appleScript]
            let errPipe = Pipe()
            proc.standardError = errPipe
            proc.standardOutput = Pipe()

            do {
                try proc.run()
                proc.waitUntilExit()
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                let errText = String(data: errData, encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let outcome: ElevatedResult
                if proc.terminationStatus == 0 {
                    outcome = .success
                } else if errText.contains("-128") || errText.localizedCaseInsensitiveContains("User canceled") {
                    outcome = .canceled
                } else {
                    outcome = .failure(errText.isEmpty ? "授权执行失败（退出码 \(proc.terminationStatus)）" : errText)
                }
                await MainActor.run { completion(outcome) }
            } catch {
                let msg = error.localizedDescription
                await MainActor.run { completion(.failure(msg)) }
            }
        }
    }

    private func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\"'\"'") + "'"
    }

    private func appleScriptStringEscape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }
}

private struct HelperMainView: View {
    @ObservedObject private var mgr = HelperServiceManager.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            statusCard
            if let err = mgr.errorMessage {
                banner(err, isError: true)
            } else if let notice = mgr.notice {
                banner(notice, isError: false)
            }
            footerBar
        }
        .padding(18)
        .onAppear { mgr.startMonitoring() }
        .onDisappear { mgr.stopMonitoring() }
    }

    private var header: some View {
        HStack(spacing: 12) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .frame(width: 44, height: 44)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text("Flame 进程归属助手")
                        .font(.system(size: 14, weight: .semibold))
                    statusPill
                }
                Text("独立外挂组件 · 为沙箱版 Flame 提供全机进程归属")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
    }

    private var statusPill: some View {
        let (title, color): (String, Color) = {
            if mgr.isRunning { return ("运行中", .green) }
            if mgr.isInstalled { return ("未运行", .orange) }
            return ("未安装", .secondary)
        }()
        return HStack(spacing: 4) {
            Circle().fill(color).frame(width: 6, height: 6)
            Text(title)
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(color == .secondary ? .secondary : color)
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 2)
        .background(color.opacity(0.14), in: Capsule())
    }

    private var statusCard: some View {
        VStack(spacing: 0) {
            infoRow("服务标识", "\(mgr.label) (root LaunchDaemon)")
            Divider().padding(.leading, 12).opacity(0.45)
            infoRow("本机接口", "127.0.0.1:19517")
            Divider().padding(.leading, 12).opacity(0.45)
            infoRow(
                "实时识别",
                mgr.isRunning
                    ? "\(mgr.portCount) 个活跃端口 · \(mgr.appCount) 个应用"
                    : "安装并启用后，Flame 请求页将自动显示「应用程序」列"
            )
        }
        .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(Color.primary.opacity(0.09), lineWidth: 0.5)
        )
    }

    private func infoRow(_ title: String, _ value: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text(title)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .frame(width: 64, alignment: .leading)
            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private func banner(_ text: String, isError: Bool) -> some View {
        HStack(spacing: 6) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .font(.system(size: 11))
            Text(text)
                .font(.system(size: 11))
                .fixedSize(horizontal: false, vertical: true)
        }
        .foregroundStyle(isError ? .red : .green)
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background((isError ? Color.red : Color.green).opacity(0.09), in: RoundedRectangle(cornerRadius: 6))
    }

    private var footerBar: some View {
        HStack(spacing: 8) {
            Button {
                mgr.refresh()
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .disabled(mgr.busy)
            .help("刷新状态")

            Spacer()

            if mgr.isInstalled {
                Button("卸载服务", role: .destructive) {
                    mgr.uninstall()
                }
                .disabled(mgr.busy)

                Button("更新并重启") {
                    mgr.install()
                }
                .buttonStyle(.borderedProminent)
                .disabled(mgr.busy)
            } else {
                Button("安装并启用") {
                    mgr.install()
                }
                .buttonStyle(.borderedProminent)
                .disabled(mgr.busy)
            }
        }
    }
}
