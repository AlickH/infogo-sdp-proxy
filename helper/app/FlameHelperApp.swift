import SwiftUI
import AppKit
import Security
import CryptoKit
import Darwin

@main
struct FlameHelperApp: App {
    var body: some Scene {
        Window("Flame 增强助手", id: "main") {
            HelperMainView()
                .frame(width: 440)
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
    private let mappingURL = URL(string: "http://127.0.0.1:19517/mapping")!
    private let statusURL = URL(string: "http://127.0.0.1:19517/status")!
    private let gatewayURL = URL(string: "http://127.0.0.1:19517/gateway/status")!
    private let leasesURL = URL(string: "http://127.0.0.1:19517/dhcp/leases")!

    @Published private(set) var isInstalled = false
    @Published private(set) var isRunning = false
    @Published private(set) var needsUpdate = false
    @Published private(set) var appCount = 0
    @Published private(set) var gatewayRunning = false
    @Published private(set) var lanIP = ""
    @Published private(set) var dnsActive = false
    @Published private(set) var degradedToDirect = false
    @Published private(set) var dhcpRunning = false
    @Published private(set) var leaseCount = 0
    @Published private(set) var deviceCount = 0
    @Published private(set) var busy = false
    @Published var notice: String?
    @Published var errorMessage: String?

    private var timer: Timer?
    private var noticeDismissWork: DispatchWorkItem?

    private func showNotice(_ text: String, duration: TimeInterval = 4.0) {
        noticeDismissWork?.cancel()
        notice = text
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.notice == text else { return }
            self.notice = nil
        }
        noticeDismissWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + duration, execute: work)
    }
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

    private struct StatusResponse: Decodable {
        let version: Int?
        let gatewayRunning: Bool?
        let dhcpRunning: Bool?
        let binaryHash: String?
    }

    private struct GatewayResponse: Decodable {
        let lanIP: String?
        let gatewayActive: Bool?
        let dnsActive: Bool?
        let degradedToDirect: Bool?
    }

    private struct LeasesResponse: Decodable {
        struct Item: Decodable { let mac: String }
        let running: Bool?
        let leases: [Item]?
        let discoveredDevices: [Item]?
    }

    private lazy var bundledBinaryHash: String? = {
        guard let url = Bundle.main.resourceURL?.appendingPathComponent("FlameHelper") else { return nil }
        return Self.sha256Hex(of: url)
    }()

    private static func sha256Hex(of url: URL) -> String? {
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return nil }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private final class RefreshBox: @unchecked Sendable {
        private let lock = NSLock()
        var ok = false
        var apps = 0
        var gwRunning = false
        var lanIP = ""
        var dnsActive = false
        var degraded = false
        var dhcpRunning = false
        var leaseCount = 0
        var deviceCount = 0
        var runningHash: String?
        func update(_ body: (RefreshBox) -> Void) {
            lock.lock()
            body(self)
            lock.unlock()
        }
    }

    private func makeCloseRequest(_ url: URL) -> URLRequest {
        var req = URLRequest(url: url)
        req.setValue("close", forHTTPHeaderField: "Connection")
        return req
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
        let installed = fm.fileExists(atPath: plistPath) && fm.fileExists(atPath: destBinary)
        if isInstalled != installed {
            isInstalled = installed
        }
        let expectedHash = bundledBinaryHash
        let installedHash = installed ? Self.sha256Hex(of: URL(fileURLWithPath: destBinary)) : nil
        let box = RefreshBox()
        let group = DispatchGroup()

        group.enter()
        session.dataTask(with: makeCloseRequest(mappingURL)) { data, resp, _ in
            let ok = (resp as? HTTPURLResponse)?.statusCode == 200
            var apps = 0
            if ok, let data, let decoded = try? JSONDecoder().decode(MappingResponse.self, from: data) {
                apps = Set(decoded.ports.values.map(\.name).filter { !$0.isEmpty }).count
            }
            box.update {
                if ok { $0.ok = true }
                $0.apps = apps
            }
            group.leave()
        }.resume()

        group.enter()
        session.dataTask(with: makeCloseRequest(statusURL)) { data, resp, _ in
            if (resp as? HTTPURLResponse)?.statusCode == 200,
               let data,
               let decoded = try? JSONDecoder().decode(StatusResponse.self, from: data) {
                box.update {
                    $0.ok = true
                    $0.gwRunning = decoded.gatewayRunning ?? false
                    $0.dhcpRunning = decoded.dhcpRunning ?? false
                    $0.runningHash = decoded.binaryHash
                }
            }
            group.leave()
        }.resume()

        group.enter()
        session.dataTask(with: makeCloseRequest(gatewayURL)) { data, resp, _ in
            if (resp as? HTTPURLResponse)?.statusCode == 200,
               let data,
               let decoded = try? JSONDecoder().decode(GatewayResponse.self, from: data) {
                box.update {
                    $0.gwRunning = decoded.gatewayActive ?? $0.gwRunning
                    $0.lanIP = decoded.lanIP ?? ""
                    $0.dnsActive = decoded.dnsActive ?? false
                    $0.degraded = decoded.degradedToDirect ?? false
                }
            }
            group.leave()
        }.resume()

        group.enter()
        session.dataTask(with: makeCloseRequest(leasesURL)) { data, resp, _ in
            if (resp as? HTTPURLResponse)?.statusCode == 200,
               let data,
               let decoded = try? JSONDecoder().decode(LeasesResponse.self, from: data) {
                let leases = decoded.leases ?? []
                let discovered = decoded.discoveredDevices ?? []
                let totalDevices = Set((leases + discovered).map { $0.mac.lowercased() }).count
                box.update {
                    $0.dhcpRunning = decoded.running ?? $0.dhcpRunning
                    $0.leaseCount = leases.count
                    $0.deviceCount = totalDevices
                }
            }
            group.leave()
        }.resume()

        group.notify(queue: .main) { [weak self] in
            guard let self else { return }
            let diskMismatch = installed && expectedHash != nil && installedHash != expectedHash
            let runningMismatch = installed && box.ok && expectedHash != nil && box.runningHash != expectedHash
            let updateNeeded = diskMismatch || runningMismatch
            if self.isRunning != box.ok { self.isRunning = box.ok }
            if self.needsUpdate != updateNeeded { self.needsUpdate = updateNeeded }
            if self.appCount != box.apps { self.appCount = box.apps }
            if self.gatewayRunning != box.gwRunning { self.gatewayRunning = box.gwRunning }
            if self.lanIP != box.lanIP { self.lanIP = box.lanIP }
            if self.dnsActive != box.dnsActive { self.dnsActive = box.dnsActive }
            if self.degradedToDirect != box.degraded { self.degradedToDirect = box.degraded }
            if self.dhcpRunning != box.dhcpRunning { self.dhcpRunning = box.dhcpRunning }
            if self.leaseCount != box.leaseCount { self.leaseCount = box.leaseCount }
            if self.deviceCount != box.deviceCount { self.deviceCount = box.deviceCount }
        }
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

        let machServiceName = "KLU8GF65GP.com.alick.flame.helper"
        let plistContent = """
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>Label</key><string>\(label)</string>
\t<key>ProgramArguments</key><array><string>\(destBinary)</string></array>
\t<key>MachServices</key>
\t<dict>
\t\t<key>\(machServiceName)</key><true/>
\t</dict>
\t<key>RunAtLoad</key><false/>
\t<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
\t<key>ProcessType</key><string>Background</string>
\t<key>LowPriorityIO</key><true/>
</dict>
</plist>
"""
        let qPlistContent = shellQuote(plistContent)
        let script = [
            "launchctl bootout \(qLabel) 2>/dev/null || true",
            "i=0; while pgrep -x FlameHelper >/dev/null 2>&1 && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done",
            "mkdir -p \(qDestDir) /Library/LaunchDaemons",
            "install -o root -g wheel -m 755 \(qSrc) \(qDest)",
            "printf '%s\\n' \(qPlistContent) > \(qPlist)",
            "chown root:wheel \(qPlist)",
            "chmod 644 \(qPlist)",
            "launchctl bootstrap system \(qPlist)",
            "launchctl kickstart -k \(qLabel)",
        ].joined(separator: " && ")

        let wasUpdate = isInstalled && needsUpdate
        let wasRestartOnly = isInstalled && !needsUpdate
        let authPrompt = wasUpdate
            ? "Flame 增强助手需要管理员权限以更新并重启后台服务。"
            : (wasRestartOnly ? "Flame 增强助手需要管理员权限以重启后台服务。" : "Flame 增强助手需要管理员权限以安装并启动后台服务。")
        runElevated(script: script, prompt: authPrompt) { [weak self] result in
            guard let self else { return }
            self.busy = false
            switch result {
            case .success:
                self.showNotice(wasUpdate
                    ? "已更新并重启后台服务"
                    : (wasRestartOnly ? "已重启后台服务" : "已安装并启动，Flame 已解锁全部扩展功能"))
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                    self.refresh()
                }
            case .canceled:
                self.showNotice("已取消授权", duration: 3.0)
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

        runElevated(script: script, prompt: "Flame 增强助手需要管理员权限以停止并卸载后台服务。") { [weak self] result in
            guard let self else { return }
            self.busy = false
            switch result {
            case .success:
                self.showNotice("已停止并卸载后台服务")
                self.refresh()
            case .canceled:
                self.showNotice("已取消授权", duration: 3.0)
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
        let iconPath = Self.prepareAuthorizationIconPath()
        Task.detached(priority: .userInitiated) {
            let outcome = Self.executeWithSecurityAuthorization(
                script: script,
                prompt: prompt,
                iconPath: iconPath
            )
            await MainActor.run { completion(outcome) }
        }
    }

    private static func prepareAuthorizationIconPath() -> String? {
        guard let icon = NSApp.applicationIconImage else { return nil }
        let targetSize = NSSize(width: 64, height: 64)
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: 64,
            pixelsHigh: 64,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else { return nil }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        icon.draw(in: NSRect(origin: .zero, size: targetSize), from: .zero, operation: .copy, fraction: 1.0)
        NSGraphicsContext.restoreGraphicsState()
        guard let png = rep.representation(using: .png, properties: [:]) else { return nil }
        let path = "/tmp/com.alick.flame.helper.icon.png"
        try? png.write(to: URL(fileURLWithPath: path), options: .atomic)
        chmod(path, 0o644)
        return path
    }

    private nonisolated static func executeWithSecurityAuthorization(
        script: String,
        prompt: String,
        iconPath: String?
    ) -> ElevatedResult {
        typealias AuthExecFn = @convention(c) (
            AuthorizationRef,
            UnsafePointer<CChar>,
            AuthorizationFlags,
            UnsafePointer<UnsafeMutablePointer<CChar>?>,
            UnsafeMutablePointer<UnsafeMutablePointer<FILE>?>?
        ) -> OSStatus

        guard let secHandle = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY),
              let sym = dlsym(secHandle, "AuthorizationExecuteWithPrivileges") else {
            return .failure("无法加载系统授权执行接口")
        }
        let execPrivileged = unsafeBitCast(sym, to: AuthExecFn.self)

        var authRef: AuthorizationRef?
        let createStatus = AuthorizationCreate(nil, nil, [], &authRef)
        guard createStatus == errAuthorizationSuccess, let authRef else {
            return .failure("创建授权上下文失败（\(createStatus)）")
        }
        defer { AuthorizationFree(authRef, []) }

        let copyStatus: OSStatus = kAuthorizationRightExecute.withCString { rightNamePtr in
            prompt.withCString { promptPtr in
                let iconCString = iconPath.flatMap { strdup($0) }
                defer { if let iconCString { free(iconCString) } }

                var rightItem = AuthorizationItem(
                    name: rightNamePtr,
                    valueLength: 0,
                    value: nil,
                    flags: 0
                )
                return withUnsafeMutablePointer(to: &rightItem) { rightPtr in
                    var rights = AuthorizationRights(count: 1, items: rightPtr)
                    var envItems: [AuthorizationItem] = []

                    let promptDup = strdup(promptPtr)
                    defer { if let promptDup { free(promptDup) } }
                    if let promptDup {
                        envItems.append(
                            AuthorizationItem(
                                name: kAuthorizationEnvironmentPrompt,
                                valueLength: strlen(promptDup),
                                value: promptDup,
                                flags: 0
                            )
                        )
                    }
                    if let iconCString {
                        envItems.append(
                            AuthorizationItem(
                                name: kAuthorizationEnvironmentIcon,
                                valueLength: strlen(iconCString),
                                value: iconCString,
                                flags: 0
                            )
                        )
                    }

                    return envItems.withUnsafeMutableBufferPointer { envBuf in
                        var env = AuthorizationEnvironment(
                            count: UInt32(envBuf.count),
                            items: envBuf.baseAddress
                        )
                        let flags: AuthorizationFlags = [.interactionAllowed, .extendRights, .preAuthorize]
                        return AuthorizationCopyRights(authRef, &rights, &env, flags, nil)
                    }
                }
            }
        }

        if copyStatus == errAuthorizationCanceled {
            return .canceled
        }
        guard copyStatus == errAuthorizationSuccess else {
            return .failure("管理员授权失败（错误码 \(copyStatus)）")
        }

        let arg0 = strdup("-c")
        let arg1 = strdup(script)
        defer {
            if let arg0 { free(arg0) }
            if let arg1 { free(arg1) }
        }
        var args: [UnsafeMutablePointer<CChar>?] = [arg0, arg1, nil]
        var pipeFile: UnsafeMutablePointer<FILE>?

        let execStatus: OSStatus = "/bin/sh".withCString { shellPtr in
            args.withUnsafeMutableBufferPointer { argsBuf in
                execPrivileged(authRef, shellPtr, [], argsBuf.baseAddress!, &pipeFile)
            }
        }

        var output = ""
        if let pipeFile {
            var buf = [CChar](repeating: 0, count: 4096)
            while fgets(&buf, Int32(buf.count), pipeFile) != nil {
                output += String(cString: buf)
            }
            fclose(pipeFile)
        }
        var childStatus: Int32 = 0
        _ = wait(&childStatus)

        if execStatus == errAuthorizationCanceled {
            return .canceled
        }
        guard execStatus == errAuthorizationSuccess else {
            return .failure("提权执行失败（错误码 \(execStatus)）")
        }
        let exitedNormally = (childStatus & 0x7f) == 0
        let exitCode = (childStatus >> 8) & 0xff
        if !exitedNormally || exitCode != 0 {
            let trimmed = output.trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(trimmed.isEmpty ? "安装命令返回错误（退出码 \(exitCode)）" : trimmed)
        }
        return .success
    }

    private func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\"'\"'") + "'"
    }
}

// MARK: - 首页风格卡片组件（与 Flame 首页保持一致）

private enum HelperCardStyle {
    static let cornerRadius: CGFloat = 24
    static let headerLeadingPadding: CGFloat = 14
    static let headerTrailingPadding: CGFloat = 14
    static let headerTopPadding: CGFloat = 14
    static let headerBottomPadding: CGFloat = 10
    static let headerMinHeight: CGFloat = 28
    static let headerContentSpacing: CGFloat = 12
    static let contentHorizontalPadding: CGFloat = 14
    static let contentBottomPadding: CGFloat = 14
}

private struct HelperCardGradient: Equatable {
    let top: Color
    let bottom: Color

    var linearGradient: LinearGradient {
        LinearGradient(colors: [top, bottom], startPoint: .top, endPoint: .bottom)
    }

    static let blue = HelperCardGradient(
        top: Color(red: 0.16, green: 0.63, blue: 1.00),
        bottom: Color(red: 0.04, green: 0.45, blue: 0.96)
    )
    static let green = HelperCardGradient(
        top: Color(red: 0.22, green: 0.80, blue: 0.43),
        bottom: Color(red: 0.13, green: 0.66, blue: 0.33)
    )
    static let teal = HelperCardGradient(
        top: Color(red: 0.08, green: 0.78, blue: 0.72),
        bottom: Color(red: 0.02, green: 0.60, blue: 0.58)
    )
    static let orange = HelperCardGradient(
        top: Color(red: 1.00, green: 0.62, blue: 0.16),
        bottom: Color(red: 0.94, green: 0.44, blue: 0.08)
    )
    static let slate = HelperCardGradient(
        top: Color(red: 0.31, green: 0.37, blue: 0.48),
        bottom: Color(red: 0.20, green: 0.25, blue: 0.35)
    )
}

private struct HelperHeaderIconBadge: View {
    let systemImage: String

    var body: some View {
        Circle()
            .fill(Color.white.opacity(0.22))
            .frame(width: 28, height: 28)
            .overlay {
                Image(systemName: systemImage)
                    .font(.system(size: 14, weight: .bold))
                    .foregroundStyle(.white)
            }
    }
}

private struct HelperStatusChip: View {
    let title: String
    var dotColor: Color? = nil

    var body: some View {
        HStack(spacing: 5) {
            if let dotColor {
                Circle()
                    .fill(dotColor)
                    .frame(width: 6, height: 6)
            }
            Text(title)
                .font(.caption.weight(.semibold))
                .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
        .foregroundStyle(.white)
        .padding(.horizontal, 9)
        .frame(height: 24)
        .background(Color.white.opacity(0.22), in: Capsule())
        .overlay {
            Capsule()
                .stroke(Color.white.opacity(0.28), lineWidth: 0.8)
        }
    }
}

private struct HelperGlassCard<Accessory: View, Content: View>: View {
    let title: String
    let systemImage: String
    let gradient: HelperCardGradient
    @ViewBuilder let accessory: () -> Accessory
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 8) {
                HelperHeaderIconBadge(systemImage: systemImage)
                Text(title)
                    .font(.headline.weight(.bold))
                    .foregroundStyle(.white)
                    .lineLimit(1)
                Spacer(minLength: 4)
                accessory()
                    .layoutPriority(1)
            }
            .frame(maxWidth: .infinity, minHeight: HelperCardStyle.headerMinHeight, alignment: .leading)
            .padding(.leading, HelperCardStyle.headerLeadingPadding)
            .padding(.trailing, HelperCardStyle.headerTrailingPadding)
            .padding(.top, HelperCardStyle.headerTopPadding)
            .padding(.bottom, HelperCardStyle.headerBottomPadding)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            content()
                .padding(.top, HelperCardStyle.headerContentSpacing)
                .padding(.horizontal, HelperCardStyle.contentHorizontalPadding)
                .padding(.bottom, HelperCardStyle.contentBottomPadding)
                .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .foregroundStyle(.white)
        .environment(\.colorScheme, .dark)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .clipShape(RoundedRectangle(cornerRadius: HelperCardStyle.cornerRadius, style: .continuous))
        .background {
            let shape = RoundedRectangle(cornerRadius: HelperCardStyle.cornerRadius, style: .continuous)
            shape
                .fill(gradient.linearGradient.opacity(0.76))
                .glassEffect(.clear, in: shape)
                .allowsHitTesting(false)
        }
    }
}

private extension HelperGlassCard where Accessory == EmptyView {
    init(
        title: String,
        systemImage: String,
        gradient: HelperCardGradient,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.init(
            title: title,
            systemImage: systemImage,
            gradient: gradient,
            accessory: { EmptyView() },
            content: content
        )
    }
}

// MARK: - 主界面

private struct HelperMainView: View {
    @ObservedObject private var mgr = HelperServiceManager.shared

    private static let heroGradient = LinearGradient(
        colors: [
            Color(red: 0.11, green: 0.13, blue: 0.17).opacity(0.90),
            Color(red: 0.02, green: 0.02, blue: 0.03).opacity(0.95),
        ],
        startPoint: .top,
        endPoint: .bottom
    )

    var body: some View {
        VStack(spacing: 12) {
            heroCard

            HStack(alignment: .top, spacing: 12) {
                appRecognitionCard
                lanDevicesCard
            }
            .fixedSize(horizontal: false, vertical: true)

            gatewayCard
        }
        .padding(16)
        .onAppear { mgr.startMonitoring() }
        .onDisappear { mgr.stopMonitoring() }
    }

    private var heroCard: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 8) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .frame(width: 28, height: 28)
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))

                Text("Flame 增强助手")
                    .font(.headline.weight(.bold))
                    .foregroundStyle(.white)
                    .lineLimit(1)

                Spacer(minLength: 4)

                heroStatusChip

                Button {
                    mgr.refresh()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(.white)
                        .frame(width: 24, height: 24)
                        .background(Color.white.opacity(0.22), in: Circle())
                        .overlay {
                            Circle()
                                .stroke(Color.white.opacity(0.28), lineWidth: 0.8)
                        }
                }
                .buttonStyle(.plain)
                .disabled(mgr.busy)
                .help("刷新状态")
            }
            .frame(maxWidth: .infinity, minHeight: HelperCardStyle.headerMinHeight, alignment: .leading)
            .padding(.leading, HelperCardStyle.headerLeadingPadding)
            .padding(.trailing, HelperCardStyle.headerTrailingPadding)
            .padding(.top, HelperCardStyle.headerTopPadding)
            .padding(.bottom, HelperCardStyle.headerBottomPadding)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            VStack(alignment: .leading, spacing: 8) {
                Text(heroSummary)
                    .font(.subheadline)
                    .foregroundStyle(.white.opacity(0.84))
                    .fixedSize(horizontal: false, vertical: true)

                if mgr.needsUpdate && mgr.errorMessage == nil {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.down.circle.fill")
                            .font(.caption)
                            .foregroundStyle(Color(red: 1.0, green: 0.78, blue: 0.28))
                        Text("检测到新版本后台服务，请点击下方「更新」替换并重启生效")
                            .font(.caption)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .foregroundStyle(.white)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        Color.orange.opacity(0.28),
                        in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                    )
                }

                if let err = mgr.errorMessage {
                    feedbackPill(err, isError: true)
                } else if let notice = mgr.notice {
                    feedbackPill(notice, isError: false)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, HelperCardStyle.contentHorizontalPadding)
            .padding(.vertical, 12)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            HStack(alignment: .center, spacing: 8) {
                if mgr.isInstalled {
                    Button {
                        mgr.uninstall()
                    } label: {
                        Text("卸载服务")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Color(red: 1.0, green: 0.64, blue: 0.64))
                            .padding(.horizontal, 12)
                            .frame(height: 28)
                            .background(Color.white.opacity(0.14), in: Capsule())
                            .overlay {
                                Capsule()
                                    .stroke(Color.white.opacity(0.22), lineWidth: 0.8)
                            }
                    }
                    .buttonStyle(.plain)
                    .disabled(mgr.busy)
                } else {
                    Text("安装时需要管理员授权")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.60))
                }

                Spacer(minLength: 8)

                let isUpdateAction = mgr.isInstalled && mgr.needsUpdate
                let actionTitle: String = {
                    if mgr.busy { return "处理中" }
                    if !mgr.isInstalled { return "安装并启用" }
                    return mgr.needsUpdate ? "更新" : "重启"
                }()
                Button {
                    mgr.install()
                } label: {
                    HStack(spacing: 6) {
                        if mgr.busy {
                            ProgressView()
                                .controlSize(.small)
                                .tint(isUpdateAction ? .white : .black)
                        } else if isUpdateAction {
                            Image(systemName: "arrow.down.circle.fill")
                                .font(.system(size: 11, weight: .semibold))
                        }
                        Text(actionTitle)
                            .font(.caption.weight(.semibold))
                    }
                    .foregroundStyle(isUpdateAction ? Color.white : Color.black.opacity(0.88))
                    .padding(.horizontal, 14)
                    .frame(height: 28)
                    .background(
                        isUpdateAction ? Color(red: 0.96, green: 0.52, blue: 0.08) : Color.white,
                        in: Capsule()
                    )
                }
                .buttonStyle(.plain)
                .disabled(mgr.busy)
            }
            .padding(.horizontal, HelperCardStyle.contentHorizontalPadding)
            .padding(.top, 10)
            .padding(.bottom, 12)
        }
        .foregroundStyle(.white)
        .environment(\.colorScheme, .dark)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .clipShape(RoundedRectangle(cornerRadius: HelperCardStyle.cornerRadius, style: .continuous))
        .background {
            let shape = RoundedRectangle(cornerRadius: HelperCardStyle.cornerRadius, style: .continuous)
            shape
                .fill(Self.heroGradient)
                .glassEffect(.clear, in: shape)
                .allowsHitTesting(false)
        }
    }

    private var heroStatusChip: some View {
        let (title, dotColor): (String, Color) = {
            if mgr.needsUpdate { return ("需更新", .orange) }
            if mgr.isRunning { return ("运行中", .green) }
            if mgr.isInstalled { return ("未运行", .orange) }
            return ("未安装", Color.white.opacity(0.55))
        }()
        return HelperStatusChip(title: title, dotColor: dotColor)
    }

    private var heroSummary: String {
        if mgr.isRunning {
            return "服务运行正常，Flame 已解锁全部扩展功能"
        }
        if mgr.isInstalled {
            return "服务已就绪（按需启动），打开 Flame 时会自动拉起"
        }
        return "启用后可解锁应用识别、局域网网关与设备接管"
    }

    private func feedbackPill(_ text: String, isError: Bool) -> some View {
        HStack(spacing: 6) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .font(.caption)
            Text(text)
                .font(.caption)
                .fixedSize(horizontal: false, vertical: true)
        }
        .foregroundStyle(.white)
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            (isError ? Color.red : Color.green).opacity(0.24),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
    }

    private var appRecognitionCard: some View {
        HelperGlassCard(
            title: "应用识别",
            systemImage: "app.badge.checkmark",
            gradient: mgr.isRunning ? .blue : .slate
        ) {
            VStack(alignment: .leading, spacing: 6) {
                if mgr.isRunning {
                    HStack(alignment: .firstTextBaseline, spacing: 4) {
                        Text("\(mgr.appCount)")
                            .font(.system(size: 26, weight: .bold))
                            .monospacedDigit()
                            .foregroundStyle(.white)
                        Text("个应用")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.white.opacity(0.84))
                    }
                    Text("在请求页展示来源应用")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                } else {
                    Text("未启用")
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("启用后自动识别请求来源")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                }
            }
            .frame(maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private var lanDevicesCard: some View {
        let isActive = mgr.isRunning && (mgr.dhcpRunning || mgr.deviceCount > 0)
        return HelperGlassCard(
            title: "局域网设备",
            systemImage: "wifi.router",
            gradient: isActive ? .teal : .slate
        ) {
            VStack(alignment: .leading, spacing: 6) {
                if mgr.isRunning {
                    HStack(alignment: .firstTextBaseline, spacing: 4) {
                        Text("\(mgr.deviceCount)")
                            .font(.system(size: 26, weight: .bold))
                            .monospacedDigit()
                            .foregroundStyle(.white)
                        Text("台设备")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.white.opacity(0.84))
                    }
                    Text(mgr.dhcpRunning ? "已开启接管 · \(mgr.leaseCount) 台在线" : "自动发现局域网设备")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                } else {
                    Text("未启用")
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("自动发现与按设备接管")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                }
            }
            .frame(maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private var gatewayCard: some View {
        let gradient: HelperCardGradient = {
            if mgr.isRunning && mgr.gatewayRunning {
                return mgr.degradedToDirect ? .orange : .green
            }
            return .slate
        }()
        let chipTitle: String = {
            if !mgr.isRunning { return "未启用" }
            if mgr.gatewayRunning { return mgr.degradedToDirect ? "已降级" : "运行中" }
            return "待机"
        }()

        return HelperGlassCard(
            title: "局域网网关",
            systemImage: "network",
            gradient: gradient
        ) {
            HelperStatusChip(title: chipTitle)
        } content: {
            VStack(alignment: .leading, spacing: 6) {
                if mgr.isRunning && mgr.gatewayRunning {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text(mgr.lanIP.isEmpty ? "已开启" : mgr.lanIP)
                            .font(.title2.weight(.semibold))
                            .monospacedDigit()
                            .foregroundStyle(.white)

                        Spacer(minLength: 8)

                        if mgr.dnsActive && !mgr.degradedToDirect {
                            Text("DNS 代理已开启")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.white.opacity(0.22), in: Capsule())
                        }
                    }

                    Text(mgr.degradedToDirect
                         ? "已自动降级为直连，避免局域网断网"
                         : "同局域网设备可将网关设为该地址以共享代理")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.80))
                } else if mgr.isRunning {
                    Text("待机中")
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("在 Flame 侧边栏「网关」页一键开启")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                } else {
                    Text("未启用")
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("让同局域网的其他设备共享 Flame 代理")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                }
            }
        }
    }
}
