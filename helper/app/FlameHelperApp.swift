import SwiftUI
import AppKit
import Security
import Darwin

@main
struct FlameHelperApp: App {
    var body: some Scene {
        Window("Flame Helper", id: "main") {
            HelperMainView()
                .frame(width: 460)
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
    @Published private(set) var daemonVersion = 0
    @Published private(set) var portCount = 0
    @Published private(set) var appCount = 0
    @Published private(set) var gatewayRunning = false
    @Published private(set) var gatewayInterface = ""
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
    }

    private struct GatewayResponse: Decodable {
        let interfaceName: String?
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

    private final class RefreshBox: @unchecked Sendable {
        private let lock = NSLock()
        var ok = false
        var version = 0
        var ports = 0
        var apps = 0
        var gwRunning = false
        var gwIface = ""
        var lanIP = ""
        var dnsActive = false
        var degraded = false
        var dhcpRunning = false
        var leaseCount = 0
        var deviceCount = 0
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
        isInstalled = fm.fileExists(atPath: plistPath) && fm.fileExists(atPath: destBinary)
        let box = RefreshBox()
        let group = DispatchGroup()

        group.enter()
        session.dataTask(with: makeCloseRequest(mappingURL)) { data, resp, _ in
            let ok = (resp as? HTTPURLResponse)?.statusCode == 200
            var ports = 0
            var apps = 0
            if ok, let data, let decoded = try? JSONDecoder().decode(MappingResponse.self, from: data) {
                ports = decoded.ports.count
                apps = Set(decoded.ports.values.map(\.name).filter { !$0.isEmpty }).count
            }
            box.update {
                if ok { $0.ok = true }
                $0.ports = ports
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
                    $0.version = decoded.version ?? 0
                    $0.gwRunning = decoded.gatewayRunning ?? false
                    $0.dhcpRunning = decoded.dhcpRunning ?? false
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
                    $0.gwIface = decoded.interfaceName ?? ""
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
            self.isRunning = box.ok
            self.daemonVersion = box.version
            self.portCount = box.ports
            self.appCount = box.apps
            self.gatewayRunning = box.gwRunning
            self.gatewayInterface = box.gwIface
            self.lanIP = box.lanIP
            self.dnsActive = box.dnsActive
            self.degradedToDirect = box.degraded
            self.dhcpRunning = box.dhcpRunning
            self.leaseCount = box.leaseCount
            self.deviceCount = box.deviceCount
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
\t<key>RunAtLoad</key><true/>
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
        ].joined(separator: " && ")

        runElevated(script: script, prompt: "Flame 增强助手需要管理员权限以安装并启动后台服务。") { [weak self] result in
            guard let self else { return }
            self.busy = false
            switch result {
            case .success:
                self.notice = "已安装并启动，Flame 将自动启用「应用程序」归属与「网关」功能"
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

        runElevated(script: script, prompt: "Flame 增强助手需要管理员权限以停止并卸载后台服务。") { [weak self] result in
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

private struct HelperMainView: View {
    @ObservedObject private var mgr = HelperServiceManager.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            capabilitiesCard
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
                    Text("Flame 增强助手")
                        .font(.system(size: 14, weight: .semibold))
                    statusPill
                }
                Text("独立外挂组件 · 为沙箱版 Flame 提供进程归属、局域网网关与 DHCP 服务")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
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

    private var capabilitiesCard: some View {
        VStack(spacing: 0) {
            capabilityRow(
                icon: "app.badge.checkmark",
                title: "全机进程归属",
                detail: mgr.isRunning
                    ? "\(mgr.portCount) 个活跃端口 · \(mgr.appCount) 个应用"
                    : "启用后在 Flame 请求页自动显示来源应用",
                active: mgr.isRunning
            )
            Divider().padding(.leading, 36).opacity(0.45)
            capabilityRow(
                icon: "network",
                title: "局域网网关（旁路由）",
                detail: {
                    if !mgr.isRunning {
                        return "支持三层透明转发、pf NAT 与防断网降级"
                    }
                    if mgr.gatewayRunning {
                        let ifaceText = mgr.gatewayInterface.isEmpty ? "" : " (\(mgr.gatewayInterface))"
                        let dnsText = mgr.dnsActive
                            ? (mgr.degradedToDirect ? " · DNS 已降级直连" : " · DNS :53")
                            : ""
                        return "\(mgr.lanIP)\(ifaceText)\(dnsText)"
                    }
                    return "待机 · 在 Flame 侧边栏「网关」页管理"
                }(),
                active: mgr.gatewayRunning
            )
            Divider().padding(.leading, 36).opacity(0.45)
            capabilityRow(
                icon: "wifi.router",
                title: "DHCP 与设备发现",
                detail: {
                    if !mgr.isRunning {
                        return "支持白名单接管、Bonjour/OUI 型号识别"
                    }
                    if mgr.dhcpRunning {
                        return "\(mgr.leaseCount) 个租约 · 已发现 \(mgr.deviceCount) 台设备"
                    }
                    if mgr.deviceCount > 0 {
                        return "待机 · 已发现 \(mgr.deviceCount) 台局域网设备"
                    }
                    return "待机 · 支持白名单接管与多源型号识别"
                }(),
                active: mgr.dhcpRunning
            )
        }
        .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(Color.primary.opacity(0.09), lineWidth: 0.5)
        )
    }

    private func capabilityRow(icon: String, title: String, detail: String, active: Bool) -> some View {
        HStack(spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(active ? Color.accentColor : Color.secondary)
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 11.5, weight: .medium))
                Text(detail)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            Spacer(minLength: 4)
            if active {
                Text("运行中")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundStyle(.green)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.green.opacity(0.14), in: Capsule())
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private var statusCard: some View {
        VStack(spacing: 0) {
            infoRow("服务标识", "\(mgr.label) (root LaunchDaemon)")
            Divider().padding(.leading, 12).opacity(0.45)
            infoRow("通信接口", "HTTP 127.0.0.1:19517 · Mach XPC")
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
