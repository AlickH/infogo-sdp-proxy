import AppKit
import FlameShared
import Combine
import Foundation
import Darwin

/// 菜单栏常驻进程协调器：通过 App Group 内的文件锁保证全机最多只有一个 `--menubar` 进程。
enum MenuBarProcessLauncher {
    private static var lockURL: URL? {
        SharedStore.dataDirectory?.appendingPathComponent("menubar.lock")
    }

    static func acquireLock() -> Int32? {
        guard let path = lockURL?.path else { return nil }
        let fd = open(path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return nil }
        if flock(fd, LOCK_EX | LOCK_NB) == 0 {
            return fd
        }
        close(fd)
        return nil
    }

    static func isRunning() -> Bool {
        guard let path = lockURL?.path else { return false }
        let fd = open(path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return false }
        let locked = (flock(fd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK)
        if !locked {
            flock(fd, LOCK_UN)
        }
        close(fd)
        return locked
    }

    /// 用 posix_spawn 拉起自身并显式传 `--menubar`。
    ///
    /// 不能用 `NSWorkspace.openApplication`：App 已运行时它会丢掉
    /// `configuration.arguments`，子进程收不到 `--menubar` 就按普通启动进
    /// SwiftUI 主窗口，而它启动时又调一次 ensureRunning，会无限开窗。
    @MainActor
    static func ensureRunning() {
        guard !isRunning(), let executable = Bundle.main.executableURL else { return }

        var argv: [UnsafeMutablePointer<CChar>?] = [
            strdup("FlameNU"),
            strdup("--menubar"),
            nil,
        ]
        var envp: [UnsafeMutablePointer<CChar>?] = ProcessInfo.processInfo.environment
            .map { strdup("\($0.key)=\($0.value)") }
        envp.append(nil)
        defer {
            for arg in argv where arg != nil { free(arg) }
            for item in envp where item != nil { free(item) }
        }

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)

        var pid: pid_t = 0
        let status = posix_spawn(&pid, executable.path, &actions, nil, &argv, &envp)
        if status != 0 {
            NSLog("[Flame] 菜单栏进程启动失败: errno \(status)")
        }
    }
}

/// 纯 AppKit 菜单栏常驻进程（`Flame --menubar`）。
///
/// 不触碰 SwiftUI、Metal、Swift Charts、WebKit 或 Liquid Glass，
/// 关闭主窗口后主 UI 进程直接退出 100% 释放内存，只留本进程常驻菜单栏。
@MainActor
enum MenuBarAgentApp {
    static let quitUINotification = "com.alick.flame.quitUI"
    private static var strongDelegate: MenuBarAgentDelegate?

    static func run() {
        guard let lockFD = MenuBarProcessLauncher.acquireLock() else {
            exit(0)
        }
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let delegate = MenuBarAgentDelegate(lockFD: lockFD)
        strongDelegate = delegate
        app.delegate = delegate
        app.run()
    }
}

@MainActor
private final class MenuBarAgentDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let lockFD: Int32
    private var statusItem: NSStatusItem?
    private let menu = NSMenu()
    private var cancellables = Set<AnyCancellable>()

    init(lockFD: Int32) {
        self.lockFD = lockFD
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        menu.delegate = self
        item.menu = menu
        statusItem = item
        updateIcon(connected: MergedVPN.shared.connectedDate != nil)

        MergedVPN.shared.$connectedDate
            .receive(on: RunLoop.main)
            .sink { [weak self] date in
                self?.updateIcon(connected: date != nil)
            }
            .store(in: &cancellables)

        MergedVPN.shared.restore(allowAutoStart: false)
        PolicySwitchNotifier.shared.start()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openMainWindow()
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        flock(lockFD, LOCK_UN)
        close(lockFD)
    }

    private func updateIcon(connected: Bool) {
        guard let button = statusItem?.button else { return }
        let symbol = connected ? "flame.fill" : "flame"
        let img = NSImage(systemSymbolName: symbol, accessibilityDescription: "Flame")
        img?.isTemplate = true
        button.image = img
    }

    // MARK: - NSMenuDelegate

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let vpn = MergedVPN.shared
        vpn.syncRoutingFromTunnel()

        let vpnTitle = vpn.on ? "断开 VPN（\(vpn.statusText)）" : "连接 VPN"
        let toggleItem = NSMenuItem(title: vpnTitle, action: #selector(toggleVPN), keyEquivalent: "")
        toggleItem.target = self
        menu.addItem(toggleItem)

        menu.addItem(.separator())

        let modeHeader = NSMenuItem(title: "出站模式", action: nil, keyEquivalent: "")
        modeHeader.isEnabled = false
        menu.addItem(modeHeader)

        for mode in RoutingMode.allCases {
            let item = NSMenuItem(title: mode.menuTitle, action: #selector(selectRoutingMode(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = mode.rawValue
            item.state = (vpn.routingMode == mode) ? .on : .off
            menu.addItem(item)
        }

        if vpn.routingMode == .global {
            let info = Self.loadGlobalProxyInfo()
            if !info.choices.isEmpty {
                let explicit = vpn.globalProxy.trimmingCharacters(in: .whitespaces)
                let matchedExplicit = info.choices.first { $0.caseInsensitiveCompare(explicit) == .orderedSame }
                let currentTarget = matchedExplicit ?? info.defaultTarget ?? "无"

                let sub = NSMenu()
                let autoTitle = "自动（\(info.defaultTarget ?? "无")）"
                let autoItem = NSMenuItem(title: autoTitle, action: #selector(selectGlobalProxy(_:)), keyEquivalent: "")
                autoItem.target = self
                autoItem.representedObject = ""
                autoItem.state = explicit.isEmpty ? .on : .off
                sub.addItem(autoItem)
                sub.addItem(.separator())

                for name in info.choices {
                    let choiceItem = NSMenuItem(title: name, action: #selector(selectGlobalProxy(_:)), keyEquivalent: "")
                    choiceItem.target = self
                    choiceItem.representedObject = name
                    choiceItem.state = (!explicit.isEmpty && explicit.caseInsensitiveCompare(name) == .orderedSame) ? .on : .off
                    sub.addItem(choiceItem)
                }

                let parent = NSMenuItem(title: "全局出口：\(currentTarget)", action: nil, keyEquivalent: "")
                parent.submenu = sub
                menu.addItem(parent)
            }
        }

        menu.addItem(.separator())

        let openItem = NSMenuItem(title: "打开主窗口…", action: #selector(openMainWindow), keyEquivalent: "o")
        openItem.target = self
        menu.addItem(openItem)

        menu.addItem(.separator())

        let quitKeep = NSMenuItem(title: "退出并保持 VPN 连接", action: #selector(quitKeepVPN), keyEquivalent: "q")
        quitKeep.target = self
        menu.addItem(quitKeep)

        let quitDisconnect = NSMenuItem(title: "退出并断开 VPN 连接", action: #selector(quitAndDisconnect), keyEquivalent: "")
        quitDisconnect.target = self
        menu.addItem(quitDisconnect)
    }

    // MARK: - Actions

    @objc private func toggleVPN() {
        let vpn = MergedVPN.shared
        vpn.setWanted(!vpn.on)
    }

    @objc private func selectRoutingMode(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String else { return }
        MergedVPN.shared.setRoutingMode(RoutingMode.parse(raw))
    }

    @objc private func selectGlobalProxy(_ sender: NSMenuItem) {
        guard let target = sender.representedObject as? String else { return }
        MergedVPN.shared.setGlobalProxy(target)
    }

    @objc private func openMainWindow() {
        let myPID = ProcessInfo.processInfo.processIdentifier
        if let bid = Bundle.main.bundleIdentifier {
            let siblings = NSRunningApplication.runningApplications(withBundleIdentifier: bid)
            if let uiApp = siblings.first(where: { $0.processIdentifier != myPID && $0.activationPolicy == .regular }) {
                uiApp.activate(options: [.activateAllWindows])
                return
            }
        }
        let config = NSWorkspace.OpenConfiguration()
        config.createsNewApplicationInstance = true
        config.activates = true
        config.arguments = ["--ui"]
        NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: config) { _, _ in }
    }

    private func terminateSiblingUIProcesses() {
        // App Sandbox 下跨进程调用 NSRunningApplication.terminate() 会被拦截，
        // 通过 App Group 同组可用的 Darwin 通知让主界面进程自行 NSApp.terminate(nil)。
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(MenuBarAgentApp.quitUINotification as CFString),
            nil,
            nil,
            true
        )
        let myPID = ProcessInfo.processInfo.processIdentifier
        guard let bid = Bundle.main.bundleIdentifier else { return }
        for app in NSRunningApplication.runningApplications(withBundleIdentifier: bid)
        where app.processIdentifier != myPID {
            _ = app.terminate()
        }
    }

    @objc private func quitAndDisconnect() {
        terminateSiblingUIProcesses()
        MergedVPN.shared.setWanted(false)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
            NSApp.terminate(nil)
        }
    }

    @objc private func quitKeepVPN() {
        terminateSiblingUIProcesses()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            NSApp.terminate(nil)
        }
    }

    /// 仅在用户处于全局模式并点击菜单栏时按需解析一次配置，用完即释放，不常驻内存。
    private static func loadGlobalProxyInfo() -> (choices: [String], defaultTarget: String?) {
        guard let url = SharedStore.dataDirectory?.appendingPathComponent("profile.yaml"),
              let text = try? String(contentsOf: url, encoding: .utf8) else {
            return ([], nil)
        }
        let raw = ProfileCodec.parse(text)
        let effective = raw.expanded { _, providerURL in ProxyProviderLoader.cached(url: providerURL) }
        var seen = Set<String>()
        var out: [String] = []
        for name in effective.proxyGroups.map(\.name) + effective.proxies.map(\.name) {
            if seen.insert(name).inserted { out.append(name) }
        }
        return (out, effective.defaultGlobalProxyTarget)
    }
}
