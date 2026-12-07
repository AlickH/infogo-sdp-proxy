import AppKit
import FlameShared
import Combine
import Foundation
import Darwin

/// 菜单栏常驻进程与主窗口子进程协调器：
/// - 主进程（由 LaunchServices / Dock / Finder 启动）持有 `menubar.lock`，常驻菜单栏；
/// - SwiftUI 主窗口子进程（由主进程 `posix_spawn` 传 `--ui` 拉起）持有 `ui.lock`，关窗即退出释放内存。
/// 这样 LaunchServices 始终认为 `com.alick.flame` 处于运行态：关掉主窗口后再点 App 图标，
/// 系统直接向常驻主进程派发 `applicationShouldHandleReopen`，不触发 `CoreServicesUIAgent` 冷启杀 NE。
enum MenuBarProcessLauncher {
    private static var lockURL: URL? {
        SharedStore.dataDirectory?.appendingPathComponent("menubar.lock")
    }

    private static var uiLockURL: URL? {
        SharedStore.dataDirectory?.appendingPathComponent("ui.lock")
    }

    private static func acquireFileLock(at url: URL?) -> Int32? {
        guard let path = url?.path else { return nil }
        let fd = open(path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return nil }
        if flock(fd, LOCK_EX | LOCK_NB) == 0 {
            return fd
        }
        close(fd)
        return nil
    }

    private static func isFileLocked(at url: URL?) -> Bool {
        guard let path = url?.path else { return false }
        let fd = open(path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return false }
        let locked = (flock(fd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK)
        if !locked {
            flock(fd, LOCK_UN)
        }
        close(fd)
        return locked
    }

    private static var openUIFlagURL: URL? {
        SharedStore.dataDirectory?.appendingPathComponent("open-ui.flag")
    }

    static func acquireLock() -> Int32? { acquireFileLock(at: lockURL) }

    static func acquireUILock() -> Int32? { acquireFileLock(at: uiLockURL) }
    static func isUIRunning() -> Bool { isFileLocked(at: uiLockURL) }

    /// 一次性消费 `open-ui.flag`（10 秒内有效），用于在不依赖 `NSWorkspace` 传参的前提下，
    /// 让新拉起的第二个实例明确进入 SwiftUI 主窗口，且绝不可能递归开窗。
    static func consumeOpenUIFlag() -> Bool {
        guard let url = openUIFlagURL,
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let mtime = attrs[.modificationDate] as? Date else {
            return false
        }
        try? FileManager.default.removeItem(at: url)
        return Date().timeIntervalSince(mtime) < 10.0
    }

    @MainActor
    private static var uiLaunchInFlight = false

    /// 用 `NSWorkspace.openApplication` + `createsNewApplicationInstance = true` 拉起主窗口子进程。
    ///
    /// 绝不使用 `posix_spawn`：实测在沙箱 App 内对自身二进制 `posix_spawn` 会导致
    /// RunningBoard 建出 `anon<Flame>` 进程并在 4-5 秒后触发 `lsd`/`pkd` 强杀 `FlameNE`；
    /// 而 `NSWorkspace.openApplication` 经由 `03:34:28` 实测零断流。
    /// 配合一次性 `open-ui.flag` + `ui.lock`，即使沙箱剥离 arguments 也能 100% 稳定进 UI 且不循环。
    @MainActor
    static func spawnUIProcess() {
        guard !uiLaunchInFlight, !isUIRunning() else { return }
        uiLaunchInFlight = true
        if let url = openUIFlagURL {
            try? Data("1".utf8).write(to: url, options: .atomic)
        }
        let config = NSWorkspace.OpenConfiguration()
        config.createsNewApplicationInstance = true
        config.activates = true
        config.arguments = ["--ui"]
        NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: config) { _, error in
            let errText = error?.localizedDescription
            Task { @MainActor in
                uiLaunchInFlight = false
                if let errText {
                    NSLog("[Flame] 主窗口进程启动失败: \(errText)")
                }
            }
        }
    }
}

/// 纯 AppKit 菜单栏常驻主进程（由 LaunchServices 直接启动并跟踪）。
///
/// 不触碰 SwiftUI、Metal、Swift Charts、WebKit 或 Liquid Glass，
/// 关闭主窗口后 `--ui` 子进程直接退出 100% 释放内存，本进程继续常驻菜单栏并承接 App 图标重开事件。
@MainActor
enum MenuBarAgentApp {
    static let quitUINotification = "com.alick.flame.quitUI"
    static let openUINotification = "com.alick.flame.openUI"
    static let activateUINotification = "com.alick.flame.activateUI"
    private static var strongDelegate: MenuBarAgentDelegate?

    static func run(lockFD: Int32, openUIOnLaunch: Bool) {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let delegate = MenuBarAgentDelegate(lockFD: lockFD, openUIOnLaunch: openUIOnLaunch)
        strongDelegate = delegate
        app.delegate = delegate
        app.run()
    }

    static func handleOpenUINotification() {
        strongDelegate?.openMainWindow()
    }

    static func postNotification(_ name: String) {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(name as CFString),
            nil,
            nil,
            true
        )
    }
}

@MainActor
private final class MenuBarAgentDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let lockFD: Int32
    private let openUIOnLaunch: Bool
    private var statusItem: NSStatusItem?
    private let menu = NSMenu()
    private var cancellables = Set<AnyCancellable>()

    init(lockFD: Int32, openUIOnLaunch: Bool) {
        self.lockFD = lockFD
        self.openUIOnLaunch = openUIOnLaunch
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

        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque(),
            { _, _, _, _, _ in
                Task { @MainActor in
                    MenuBarAgentApp.handleOpenUINotification()
                }
            },
            MenuBarAgentApp.openUINotification as CFString,
            nil,
            .deliverImmediately
        )

        MergedVPN.shared.restore(allowAutoStart: openUIOnLaunch)
        PolicySwitchNotifier.shared.start()
        HelperGatewayStore.shared.wakeHelperIfInstalled()

        if openUIOnLaunch {
            openMainWindow()
        }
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

    private var lastIconConnected: Bool?

    private func updateIcon(connected: Bool) {
        guard lastIconConnected != connected, let button = statusItem?.button else { return }
        lastIconConnected = connected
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

    @objc func openMainWindow() {
        if MenuBarProcessLauncher.isUIRunning() {
            MenuBarAgentApp.postNotification(MenuBarAgentApp.activateUINotification)
            let myPID = ProcessInfo.processInfo.processIdentifier
            if let bid = Bundle.main.bundleIdentifier {
                let siblings = NSRunningApplication.runningApplications(withBundleIdentifier: bid)
                if let uiApp = siblings.first(where: { $0.processIdentifier != myPID && $0.activationPolicy == .regular }) {
                    uiApp.activate(options: [.activateAllWindows])
                }
            }
            return
        }
        MenuBarProcessLauncher.spawnUIProcess()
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
        HelperGatewayStore.shared.shutdownHelper()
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

    private struct ProfileFileSig: Equatable {
        let size: Int64
        let mtimeSec: Int
        let mtimeNsec: Int
    }
    private static var cachedProfileSig: ProfileFileSig?
    private static var cachedGlobalProxyInfo: (choices: [String], defaultTarget: String?) = ([], nil)

    /// 仅在用户处于全局模式并点击菜单栏时按需解析一次配置；文件未变化时复用缓存。
    private static func loadGlobalProxyInfo() -> (choices: [String], defaultTarget: String?) {
        guard let url = SharedStore.dataDirectory?.appendingPathComponent("profile.yaml") else {
            return ([], nil)
        }
        var st = stat()
        if stat(url.path, &st) == 0 {
            let sig = ProfileFileSig(
                size: Int64(st.st_size),
                mtimeSec: st.st_mtimespec.tv_sec,
                mtimeNsec: st.st_mtimespec.tv_nsec
            )
            if sig == cachedProfileSig {
                return cachedGlobalProxyInfo
            }
            guard let text = try? String(contentsOf: url, encoding: .utf8) else {
                return ([], nil)
            }
            let raw = ProfileCodec.parse(text)
            let effective = raw.expanded { _, providerURL in ProxyProviderLoader.cached(url: providerURL) }
            var seen = Set<String>()
            var out: [String] = []
            for name in effective.proxyGroups.map(\.name) + effective.proxies.map(\.name) {
                if seen.insert(name).inserted { out.append(name) }
            }
            let result = (out, effective.defaultGlobalProxyTarget)
            cachedProfileSig = sig
            cachedGlobalProxyInfo = result
            return result
        }
        cachedProfileSig = nil
        cachedGlobalProxyInfo = ([], nil)
        return ([], nil)
    }
}
