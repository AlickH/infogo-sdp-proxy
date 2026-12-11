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

    private static var openSectionFlagURL: URL? {
        SharedStore.dataDirectory?.appendingPathComponent("open-section.flag")
    }

    static func writePendingSection(_ sectionRawValue: String) {
        guard let url = openSectionFlagURL else { return }
        try? Data(sectionRawValue.utf8).write(to: url, options: .atomic)
    }

    static func consumePendingSection() -> String? {
        guard let url = openSectionFlagURL,
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let mtime = attrs[.modificationDate] as? Date,
              let text = try? String(contentsOf: url, encoding: .utf8) else {
            return nil
        }
        try? FileManager.default.removeItem(at: url)
        guard Date().timeIntervalSince(mtime) < 15.0 else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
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

extension Notification.Name {
    static let flameOpenSectionFromMenuBar = Notification.Name("com.alick.flame.openSectionFromMenuBar")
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
/// 与主界面 `PolicyPane` 一致的圆角矩形延迟胶囊配色与绘制工具。
private enum MenuLatencyPill {
    static func color(for ms: Int) -> NSColor {
        if ms < 0 { return NSColor(srgbRed: 0.62, green: 0.15, blue: 0.16, alpha: 1) }
        if ms < 100 { return NSColor(srgbRed: 0.09, green: 0.45, blue: 0.24, alpha: 1) }
        if ms < 300 { return NSColor(srgbRed: 0.55, green: 0.36, blue: 0.06, alpha: 1) }
        return NSColor(srgbRed: 0.62, green: 0.15, blue: 0.16, alpha: 1)
    }

    static func text(for ms: Int) -> String {
        ms < 0 ? "超时" : "\(ms) ms"
    }

    static func pillSize(for ms: Int) -> NSSize {
        let label = text(for: ms)
        let font = NSFont.monospacedDigitSystemFont(ofSize: 10.5, weight: .semibold)
        let textSize = (label as NSString).size(withAttributes: [.font: font])
        return NSSize(width: ceil(textSize.width + 12), height: ceil(textSize.height + 3))
    }

    static func drawPill(ms: Int, in rect: NSRect) {
        let path = NSBezierPath(roundedRect: rect, xRadius: 5, yRadius: 5)
        color(for: ms).setFill()
        path.fill()
        let label = text(for: ms)
        let font = NSFont.monospacedDigitSystemFont(ofSize: 10.5, weight: .semibold)
        let attrs: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: NSColor.white,
        ]
        let textSize = (label as NSString).size(withAttributes: attrs)
        let drawRect = NSRect(
            x: rect.minX + (rect.width - textSize.width) / 2,
            y: rect.minY + (rect.height - textSize.height) / 2,
            width: textSize.width,
            height: textSize.height
        )
        (label as NSString).draw(in: drawRect, withAttributes: attrs)
    }

    /// 供带子菜单的标准 NSMenuItem 使用：在 attributedTitle 里用 NSTextAttachment 渲染圆角矩形胶囊。
    static func pillImage(for ms: Int) -> NSImage {
        let size = pillSize(for: ms)
        let img = NSImage(size: size, flipped: false) { rect in
            drawPill(ms: ms, in: rect)
            return true
        }
        img.isTemplate = false
        return img
    }
}

/// 纯 AppKit 轻量自定义菜单行：点击后不关闭菜单，支持悬停高亮、勾选、图标和右对齐圆角矩形延迟胶囊。
private final class MenuStayOpenRowView: NSView {
    private var title: String
    private var iconSymbol: String?
    private var isChecked: Bool
    private var isEnabled: Bool
    private var latencyMs: Int?
    private var isHovered = false
    private let onClick: () -> Void
    private var tracking: NSTrackingArea?

    static let rowHeight: CGFloat = 24

    static func preferredWidth(forTitles titles: [String], hasLatency: Bool) -> CGFloat {
        let font = NSFont.menuFont(ofSize: 0)
        var maxText: CGFloat = 120
        for t in titles {
            let w = (t as NSString).size(withAttributes: [.font: font]).width
            if w > maxText { maxText = w }
        }
        let extra: CGFloat = hasLatency ? 114 : 50
        return min(380, max(240, ceil(maxText + extra)))
    }

    init(
        width: CGFloat,
        title: String,
        iconSymbol: String? = nil,
        isChecked: Bool = false,
        isEnabled: Bool = true,
        latencyMs: Int? = nil,
        onClick: @escaping () -> Void
    ) {
        self.title = title
        self.iconSymbol = iconSymbol
        self.isChecked = isChecked
        self.isEnabled = isEnabled
        self.latencyMs = latencyMs
        self.onClick = onClick
        super.init(frame: NSRect(x: 0, y: 0, width: width, height: Self.rowHeight))
        // 让 AppKit 在菜单被其他更宽条目撑开时，自动把自定义行拉伸到整行宽度。
        autoresizingMask = [.width]
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError() }

    func update(
        title: String? = nil,
        isChecked: Bool? = nil,
        isEnabled: Bool? = nil,
        latencyMs: Int?? = nil
    ) {
        if let title { self.title = title }
        if let isChecked { self.isChecked = isChecked }
        if let isEnabled {
            self.isEnabled = isEnabled
            if !isEnabled { self.isHovered = false }
        }
        if let latencyMs { self.latencyMs = latencyMs }
        needsDisplay = true
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let tracking { removeTrackingArea(tracking) }
        let area = NSTrackingArea(
            rect: bounds,
            options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(area)
        tracking = area
    }

    override func mouseEntered(with event: NSEvent) {
        guard isEnabled else { return }
        isHovered = true
        needsDisplay = true
    }

    override func mouseExited(with event: NSEvent) {
        if isHovered {
            isHovered = false
            needsDisplay = true
        }
    }

    override func mouseDown(with event: NSEvent) {
        // 不调用 super，防止 NSMenu 在点击时自动关闭菜单。
    }

    override func mouseUp(with event: NSEvent) {
        guard isEnabled else { return }
        let pt = convert(event.locationInWindow, from: nil)
        guard bounds.contains(pt) else { return }
        onClick()
    }

    override func draw(_ dirtyRect: NSRect) {
        let highlighted = isHovered && isEnabled
        if highlighted {
            let bgRect = bounds.insetBy(dx: 5, dy: 1)
            NSColor.selectedContentBackgroundColor.setFill()
            NSBezierPath(roundedRect: bgRect, xRadius: 4, yRadius: 4).fill()
        }

        let fgColor: NSColor
        if !isEnabled {
            fgColor = .disabledControlTextColor
        } else if highlighted {
            fgColor = .white
        } else {
            fgColor = .labelColor
        }

        // 左侧勾选或图标
        let symbolName: String? = isChecked ? "checkmark" : iconSymbol
        if let symbolName,
           let baseImg = NSImage(systemSymbolName: symbolName, accessibilityDescription: nil) {
            let cfg = NSImage.SymbolConfiguration(
                pointSize: isChecked ? 10.5 : 12,
                weight: isChecked ? .semibold : .regular
            )
            let sym = (baseImg.withSymbolConfiguration(cfg) ?? baseImg).copy() as! NSImage
            let tinted = NSImage(size: sym.size, flipped: false) { r in
                sym.draw(in: r)
                fgColor.set()
                r.fill(using: .sourceAtop)
                return true
            }
            let iconRect = NSRect(
                x: 12 + (14 - tinted.size.width) / 2,
                y: (bounds.height - tinted.size.height) / 2,
                width: tinted.size.width,
                height: tinted.size.height
            )
            tinted.draw(in: iconRect)
        }

        // 右侧圆角矩形延迟胶囊
        var rightLimit = bounds.width - 12
        if let ms = latencyMs {
            let pillSize = MenuLatencyPill.pillSize(for: ms)
            let pillRect = NSRect(
                x: bounds.width - 12 - pillSize.width,
                y: (bounds.height - pillSize.height) / 2,
                width: pillSize.width,
                height: pillSize.height
            )
            MenuLatencyPill.drawPill(ms: ms, in: pillRect)
            rightLimit = pillRect.minX - 8
        }

        // 标题文本
        let textX: CGFloat = 30
        let textW = max(10, rightLimit - textX)
        let style = NSMutableParagraphStyle()
        style.lineBreakMode = .byTruncatingTail
        let font = NSFont.menuFont(ofSize: 0)
        let attrs: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: fgColor,
            .paragraphStyle: style,
        ]
        let textHeight = ceil(font.ascender - font.descender + font.leading)
        let textRect = NSRect(
            x: textX,
            y: (bounds.height - textHeight) / 2,
            width: textW,
            height: textHeight
        )
        (title as NSString).draw(in: textRect, withAttributes: attrs)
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
    private var latencies: [String: Int] = [:]
    private var smartStats: [String: MergedTunnel.SmartNodeStat] = [:]
    private var probingGroups: Set<String> = []
    private var isProbingAll = false
    private var probePollTimer: Timer?
    private var lastGroupsByKey: [String: Profile.ProxyGroup] = [:]
    private var lastVisibleGroups: [Profile.ProxyGroup] = []
    private var liveMemberRows: [(row: MenuStayOpenRowView, member: String)] = []
    private var liveGroupItems: [String: (item: NSMenuItem, group: Profile.ProxyGroup)] = [:]
    private var liveGroupMemberRows: [String: [(row: MenuStayOpenRowView, member: String)]] = [:]
    private var liveGroupAutoRows: [String: (row: MenuStayOpenRowView, group: Profile.ProxyGroup)] = [:]
    private var liveGroupProbeRows: [String: MenuStayOpenRowView] = [:]
    private var liveProbeAllRow: MenuStayOpenRowView?
    private var liveGroupsParentItem: NSMenuItem?
    private var liveGlobalRows: [(row: MenuStayOpenRowView, target: String)] = []
    private var liveGlobalParentItem: NSMenuItem?
    private var lastDefaultGlobalTarget: String?

    private func applyLatencyTag(to item: NSMenuItem, baseTitle: String, ms: Int?) {
        item.title = baseTitle
        guard let ms else {
            item.attributedTitle = nil
            return
        }
        let menuFont = NSFont.menuFont(ofSize: 0)
        let attr = NSMutableAttributedString(
            string: baseTitle + "  ",
            attributes: [.font: menuFont]
        )
        let pill = MenuLatencyPill.pillImage(for: ms)
        let attachment = NSTextAttachment()
        attachment.image = pill
        let yOffset = floor((menuFont.capHeight - pill.size.height) / 2)
        attachment.bounds = NSRect(x: 0, y: yOffset, width: pill.size.width, height: pill.size.height)
        attr.append(NSAttributedString(attachment: attachment))
        item.attributedTitle = attr
    }

    private func autoTypeLabel(for type: String) -> String {
        switch type.lowercased() {
        case "url-test": return "自动测速"
        case "fallback": return "故障转移"
        case "smart": return "智能选优"
        case "load-balance": return "负载均衡"
        default: return "自动"
        }
    }

    private func groupDisplayInfo(for group: Profile.ProxyGroup, forced: String) -> (title: String, latency: Int?) {
        let isSelect = group.type.lowercased() == "select"
        let picked: String? = {
            if !forced.isEmpty { return forced }
            return PolicyGroupResolver.effectiveMember(
                of: group,
                groupsByKey: lastGroupsByKey,
                latencies: latencies,
                smartStats: smartStats
            )
        }()
        let subtitle: String
        if isSelect {
            subtitle = picked ?? group.proxies.first ?? "未选"
        } else if !forced.isEmpty {
            subtitle = "强制：\(forced)"
        } else if let picked {
            subtitle = "\(autoTypeLabel(for: group.type))：\(picked)"
        } else {
            subtitle = autoTypeLabel(for: group.type)
        }
        let ms = picked.flatMap {
            PolicyGroupResolver.resolvedLatency(
                of: $0,
                groupsByKey: lastGroupsByKey,
                latencies: latencies,
                smartStats: smartStats,
                visited: [group.name.lowercased()]
            )
        }
        return ("\(group.name)（\(subtitle)）", ms)
    }

    private func refreshLiveLatencyTags() {
        let selections = MergedTunnel.shared.selections
        for entry in liveMemberRows {
            let ms = PolicyGroupResolver.resolvedLatency(
                of: entry.member,
                groupsByKey: lastGroupsByKey,
                latencies: latencies,
                smartStats: smartStats
            )
            entry.row.update(latencyMs: .some(ms))
        }
        for (groupName, entry) in liveGroupItems {
            let forced = (selections[groupName] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let info = groupDisplayInfo(for: entry.group, forced: forced)
            applyLatencyTag(to: entry.item, baseTitle: info.title, ms: info.latency)
        }
    }

    private func refreshLiveGroupSelectionUI(groupName: String) {
        let forced = (MergedTunnel.shared.selection(for: groupName) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard let groupEntry = liveGroupItems[groupName] else { return }
        let group = groupEntry.group
        let isSelect = group.type.lowercased() == "select"

        if let memberRows = liveGroupMemberRows[groupName] {
            let effectiveSelect = forced.isEmpty ? (group.proxies.first ?? "") : forced
            for entry in memberRows {
                let checked = isSelect ? (entry.member == effectiveSelect) : (!forced.isEmpty && entry.member == forced)
                entry.row.update(isChecked: checked)
            }
        }
        if let autoEntry = liveGroupAutoRows[groupName] {
            if isSelect {
                autoEntry.row.update(
                    title: forced.isEmpty ? "当前为默认出口" : "取消强制选择",
                    isEnabled: !forced.isEmpty
                )
            } else {
                let autoLabel = autoTypeLabel(for: group.type)
                autoEntry.row.update(
                    title: forced.isEmpty ? "自动选择（\(autoLabel)）" : "取消强制选择（恢复\(autoLabel)）",
                    isChecked: forced.isEmpty
                )
            }
        }
        let info = groupDisplayInfo(for: group, forced: forced)
        applyLatencyTag(to: groupEntry.item, baseTitle: info.title, ms: info.latency)
    }

    private func refreshLiveGlobalSelectionUI(explicit: String) {
        let trimmed = explicit.trimmingCharacters(in: .whitespaces)
        for entry in liveGlobalRows {
            let checked: Bool
            if entry.target.isEmpty {
                checked = trimmed.isEmpty
            } else {
                checked = !trimmed.isEmpty && trimmed.caseInsensitiveCompare(entry.target) == .orderedSame
            }
            entry.row.update(isChecked: checked)
        }
        if let parent = liveGlobalParentItem {
            let currentTarget = trimmed.isEmpty ? (lastDefaultGlobalTarget ?? "无") : trimmed
            let ms = PolicyGroupResolver.resolvedLatency(
                of: currentTarget,
                groupsByKey: lastGroupsByKey,
                latencies: latencies,
                smartStats: smartStats
            )
            applyLatencyTag(to: parent, baseTitle: "全局出口：\(currentTarget)", ms: ms)
        }
    }

    private func refreshLiveProbeButtons() {
        let vpnOn = MergedVPN.shared.on
        liveProbeAllRow?.update(
            title: isProbingAll ? "全部测速中…" : "全部测速",
            isEnabled: vpnOn && !isProbingAll
        )
        liveGroupsParentItem?.title = isProbingAll ? "代理组（测速中…）" : "代理组"
        for (groupName, row) in liveGroupProbeRows {
            let busy = probingGroups.contains(groupName)
            row.update(
                title: busy ? "测速中…" : "测速此组",
                isEnabled: vpnOn && !busy
            )
        }
    }

    private func startProbePollingIfNeeded() {
        guard probePollTimer == nil else { return }
        let timer = Timer(timeInterval: 0.4, repeats: true) { [weak self] _ in
            guard let self else { return }
            if !self.isProbingAll && self.probingGroups.isEmpty {
                self.stopProbePolling()
                return
            }
            self.refreshLatenciesFromTunnel(includeSmart: false)
        }
        // 加入 .common 模式确保在 NSMenu 展开的 eventTracking 期间也能实时刷新延迟胶囊。
        RunLoop.main.add(timer, forMode: .common)
        probePollTimer = timer
    }

    private func stopProbePolling() {
        probePollTimer?.invalidate()
        probePollTimer = nil
    }

    private func refreshLatenciesFromTunnel(includeSmart: Bool) {
        MergedTunnel.probeLatencies(measure: false) { [weak self] result in
            guard let self, !result.isEmpty else { return }
            var changed = false
            for (k, v) in result where self.latencies[k] != v {
                self.latencies[k] = v
                changed = true
            }
            if changed {
                self.refreshLiveLatencyTags()
            }
        }
        if includeSmart {
            MergedTunnel.fetchSmartStats { [weak self] stats in
                guard let self, self.smartStats != stats else { return }
                self.smartStats = stats
                self.refreshLiveLatencyTags()
            }
        }
    }

    private func updateIcon(connected: Bool) {
        guard lastIconConnected != connected, let button = statusItem?.button else { return }
        lastIconConnected = connected
        let symbol = connected ? "flame.fill" : "flame"
        let img = NSImage(systemSymbolName: symbol, accessibilityDescription: "Flame")
        img?.isTemplate = true
        button.image = img
    }

    // MARK: - NSMenuDelegate

    private func menuIcon(_ symbol: String) -> NSImage? {
        let img = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)
        img?.isTemplate = true
        return img
    }

    private func addSectionHeader(_ title: String, to targetMenu: NSMenu) {
        if #available(macOS 14.0, *) {
            targetMenu.addItem(.sectionHeader(title: title))
        } else {
            let header = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            header.isEnabled = false
            targetMenu.addItem(header)
        }
    }

    private func clearLiveMenuRefs() {
        liveMemberRows.removeAll()
        liveGroupItems.removeAll()
        liveGroupMemberRows.removeAll()
        liveGroupAutoRows.removeAll()
        liveGroupProbeRows.removeAll()
        liveProbeAllRow = nil
        liveGroupsParentItem = nil
        liveGlobalRows.removeAll()
        liveGlobalParentItem = nil
    }

    func menuDidClose(_ menu: NSMenu) {
        clearLiveMenuRefs()
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        clearLiveMenuRefs()
        let vpn = MergedVPN.shared
        vpn.syncRoutingFromTunnel()

        // 1. 连接控制（对应概览首卡）
        let vpnTitle = vpn.on ? "断开 VPN（\(vpn.statusText)）" : "连接 VPN"
        let toggleItem = NSMenuItem(title: vpnTitle, action: #selector(toggleVPN), keyEquivalent: "")
        toggleItem.target = self
        toggleItem.image = menuIcon(vpn.on ? "flame.fill" : "flame")
        menu.addItem(toggleItem)

        let onDemandItem = NSMenuItem(title: "按需连接", action: #selector(toggleOnDemand), keyEquivalent: "")
        onDemandItem.target = self
        onDemandItem.state = vpn.onDemand ? .on : .off
        onDemandItem.image = menuIcon("bolt.horizontal.circle")
        menu.addItem(onDemandItem)

        // 2. 出站模式
        menu.addItem(.separator())
        addSectionHeader("出站模式", to: menu)

        let catalogIndex = ProfileCatalog.loadIndex()
        let snapshot = Self.loadProfileSnapshot(catalogIndex: catalogIndex)
        lastGroupsByKey = PolicyGroupResolver.groupsDictionary(from: snapshot.allGroups)
        lastVisibleGroups = snapshot.visibleGroups
        if vpn.on {
            let hasSmart = snapshot.visibleGroups.contains { $0.type.lowercased() == "smart" }
            refreshLatenciesFromTunnel(includeSmart: hasSmart)
        }

        for mode in RoutingMode.allCases {
            let item = NSMenuItem(title: mode.menuTitle, action: #selector(selectRoutingMode(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = mode.rawValue
            item.state = (vpn.routingMode == mode) ? .on : .off
            item.image = menuIcon(mode.symbol)
            menu.addItem(item)
        }

        if vpn.routingMode == .global, !snapshot.globalChoices.isEmpty {
            let explicit = vpn.globalProxy.trimmingCharacters(in: .whitespaces)
            let matchedExplicit = snapshot.globalChoices.first { $0.caseInsensitiveCompare(explicit) == .orderedSame }
            let currentTarget = matchedExplicit ?? snapshot.defaultGlobalTarget ?? "无"
            lastDefaultGlobalTarget = snapshot.defaultGlobalTarget

            let sub = NSMenu()
            let autoTitle = "自动（\(snapshot.defaultGlobalTarget ?? "无")）"
            let globalRowWidth = MenuStayOpenRowView.preferredWidth(
                forTitles: [autoTitle] + snapshot.globalChoices,
                hasLatency: true
            )
            let autoRow = MenuStayOpenRowView(
                width: globalRowWidth,
                title: autoTitle,
                isChecked: explicit.isEmpty
            ) { [weak self] in
                MergedVPN.shared.setGlobalProxy("")
                self?.refreshLiveGlobalSelectionUI(explicit: "")
            }
            let autoItem = NSMenuItem()
            autoItem.view = autoRow
            liveGlobalRows.append((autoRow, ""))
            sub.addItem(autoItem)
            sub.addItem(.separator())

            for name in snapshot.globalChoices {
                let checked = !explicit.isEmpty && explicit.caseInsensitiveCompare(name) == .orderedSame
                let ms = PolicyGroupResolver.resolvedLatency(
                    of: name,
                    groupsByKey: lastGroupsByKey,
                    latencies: latencies,
                    smartStats: smartStats
                )
                let choiceRow = MenuStayOpenRowView(
                    width: globalRowWidth,
                    title: name,
                    isChecked: checked,
                    latencyMs: ms
                ) { [weak self] in
                    MergedVPN.shared.setGlobalProxy(name)
                    self?.refreshLiveGlobalSelectionUI(explicit: name)
                }
                let choiceItem = NSMenuItem()
                choiceItem.view = choiceRow
                liveGlobalRows.append((choiceRow, name))
                liveMemberRows.append((choiceRow, name))
                sub.addItem(choiceItem)
            }

            let parent = NSMenuItem(title: "全局出口：\(currentTarget)", action: nil, keyEquivalent: "")
            parent.image = menuIcon("point.3.connected.trianglepath.dotted")
            let parentMs = PolicyGroupResolver.resolvedLatency(
                of: currentTarget,
                groupsByKey: lastGroupsByKey,
                latencies: latencies,
                smartStats: smartStats
            )
            applyLatencyTag(to: parent, baseTitle: "全局出口：\(currentTarget)", ms: parentMs)
            parent.submenu = sub
            liveGlobalParentItem = parent
            menu.addItem(parent)
        }

        // 3. 代理与配置（代理组 / 配置档案 / 扩展）
        let hasProxyGroups = !snapshot.visibleGroups.isEmpty
        let hasProfiles = !(catalogIndex?.entries ?? []).isEmpty
        let hasAddons = !(catalogIndex?.addons ?? []).isEmpty
        if hasProxyGroups || hasProfiles || hasAddons {
            menu.addItem(.separator())
            addSectionHeader("代理与配置", to: menu)

            if hasProxyGroups {
                let selections = MergedTunnel.shared.selections
                let groupsMenu = NSMenu()

                let probeAllRow = MenuStayOpenRowView(
                    width: 240,
                    title: isProbingAll ? "全部测速中…" : "全部测速",
                    iconSymbol: "bolt.fill",
                    isEnabled: vpn.on && !isProbingAll
                ) { [weak self] in
                    self?.probeAllGroups()
                }
                let probeAllItem = NSMenuItem()
                probeAllItem.view = probeAllRow
                liveProbeAllRow = probeAllRow
                groupsMenu.addItem(probeAllItem)
                groupsMenu.addItem(.separator())

                var uncategorized: [Profile.ProxyGroup] = []
                var categoryOrder: [String] = []
                var byCategory: [String: [Profile.ProxyGroup]] = [:]
                for group in snapshot.visibleGroups {
                    let cat = group.category.trimmingCharacters(in: .whitespacesAndNewlines)
                    if cat.isEmpty {
                        uncategorized.append(group)
                    } else {
                        if byCategory[cat] == nil { categoryOrder.append(cat) }
                        byCategory[cat, default: []].append(group)
                    }
                }
                let sections: [(title: String?, groups: [Profile.ProxyGroup])] = {
                    if categoryOrder.isEmpty {
                        return [(nil, snapshot.visibleGroups)]
                    }
                    var out: [(String?, [Profile.ProxyGroup])] = []
                    if !uncategorized.isEmpty { out.append(("未分组", uncategorized)) }
                    for cat in categoryOrder {
                        if let list = byCategory[cat] { out.append((cat, list)) }
                    }
                    return out
                }()
                for (sIdx, section) in sections.enumerated() {
                    if let title = section.title {
                        if sIdx > 0 { groupsMenu.addItem(.separator()) }
                        addSectionHeader(title, to: groupsMenu)
                    }
                    for group in section.groups {
                        let forced = (selections[group.name] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                        let isSelect = group.type.lowercased() == "select"
                        let isGroupProbing = probingGroups.contains(group.name)
                        let groupSub = NSMenu()
                        let autoLabel = autoTypeLabel(for: group.type)
                        let autoTitle = forced.isEmpty
                            ? "自动选择（\(autoLabel)）"
                            : "取消强制选择（恢复\(autoLabel)）"
                        let rowWidth = MenuStayOpenRowView.preferredWidth(
                            forTitles: ["测速此组", autoTitle, "取消强制选择"] + group.proxies,
                            hasLatency: true
                        )

                        let probeRow = MenuStayOpenRowView(
                            width: rowWidth,
                            title: isGroupProbing ? "测速中…" : "测速此组",
                            iconSymbol: "bolt.fill",
                            isEnabled: vpn.on && !isGroupProbing
                        ) { [weak self] in
                            self?.startProbeGroup(named: group.name)
                        }
                        let probeItem = NSMenuItem()
                        probeItem.view = probeRow
                        liveGroupProbeRows[group.name] = probeRow
                        groupSub.addItem(probeItem)

                        var memberRowList: [(row: MenuStayOpenRowView, member: String)] = []

                        if isSelect {
                            let current = forced.isEmpty ? (group.proxies.first ?? "未选") : forced
                            groupSub.addItem(.separator())
                            for member in group.proxies {
                                let ms = PolicyGroupResolver.resolvedLatency(
                                    of: member,
                                    groupsByKey: lastGroupsByKey,
                                    latencies: latencies,
                                    smartStats: smartStats
                                )
                                let mRow = MenuStayOpenRowView(
                                    width: rowWidth,
                                    title: member,
                                    isChecked: member == current,
                                    latencyMs: ms
                                ) { [weak self] in
                                    MergedTunnel.shared.setSelection(group: group.name, member: member)
                                    MergedVPN.shared.applyConfigLive()
                                    self?.refreshLiveGroupSelectionUI(groupName: group.name)
                                }
                                let mItem = NSMenuItem()
                                mItem.view = mRow
                                memberRowList.append((mRow, member))
                                liveMemberRows.append((mRow, member))
                                groupSub.addItem(mItem)
                            }
                            groupSub.addItem(.separator())
                            let clearRow = MenuStayOpenRowView(
                                width: rowWidth,
                                title: forced.isEmpty ? "当前为默认出口" : "取消强制选择",
                                iconSymbol: "arrow.uturn.backward",
                                isEnabled: !forced.isEmpty
                            ) { [weak self] in
                                MergedTunnel.shared.setSelection(group: group.name, member: nil)
                                MergedVPN.shared.applyConfigLive()
                                self?.refreshLiveGroupSelectionUI(groupName: group.name)
                            }
                            let clearItem = NSMenuItem()
                            clearItem.view = clearRow
                            liveGroupAutoRows[group.name] = (clearRow, group)
                            groupSub.addItem(clearItem)
                        } else {
                            let autoRow = MenuStayOpenRowView(
                                width: rowWidth,
                                title: autoTitle,
                                isChecked: forced.isEmpty
                            ) { [weak self] in
                                MergedTunnel.shared.setSelection(group: group.name, member: nil)
                                MergedVPN.shared.applyConfigLive()
                                self?.refreshLiveGroupSelectionUI(groupName: group.name)
                            }
                            let autoItem = NSMenuItem()
                            autoItem.view = autoRow
                            liveGroupAutoRows[group.name] = (autoRow, group)
                            groupSub.addItem(autoItem)
                            groupSub.addItem(.separator())
                            for member in group.proxies {
                                let ms = PolicyGroupResolver.resolvedLatency(
                                    of: member,
                                    groupsByKey: lastGroupsByKey,
                                    latencies: latencies,
                                    smartStats: smartStats
                                )
                                let mRow = MenuStayOpenRowView(
                                    width: rowWidth,
                                    title: member,
                                    isChecked: !forced.isEmpty && member == forced,
                                    latencyMs: ms
                                ) { [weak self] in
                                    MergedTunnel.shared.setSelection(group: group.name, member: member)
                                    MergedVPN.shared.applyConfigLive()
                                    self?.refreshLiveGroupSelectionUI(groupName: group.name)
                                }
                                let mItem = NSMenuItem()
                                mItem.view = mRow
                                memberRowList.append((mRow, member))
                                liveMemberRows.append((mRow, member))
                                groupSub.addItem(mItem)
                            }
                        }

                        liveGroupMemberRows[group.name] = memberRowList
                        let info = groupDisplayInfo(for: group, forced: forced)
                        let groupItem = NSMenuItem(title: info.title, action: nil, keyEquivalent: "")
                        applyLatencyTag(to: groupItem, baseTitle: info.title, ms: info.latency)
                        groupItem.submenu = groupSub
                        liveGroupItems[group.name] = (groupItem, group)
                        groupsMenu.addItem(groupItem)
                    }
                }
                let groupsParent = NSMenuItem(title: isProbingAll ? "代理组（测速中…）" : "代理组", action: nil, keyEquivalent: "")
                groupsParent.image = menuIcon("point.3.connected.trianglepath.dotted")
                groupsParent.submenu = groupsMenu
                liveGroupsParentItem = groupsParent
                menu.addItem(groupsParent)
            }

            if let idx = catalogIndex, !idx.entries.isEmpty {
                let activeName = idx.entries.first(where: { $0.id == idx.activeID })?.name ?? "默认"
                let profMenu = NSMenu()
                for entry in idx.entries {
                    let pItem = NSMenuItem(title: entry.name, action: #selector(selectProfile(_:)), keyEquivalent: "")
                    pItem.target = self
                    pItem.representedObject = entry.id
                    pItem.state = (entry.id == idx.activeID) ? .on : .off
                    profMenu.addItem(pItem)
                }
                let profParent = NSMenuItem(title: "配置：\(activeName)", action: nil, keyEquivalent: "")
                profParent.image = menuIcon("doc.text")
                profParent.submenu = profMenu
                menu.addItem(profParent)
            }

            if let idx = catalogIndex, !idx.addons.isEmpty {
                let addonMenu = NSMenu()
                let grouped = Dictionary(grouping: idx.addons, by: \.effectiveGroup)
                let groupOrder = grouped.keys.sorted { a, b in
                    if a == ProfileCatalog.AddonEntry.ungroupedName { return false }
                    if b == ProfileCatalog.AddonEntry.ungroupedName { return true }
                    return a.localizedStandardCompare(b) == .orderedAscending
                }
                let showHeaders = groupOrder.count > 1
                for (gIdx, gName) in groupOrder.enumerated() {
                    if showHeaders {
                        if gIdx > 0 { addonMenu.addItem(.separator()) }
                        addSectionHeader(gName, to: addonMenu)
                    }
                    for addon in grouped[gName] ?? [] {
                        let aItem = NSMenuItem(title: addon.name, action: #selector(toggleAddon(_:)), keyEquivalent: "")
                        aItem.target = self
                        aItem.representedObject = addon.id
                        aItem.state = addon.enabled ? .on : .off
                        addonMenu.addItem(aItem)
                    }
                }
                let enabledCount = idx.addons.filter(\.enabled).count
                let addonTitle = enabledCount > 0 ? "扩展（已启用 \(enabledCount)）" : "扩展"
                let addonParent = NSMenuItem(title: addonTitle, action: nil, keyEquivalent: "")
                addonParent.image = menuIcon("puzzlepiece.extension")
                addonParent.submenu = addonMenu
                menu.addItem(addonParent)
            }
        }

        // 4. 能力开关（与概览「能力开关」卡片一致）
        menu.addItem(.separator())
        addSectionHeader("能力开关", to: menu)

        let takeoverMenu = NSMenu()
        for mode in TakeoverMode.allCases {
            let tItem = NSMenuItem(title: mode.title, action: #selector(selectTakeoverMode(_:)), keyEquivalent: "")
            tItem.target = self
            tItem.representedObject = mode.rawValue
            tItem.state = (vpn.takeoverMode == mode) ? .on : .off
            takeoverMenu.addItem(tItem)
        }
        let takeoverParent = NSMenuItem(title: "接管模式：\(vpn.takeoverMode.title)", action: nil, keyEquivalent: "")
        takeoverParent.image = menuIcon("network.badge.shield.half.filled")
        takeoverParent.submenu = takeoverMenu
        menu.addItem(takeoverParent)

        let mitmItem = NSMenuItem(title: "MITM 解密", action: #selector(toggleMITM), keyEquivalent: "")
        mitmItem.target = self
        mitmItem.state = MITMSettings.isEnabled ? .on : .off
        mitmItem.image = menuIcon("lock.shield")
        menu.addItem(mitmItem)

        let captureItem = NSMenuItem(title: "流量抓包", action: #selector(toggleCapture), keyEquivalent: "")
        captureItem.target = self
        captureItem.state = MITMSettings.isCaptureEnabled ? .on : .off
        captureItem.image = menuIcon("square.stack.3d.down.right")
        menu.addItem(captureItem)

        let proxyCfg = MergedTunnel.shared.localProxyConfig
        let lanItem = NSMenuItem(
            title: "局域网代理（:\(proxyCfg.httpPort) / :\(proxyCfg.socksPort)）",
            action: #selector(toggleLANProxy),
            keyEquivalent: ""
        )
        lanItem.target = self
        lanItem.state = proxyCfg.allowLAN ? .on : .off
        lanItem.image = menuIcon("wifi")
        menu.addItem(lanItem)

        // 5. 快捷操作与页面跳转
        menu.addItem(.separator())
        addSectionHeader("快捷操作", to: menu)

        let openItem = NSMenuItem(title: "打开主窗口…", action: #selector(openMainWindow), keyEquivalent: "o")
        openItem.target = self
        openItem.image = menuIcon("macwindow")
        menu.addItem(openItem)

        let navMenu = NSMenu()
        let navGroups: [(String, [MainSection])] = [
            ("核心", [.overview, .proxies, .policy, .rules]),
            ("监控与能力", [.requests, .mitm, .gateway, .addons]),
            ("系统", [.diagnostics, .logs, .general, .settings]),
        ]
        for (gIdx, (title, sections)) in navGroups.enumerated() {
            if gIdx > 0 { navMenu.addItem(.separator()) }
            addSectionHeader(title, to: navMenu)
            for section in sections {
                let sItem = NSMenuItem(title: section.title, action: #selector(openSection(_:)), keyEquivalent: "")
                sItem.target = self
                sItem.representedObject = section.rawValue
                sItem.image = menuIcon(section.symbol)
                navMenu.addItem(sItem)
            }
        }
        let navParent = NSMenuItem(title: "前往页面", action: nil, keyEquivalent: "")
        navParent.image = menuIcon("sidebar.left")
        navParent.submenu = navMenu
        menu.addItem(navParent)

        let toolsMenu = NSMenu()
        let copyCmdItem = NSMenuItem(title: "复制终端代理命令", action: #selector(copyShellProxyCommand), keyEquivalent: "")
        copyCmdItem.target = self
        copyCmdItem.image = menuIcon("terminal")
        toolsMenu.addItem(copyCmdItem)

        let reloadItem = NSMenuItem(title: "重新加载配置", action: #selector(reloadLiveConfig), keyEquivalent: "")
        reloadItem.target = self
        reloadItem.image = menuIcon("arrow.clockwise")
        toolsMenu.addItem(reloadItem)

        let toolsParent = NSMenuItem(title: "工具", action: nil, keyEquivalent: "")
        toolsParent.image = menuIcon("wrench.and.screwdriver")
        toolsParent.submenu = toolsMenu
        menu.addItem(toolsParent)

        // 6. 退出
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

    @objc private func toggleOnDemand() {
        let vpn = MergedVPN.shared
        vpn.setOnDemand(!vpn.onDemand)
    }

    @objc private func selectRoutingMode(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String else { return }
        MergedVPN.shared.setRoutingMode(RoutingMode.parse(raw))
    }

    @objc private func selectGlobalProxy(_ sender: NSMenuItem) {
        guard let target = sender.representedObject as? String else { return }
        MergedVPN.shared.setGlobalProxy(target)
    }

    @objc private func selectPolicyMember(_ sender: NSMenuItem) {
        guard let pair = sender.representedObject as? [String], pair.count == 2 else { return }
        MergedTunnel.shared.setSelection(group: pair[0], member: pair[1])
        MergedVPN.shared.applyConfigLive()
    }

    @objc private func clearPolicySelection(_ sender: NSMenuItem) {
        guard let groupName = sender.representedObject as? String else { return }
        MergedTunnel.shared.setSelection(group: groupName, member: nil)
        MergedVPN.shared.applyConfigLive()
    }

    private func startProbeGroup(named groupName: String) {
        guard !probingGroups.contains(groupName),
              let group = lastGroupsByKey[groupName.lowercased()] else { return }
        let targets = PolicyGroupResolver.probeTargetPolicies(for: group, groupsByKey: lastGroupsByKey)
        guard !targets.isEmpty else { return }
        probingGroups.insert(groupName)
        refreshLiveProbeButtons()
        startProbePollingIfNeeded()
        let isSmart = group.type.lowercased() == "smart"
        MergedTunnel.probeLatencies(measure: true, policies: targets) { [weak self] result in
            guard let self else { return }
            for (k, v) in result { self.latencies[k] = v }
            self.probingGroups.remove(groupName)
            if !self.isProbingAll && self.probingGroups.isEmpty {
                self.stopProbePolling()
            }
            self.refreshLiveProbeButtons()
            self.refreshLiveLatencyTags()
            if isSmart {
                self.refreshLatenciesFromTunnel(includeSmart: true)
            }
        }
    }

    @objc private func probeAllGroups() {
        guard !isProbingAll, !lastVisibleGroups.isEmpty else { return }
        var targets: [String] = []
        var seen = Set<String>()
        for group in lastVisibleGroups {
            for target in PolicyGroupResolver.probeTargetPolicies(for: group, groupsByKey: lastGroupsByKey) {
                if seen.insert(target).inserted {
                    targets.append(target)
                }
            }
        }
        guard !targets.isEmpty else { return }
        let groupNames = lastVisibleGroups.map(\.name)
        let hasSmart = lastVisibleGroups.contains { $0.type.lowercased() == "smart" }
        isProbingAll = true
        for name in groupNames { probingGroups.insert(name) }
        refreshLiveProbeButtons()
        startProbePollingIfNeeded()
        MergedTunnel.probeLatencies(measure: true, policies: targets) { [weak self] result in
            guard let self else { return }
            for (k, v) in result { self.latencies[k] = v }
            for name in groupNames { self.probingGroups.remove(name) }
            self.isProbingAll = false
            self.stopProbePolling()
            self.refreshLiveProbeButtons()
            self.refreshLiveLatencyTags()
            if hasSmart {
                self.refreshLatenciesFromTunnel(includeSmart: true)
            }
        }
    }

    @objc private func selectProfile(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String else { return }
        ProfileStore.shared.load()
        if ProfileStore.shared.switchTo(id) {
            Self.cachedProfileSig = nil
            MergedVPN.shared.applyConfigLive()
        }
    }

    @objc private func toggleAddon(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String else { return }
        ProfileStore.shared.load()
        guard let current = ProfileStore.shared.addons.first(where: { $0.id == id }) else { return }
        ProfileStore.shared.setAddonEnabled(id, !current.enabled)
        Self.cachedProfileSig = nil
        MergedVPN.shared.applyConfigLive()
    }

    @objc private func selectTakeoverMode(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String else { return }
        MergedVPN.shared.setTakeoverMode(TakeoverMode.parse(raw))
    }

    @objc private func toggleMITM() {
        MITMSettings.setEnabled(!MITMSettings.isEnabled)
        MergedTunnel.shared.refreshMITMConfig()
    }

    @objc private func toggleCapture() {
        MITMSettings.setCaptureEnabled(!MITMSettings.isCaptureEnabled)
        MergedTunnel.shared.refreshMITMConfig()
    }

    @objc private func toggleLANProxy() {
        var cfg = MergedTunnel.shared.localProxyConfig
        cfg.allowLAN.toggle()
        MergedTunnel.shared.setLocalProxyConfig(cfg)
        MergedVPN.shared.applyConfigLive()
    }

    @objc private func openSection(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String else { return }
        MenuBarProcessLauncher.writePendingSection(raw)
        openMainWindow()
    }

    @objc private func copyShellProxyCommand() {
        let cfg = MergedTunnel.shared.localProxyConfig
        let cmd = "export https_proxy=http://127.0.0.1:\(cfg.httpPort) http_proxy=http://127.0.0.1:\(cfg.httpPort) all_proxy=socks5://127.0.0.1:\(cfg.socksPort)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(cmd, forType: .string)
    }

    @objc private func reloadLiveConfig() {
        Self.cachedProfileSig = nil
        MergedVPN.shared.applyConfigLive()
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

    private struct FileStatSig: Equatable {
        let path: String
        let size: Int64
        let mtimeSec: Int
        let mtimeNsec: Int
    }
    private struct ProfileFileSig: Equatable {
        let activeID: String
        let enabledAddonIDs: [String]
        let stats: [FileStatSig]
    }
    private struct MenuProfileSnapshot {
        let globalChoices: [String]
        let defaultGlobalTarget: String?
        let allGroups: [Profile.ProxyGroup]
        let visibleGroups: [Profile.ProxyGroup]
    }
    private static var cachedProfileSig: ProfileFileSig?
    private static var cachedProfileSnapshot = MenuProfileSnapshot(
        globalChoices: [], defaultGlobalTarget: nil, allGroups: [], visibleGroups: []
    )

    private static func statSig(for url: URL?) -> FileStatSig? {
        guard let url else { return nil }
        var st = stat()
        guard stat(url.path, &st) == 0 else { return nil }
        return FileStatSig(
            path: url.path,
            size: Int64(st.st_size),
            mtimeSec: st.st_mtimespec.tv_sec,
            mtimeNsec: st.st_mtimespec.tv_nsec
        )
    }

    /// 点击菜单栏时按需解析一次配置（与主界面 `ProfileStore.effective` 口径一致：
    /// 优先读当前激活档案 `.flm` 保留 `include-other-group` 等完整语义，展开订阅并叠加已启用扩展）；
    /// 文件未变化时直接复用缓存。
    private static func loadProfileSnapshot(catalogIndex: ProfileCatalog.Index?) -> MenuProfileSnapshot {
        let activeID = catalogIndex?.activeID ?? ""
        let enabledAddons = (catalogIndex?.addons ?? []).filter(\.enabled)

        // 优先读激活档案原文（.flm），与 ProfileStore.load() 一致；不存在时再回退到 profile.yaml。
        let primaryURL: URL? = {
            if !activeID.isEmpty,
               let url = ProfileCatalog.fileURL(for: activeID),
               FileManager.default.fileExists(atPath: url.path) {
                return url
            }
            return SharedStore.dataDirectory?.appendingPathComponent("profile.yaml")
        }()

        guard let primaryURL, let primaryStat = statSig(for: primaryURL) else {
            cachedProfileSig = nil
            let empty = MenuProfileSnapshot(globalChoices: [], defaultGlobalTarget: nil, allGroups: [], visibleGroups: [])
            cachedProfileSnapshot = empty
            return empty
        }

        var stats: [FileStatSig] = [primaryStat]
        if let idxStat = statSig(for: ProfileCatalog.indexFile) {
            stats.append(idxStat)
        }
        for addon in enabledAddons {
            if let aStat = statSig(for: ProfileCatalog.addonURL(for: addon.id)) {
                stats.append(aStat)
            }
        }
        let sig = ProfileFileSig(
            activeID: activeID,
            enabledAddonIDs: enabledAddons.map(\.id),
            stats: stats
        )
        if sig == cachedProfileSig {
            return cachedProfileSnapshot
        }

        guard let text = try? String(contentsOf: primaryURL, encoding: .utf8) else {
            return MenuProfileSnapshot(globalChoices: [], defaultGlobalTarget: nil, allGroups: [], visibleGroups: [])
        }
        let raw = ProfileCodec.parse(text)
        var effective = raw.expanded { _, providerURL in ProxyProviderLoader.cached(url: providerURL) }
        for addon in enabledAddons {
            guard let addonText = ProfileCatalog.readAddon(addon.id),
                  !addonText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { continue }
            let addonProfile = ProfileCodec.parse(addonText)
            if !addonProfile.isEmpty {
                effective = effective.merging(addon: addonProfile).profile
            }
        }

        var seen = Set<String>()
        var choices: [String] = []
        for name in effective.proxyGroups.map(\.name) + effective.proxies.map(\.name) {
            if seen.insert(name).inserted { choices.append(name) }
        }
        let visibleGroups = effective.proxyGroups.filter { !$0.hidden && !$0.proxies.isEmpty }
        let result = MenuProfileSnapshot(
            globalChoices: choices,
            defaultGlobalTarget: effective.defaultGlobalProxyTarget,
            allGroups: effective.proxyGroups,
            visibleGroups: visibleGroups
        )
        cachedProfileSig = sig
        cachedProfileSnapshot = result
        return result
    }
}
