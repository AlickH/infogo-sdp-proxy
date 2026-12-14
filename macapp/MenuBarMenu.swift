import AppKit
import FlameShared
import Combine
import Foundation
import Darwin
import Network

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
        if ms < 0 { return NSColor(srgbRed: 0.90, green: 0.26, blue: 0.24, alpha: 1) }
        if ms < 100 { return NSColor(srgbRed: 0.18, green: 0.70, blue: 0.35, alpha: 1) }
        if ms < 300 { return NSColor(srgbRed: 0.95, green: 0.56, blue: 0.12, alpha: 1) }
        return NSColor(srgbRed: 0.90, green: 0.26, blue: 0.24, alpha: 1)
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

    private static var pillCache: [Int: NSImage] = [:]

    /// 供带子菜单的标准 NSMenuItem 使用：在 attributedTitle 里用 NSTextAttachment 渲染圆角矩形胶囊。
    /// 预先光栅化为 2x 位图并按延迟缓存，避免 macOS 菜单展开态下懒绘制 NSImage 刷新丢帧/变空。
    static func pillImage(for ms: Int) -> NSImage {
        let key = ms < 0 ? -1 : ms
        if let cached = pillCache[key] { return cached }
        let size = pillSize(for: ms)
        let scale: CGFloat = 2
        let img = NSImage(size: size)
        if let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: max(1, Int(ceil(size.width * scale))),
            pixelsHigh: max(1, Int(ceil(size.height * scale))),
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) {
            rep.size = size
            NSGraphicsContext.saveGraphicsState()
            if let ctx = NSGraphicsContext(bitmapImageRep: rep) {
                NSGraphicsContext.current = ctx
                drawPill(ms: ms, in: NSRect(origin: .zero, size: size))
            }
            NSGraphicsContext.restoreGraphicsState()
            img.addRepresentation(rep)
        }
        img.isTemplate = false
        if pillCache.count > 256 { pillCache.removeAll(keepingCapacity: true) }
        pillCache[key] = img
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

    /// 全局唯一当前悬停行：长子菜单滚动时 AppKit 经常漏发 mouseExited，
    /// 由全局弱引用保证任意时刻最多只有一行高亮，绝不出现滚动多行蓝底残影。
    @MainActor private static weak var activeHoveredRow: MenuStayOpenRowView?

    @MainActor static func clearActiveHover() {
        activeHoveredRow?.clearHover()
        activeHoveredRow = nil
    }

    @MainActor private func clearHover() {
        if Self.activeHoveredRow === self {
            Self.activeHoveredRow = nil
        }
        if isHovered {
            isHovered = false
            needsDisplay = true
        }
    }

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
        var changed = false
        if let title, self.title != title {
            self.title = title
            changed = true
        }
        if let isChecked, self.isChecked != isChecked {
            self.isChecked = isChecked
            changed = true
        }
        if let isEnabled, self.isEnabled != isEnabled {
            self.isEnabled = isEnabled
            if !isEnabled { clearHover() }
            changed = true
        }
        if let latencyMs, self.latencyMs != latencyMs {
            self.latencyMs = latencyMs
            changed = true
        }
        if changed { needsDisplay = true }
    }

    override func viewWillMove(toWindow newWindow: NSWindow?) {
        super.viewWillMove(toWindow: newWindow)
        if newWindow == nil {
            clearHover()
        }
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
        if isHovered {
            if let win = window {
                let pt = convert(win.mouseLocationOutsideOfEventStream, from: nil)
                if !visibleRect.contains(pt) {
                    clearHover()
                }
            } else {
                clearHover()
            }
        }
    }

    override func mouseEntered(with event: NSEvent) {
        guard isEnabled else { return }
        if Self.activeHoveredRow !== self {
            Self.activeHoveredRow?.clearHover()
            Self.activeHoveredRow = self
        }
        if !isHovered {
            isHovered = true
            needsDisplay = true
        }
    }

    override func mouseExited(with event: NSEvent) {
        clearHover()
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

        // 抓包默认不开启：主进程启动时重置持久化的抓包开关，避免上次未关闭的抓包在重启后自动恢复。
        if MITMSettings.isCaptureEnabled {
            MITMSettings.setCaptureEnabled(false)
        }
        MergedVPN.shared.restore(allowAutoStart: openUIOnLaunch)
        PolicySwitchNotifier.shared.start()
        HelperGatewayStore.shared.wakeHelperIfInstalled()
        ProfileStore.shared.load()
        FlameAppControlServer.shared.start()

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
        FlameAppControlServer.shared.stop()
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
    private var liveAppliedLatencyTags: [ObjectIdentifier: (title: String, ms: Int?)] = [:]

    private func applyLatencyTag(to item: NSMenuItem, baseTitle: String, ms: Int?) {
        let key = ObjectIdentifier(item)
        if let prev = liveAppliedLatencyTags[key], prev.title == baseTitle, prev.ms == ms {
            return
        }
        liveAppliedLatencyTags[key] = (baseTitle, ms)
        let menuFont = NSFont.menuFont(ofSize: 0)
        guard let ms else {
            // 始终走 attributedTitle 路径，避免在展开态 NSMenu 上把 attributedTitle
            // 在非空与 nil 之间切换导致 macOS 菜单项文字渲染丢失（整行空白）。
            item.attributedTitle = NSAttributedString(
                string: baseTitle,
                attributes: [.font: menuFont]
            )
            return
        }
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
            let target = picked ?? group.proxies.first ?? "未选"
            subtitle = "手动选择：\(target)"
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
            guard let self else { return }
            if self.latencies != result {
                self.latencies = result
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
        MenuStayOpenRowView.clearActiveHover()
        liveMemberRows.removeAll()
        liveGroupItems.removeAll()
        liveGroupMemberRows.removeAll()
        liveGroupAutoRows.removeAll()
        liveGroupProbeRows.removeAll()
        liveProbeAllRow = nil
        liveGroupsParentItem = nil
        liveGlobalRows.removeAll()
        liveGlobalParentItem = nil
        liveAppliedLatencyTags.removeAll()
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
        for (gIdx, group) in MainSection.groups.enumerated() {
            if gIdx > 0 { navMenu.addItem(.separator()) }
            addSectionHeader(group.title, to: navMenu)
            for section in group.sections {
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
            self.latencies = result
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
            self.latencies = result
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

// MARK: - 主 App 本地控制面（供 flame-mcp / 本地脚本控制隧道、Profile、规则与通用设置）

/// 常驻在菜单栏主进程中的仅回环 HTTP 控制面（`127.0.0.1:<externalControllerPort + 1>`）。
/// 复用与 NE `ExternalController` 相同的 Bearer Secret；即使 VPN 隧道已停止（NE 退出），
/// 本服务依然存活，从而支持远程启动隧道、切换 Profile、更新订阅、动态改分流规则与通用设置。
final class FlameAppControlServer: @unchecked Sendable {
    static let shared = FlameAppControlServer()

    private let queue = DispatchQueue(label: "com.alick.flame.app-control", qos: .utility)
    private var listener: NWListener?
    private var boundPort: UInt16 = 0
    private var currentSecret: String = ""
    private var started = false
    private var reloadTimer: DispatchSourceTimer?

    private init() {}

    func start() {
        queue.async { [weak self] in
            guard let self, !self.started else { return }
            self.started = true
            self.reconcileListener()

            CFNotificationCenterAddObserver(
                CFNotificationCenterGetDarwinNotifyCenter(),
                Unmanaged.passUnretained(self).toOpaque(),
                { _, observer, _, _, _ in
                    guard let observer else { return }
                    let server = Unmanaged<FlameAppControlServer>.fromOpaque(observer).takeUnretainedValue()
                    server.queue.async { server.reconcileListener() }
                },
                MergedTunnel.routingChangedNotification as CFString,
                nil,
                .deliverImmediately
            )

            let timer = DispatchSource.makeTimerSource(queue: self.queue)
            timer.schedule(deadline: .now() + 5, repeating: 5)
            timer.setEventHandler { [weak self] in self?.reconcileListener() }
            timer.resume()
            self.reloadTimer = timer
        }
    }

    func stop() {
        queue.async { [weak self] in
            guard let self else { return }
            self.reloadTimer?.cancel()
            self.reloadTimer = nil
            self.listener?.cancel()
            self.listener = nil
            self.boundPort = 0
            self.started = false
        }
    }

    private func desiredEndpoint() -> (port: UInt16, secret: String)? {
        let cfg = SharedStore.readConfig() ?? [:]
        let rawAddr = (cfg["externalController"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let rawSecret = (cfg["externalControllerSecret"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !rawAddr.isEmpty else { return nil }
        let ec = MergedTunnel.parseHTTPAPI(rawAddr)
        let addr = ec.address.isEmpty ? rawAddr : ec.address
        let secret = rawSecret.isEmpty ? ec.secret : rawSecret
        guard let colon = addr.lastIndex(of: ":"),
              let nePort = UInt16(addr[addr.index(after: colon)...]),
              nePort > 0, nePort < 65535 else {
            return nil
        }
        return (nePort &+ 1, secret)
    }

    private func reconcileListener() {
        Task { @MainActor in
            FlameAgentSkillManager.shared.syncInstalledRuntimeConfigs()
        }
        guard let desired = desiredEndpoint() else {
            if listener != nil {
                listener?.cancel()
                listener = nil
                boundPort = 0
                currentSecret = ""
            }
            return
        }
        currentSecret = desired.secret
        if boundPort == desired.port, listener != nil { return }

        listener?.cancel()
        listener = nil
        boundPort = 0

        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: desired.port)!
        )
        do {
            let l = try NWListener(using: params)
            l.newConnectionHandler = { [weak self] conn in
                self?.handleConnection(conn)
            }
            l.stateUpdateHandler = { state in
                if case .failed(let err) = state {
                    NSLog("[FlameAppControl] listener failed: %@", err.localizedDescription)
                }
            }
            l.start(queue: queue)
            listener = l
            boundPort = desired.port
            NSLog("[FlameAppControl] listening on 127.0.0.1:%u", desired.port)
        } catch {
            NSLog("[FlameAppControl] start error: %@", error.localizedDescription)
        }
    }

    private func handleConnection(_ conn: NWConnection) {
        conn.start(queue: queue)
        receiveHTTP(conn: conn, buffer: Data())
    }

    private func receiveHTTP(conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self else { conn.cancel(); return }
            if error != nil { conn.cancel(); return }
            var buf = buffer
            if let data { buf.append(data) }
            if buf.count > 1_048_576 {
                self.sendJSON(conn: conn, status: 413, object: ["message": "Payload too large"])
                return
            }
            let sep = Data([13, 10, 13, 10])
            if let range = buf.range(of: sep) {
                let headerData = buf[..<range.lowerBound]
                let bodyStart = range.upperBound
                let headerStr = String(data: headerData, encoding: .utf8) ?? ""
                let lines = headerStr.components(separatedBy: "\r\n")
                var contentLength = 0
                var headers: [String: String] = [:]
                for line in lines.dropFirst() {
                    if let idx = line.firstIndex(of: ":") {
                        let k = line[..<idx].trimmingCharacters(in: .whitespaces).lowercased()
                        let v = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
                        headers[k] = v
                        if k == "content-length", let n = Int(v) { contentLength = max(0, n) }
                    }
                }
                if buf.count - bodyStart >= contentLength {
                    let reqLine = lines.first ?? ""
                    let parts = reqLine.split(separator: " ")
                    let method = parts.count > 0 ? String(parts[0]).uppercased() : "GET"
                    let rawTarget = parts.count > 1 ? String(parts[1]) : "/"
                    let body = contentLength > 0 ? Data(buf[bodyStart..<(bodyStart + contentLength)]) : Data()
                    self.dispatch(method: method, rawTarget: rawTarget, headers: headers, body: body, conn: conn)
                    return
                }
            }
            if isComplete {
                conn.cancel()
            } else {
                self.receiveHTTP(conn: conn, buffer: buf)
            }
        }
    }

    private func sendJSON(conn: NWConnection, status: Int, object: Any) {
        let body = (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
        let reason: String = {
            switch status {
            case 200: return "OK"
            case 204: return "No Content"
            case 400: return "Bad Request"
            case 401: return "Unauthorized"
            case 404: return "Not Found"
            case 405: return "Method Not Allowed"
            case 413: return "Payload Too Large"
            default: return "Error"
            }
        }()
        let head = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var payload = Data(head.utf8)
        payload.append(body)
        conn.send(content: payload, completion: .contentProcessed { _ in
            conn.cancel()
        })
    }

    private func isAuthorized(headers: [String: String], query: [String: String]) -> Bool {
        let secret = currentSecret
        if secret.isEmpty { return true }
        if let auth = headers["authorization"] {
            if auth == "Bearer \(secret)" || auth == secret { return true }
        }
        if query["token"] == secret { return true }
        return false
    }

    private func dispatch(method: String,
                          rawTarget: String,
                          headers: [String: String],
                          body: Data,
                          conn: NWConnection) {
        let comps = URLComponents(string: "http://127.0.0.1" + rawTarget)
        let path = comps?.path ?? rawTarget
        var query: [String: String] = [:]
        for item in comps?.queryItems ?? [] {
            query[item.name] = item.value ?? ""
        }
        guard isAuthorized(headers: headers, query: query) else {
            sendJSON(conn: conn, status: 401, object: ["message": "Unauthorized"])
            return
        }

        let jsonBody: [String: Any]
        if body.isEmpty {
            jsonBody = [:]
        } else if let obj = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] {
            jsonBody = obj
        } else {
            sendJSON(conn: conn, status: 400, object: ["message": "Invalid JSON body"])
            return
        }

        switch (method, path) {
        case ("GET", "/app/tunnel"):
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                let vpn = MergedVPN.shared
                let idx = ProfileCatalog.loadIndex()
                let activeID = idx?.activeID ?? ProfileStore.shared.activeID
                let activeName = idx?.entries.first(where: { $0.id == activeID })?.name ?? ""
                let iso = ISO8601DateFormatter()
                var resp: [String: Any] = [
                    "on": vpn.on,
                    "status": vpn.statusText,
                    "routing_mode": vpn.routingMode.rawValue,
                    "takeover_mode": vpn.takeoverMode.rawValue,
                    "on_demand": vpn.onDemand,
                    "active_profile_id": activeID,
                    "active_profile_name": activeName,
                ]
                if let d = vpn.connectedDate { resp["connected_at"] = iso.string(from: d) }
                self.sendJSON(conn: conn, status: 200, object: resp)
            }

        case ("POST", "/app/tunnel"):
            let action = (jsonBody["action"] as? String)?.lowercased() ?? ""
            guard action == "start" || action == "stop" || action == "restart" else {
                sendJSON(conn: conn, status: 400, object: ["message": "action 仅支持 start、stop 或 restart"])
                return
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                let vpn = MergedVPN.shared
                switch action {
                case "start":
                    vpn.setWanted(true)
                case "stop":
                    vpn.setWanted(false)
                case "restart":
                    vpn.setWanted(false)
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
                        MergedVPN.shared.setWanted(true)
                    }
                default:
                    break
                }
                self.sendJSON(conn: conn, status: 200, object: [
                    "ok": true,
                    "action": action,
                    "status": vpn.statusText,
                ])
            }

        case ("GET", "/app/profiles"):
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                let idx = ProfileCatalog.loadIndex()
                let entries = idx?.entries ?? ProfileStore.shared.entries
                let activeID = idx?.activeID ?? ProfileStore.shared.activeID
                let iso = ISO8601DateFormatter()
                let list: [[String: Any]] = entries.map { e in
                    [
                        "id": e.id,
                        "name": e.name,
                        "mode": e.mode.rawValue,
                        "url": e.url,
                        "updated_at": iso.string(from: e.updatedAt),
                        "active": e.id == activeID,
                    ]
                }
                self.sendJSON(conn: conn, status: 200, object: [
                    "active_id": activeID,
                    "count": list.count,
                    "profiles": list,
                ])
            }

        case ("POST", "/app/profiles/switch"):
            let reqID = (jsonBody["id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let reqName = (jsonBody["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard !reqID.isEmpty || !reqName.isEmpty else {
                sendJSON(conn: conn, status: 400, object: ["message": "请提供目标 Profile 的 id 或 name"])
                return
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                let store = ProfileStore.shared
                store.load()
                let entries = ProfileCatalog.loadIndex()?.entries ?? store.entries
                guard let target = entries.first(where: {
                    (!reqID.isEmpty && $0.id == reqID) ||
                    (!reqName.isEmpty && $0.name.caseInsensitiveCompare(reqName) == .orderedSame)
                }) else {
                    self.sendJSON(conn: conn, status: 404, object: ["message": "未找到匹配的 Profile"])
                    return
                }
                if target.id == store.activeID {
                    self.sendJSON(conn: conn, status: 200, object: [
                        "ok": true,
                        "switched": false,
                        "active_id": target.id,
                        "name": target.name,
                    ])
                    return
                }
                let ok = store.switchTo(target.id)
                if ok {
                    self.sendJSON(conn: conn, status: 200, object: [
                        "ok": true,
                        "switched": true,
                        "active_id": target.id,
                        "name": target.name,
                    ])
                } else {
                    self.sendJSON(conn: conn, status: 400, object: ["message": "切换 Profile 失败（文件不存在或无法读取）"])
                }
            }

        case ("POST", "/app/profiles/update-subscription"):
            let reqID = (jsonBody["id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let refreshProviders = (jsonBody["refresh_providers"] as? Bool) ?? true
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                let store = ProfileStore.shared
                store.load()
                let targetID = reqID.isEmpty ? store.activeID : reqID
                let entries = ProfileCatalog.loadIndex()?.entries ?? store.entries
                guard let entry = entries.first(where: { $0.id == targetID }) else {
                    self.sendJSON(conn: conn, status: 404, object: ["message": "未找到 Profile：\(targetID)"])
                    return
                }
                if refreshProviders {
                    store.refreshProviders()
                }
                if entry.mode == .subscription {
                    store.fetchSubscription(id: entry.id) { ok in
                        self.sendJSON(conn: conn, status: ok ? 200 : 500, object: [
                            "ok": ok,
                            "id": entry.id,
                            "name": entry.name,
                            "refreshed_providers": refreshProviders,
                        ])
                    }
                } else {
                    self.sendJSON(conn: conn, status: 200, object: [
                        "ok": true,
                        "id": entry.id,
                        "name": entry.name,
                        "note": "该 Profile 为本地配置，已触发外部 proxy-providers 刷新",
                        "refreshed_providers": refreshProviders,
                    ])
                }
            }

        case ("GET", "/app/rules"):
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                let store = ProfileStore.shared
                store.load()
                let idx = ProfileCatalog.loadIndex()
                let activeID = idx?.activeID ?? store.activeID
                let isSub = idx?.entries.first(where: { $0.id == activeID })?.mode == .subscription
                let rawText = ProfileCatalog.read(activeID) ?? store.text
                let parsed = ProfileCodec.parse(rawText)
                let items: [[String: Any]] = parsed.rules.enumerated().map { (i, line) in
                    let disabled = line.hasPrefix("#!disabled ")
                    return [
                        "index": i,
                        "rule": disabled ? String(line.dropFirst("#!disabled ".count)) : line,
                        "raw": line,
                        "disabled": disabled,
                    ]
                }
                self.sendJSON(conn: conn, status: 200, object: [
                    "active_profile_id": activeID,
                    "read_only": isSub,
                    "count": items.count,
                    "rules": items,
                ])
            }

        case ("POST", "/app/rules"):
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                let result = self.handleRuleMutation(jsonBody)
                self.sendJSON(conn: conn, status: result.status, object: result.body)
            }

        case ("GET", "/app/general"):
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                let store = ProfileStore.shared
                store.load()
                let idx = ProfileCatalog.loadIndex()
                let activeID = idx?.activeID ?? store.activeID
                let isSub = idx?.entries.first(where: { $0.id == activeID })?.mode == .subscription
                let rawText = ProfileCatalog.read(activeID) ?? store.text
                let g = ProfileCodec.parse(rawText).general
                self.sendJSON(conn: conn, status: 200, object: Self.serializeGeneral(g, activeID: activeID, readOnly: isSub))
            }

        case ("PATCH", "/app/general"):
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                let result = self.handleGeneralPatch(jsonBody)
                self.sendJSON(conn: conn, status: result.status, object: result.body)
            }

        default:
            sendJSON(conn: conn, status: 404, object: ["message": "Not Found"])
        }
    }

    @MainActor
    private func handleRuleMutation(_ body: [String: Any]) -> (status: Int, body: [String: Any]) {
        let store = ProfileStore.shared
        store.load()
        let idx = ProfileCatalog.loadIndex()
        let activeID = idx?.activeID ?? store.activeID
        if idx?.entries.first(where: { $0.id == activeID })?.mode == .subscription {
            return (400, ["message": "当前激活配置为订阅档案，不支持直接修改原文；请先切换到本地配置"])
        }
        guard let rawText = ProfileCatalog.read(activeID) else {
            return (404, ["message": "无法读取当前 Profile 文件"])
        }
        var profile = ProfileCodec.parse(rawText)
        let action = (body["action"] as? String)?.lowercased() ?? ""

        switch action {
        case "add":
            guard let rule = (body["rule"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !rule.isEmpty else {
                return (400, ["message": "add 操作缺少必填参数 rule"])
            }
            guard ProfileRule.parse(rule) != nil else {
                return (400, ["message": "无法解析的规则语法：\(rule)"])
            }
            let disabled = (body["enabled"] as? Bool) == false
            let line = disabled ? "#!disabled \(rule)" : rule
            let insertIndex: Int
            if let posInt = body["index"] as? Int {
                insertIndex = max(0, min(posInt, profile.rules.count))
            } else if let posStr = (body["position"] as? String)?.lowercased(), posStr == "bottom" {
                // 默认插在 MATCH / FINAL 兜底规则之前，避免新规则不可达
                if let matchIdx = profile.rules.firstIndex(where: {
                    let clean = $0.hasPrefix("#!disabled ") ? String($0.dropFirst("#!disabled ".count)) : $0
                    let upper = clean.uppercased()
                    return upper.hasPrefix("MATCH,") || upper.hasPrefix("FINAL,")
                }) {
                    insertIndex = matchIdx
                } else {
                    insertIndex = profile.rules.count
                }
            } else {
                insertIndex = 0
            }
            profile.rules.insert(line, at: insertIndex)
            let updatedText = ProfileCodec.serialize(profile, matching: rawText)
            store.replace(text: updatedText, profileID: activeID)
            MergedVPN.shared.applyConfigLive()
            return (200, ["ok": true, "action": "add", "index": insertIndex, "rule": line, "total": profile.rules.count])

        case "update":
            guard let i = body["index"] as? Int, i >= 0, i < profile.rules.count else {
                return (400, ["message": "update 操作需要有效的 index（0..<\(profile.rules.count)）"])
            }
            guard let rule = (body["rule"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !rule.isEmpty else {
                return (400, ["message": "update 操作缺少必填参数 rule"])
            }
            guard ProfileRule.parse(rule) != nil else {
                return (400, ["message": "无法解析的规则语法：\(rule)"])
            }
            let wasDisabled = profile.rules[i].hasPrefix("#!disabled ")
            let disabled = (body["enabled"] as? Bool).map { !$0 } ?? wasDisabled
            let line = disabled ? "#!disabled \(rule)" : rule
            profile.rules[i] = line
            let updatedText = ProfileCodec.serialize(profile, matching: rawText)
            store.replace(text: updatedText, profileID: activeID)
            MergedVPN.shared.applyConfigLive()
            return (200, ["ok": true, "action": "update", "index": i, "rule": line, "total": profile.rules.count])

        case "toggle":
            guard let i = body["index"] as? Int, i >= 0, i < profile.rules.count else {
                return (400, ["message": "toggle 操作需要有效的 index（0..<\(profile.rules.count)）"])
            }
            let current = profile.rules[i]
            let isDisabled = current.hasPrefix("#!disabled ")
            let clean = isDisabled ? String(current.dropFirst("#!disabled ".count)) : current
            let wantEnabled = (body["enabled"] as? Bool) ?? isDisabled
            let next = wantEnabled ? clean : "#!disabled \(clean)"
            profile.rules[i] = next
            let updatedText = ProfileCodec.serialize(profile, matching: rawText)
            store.replace(text: updatedText, profileID: activeID)
            MergedVPN.shared.applyConfigLive()
            return (200, ["ok": true, "action": "toggle", "index": i, "enabled": wantEnabled, "rule": next])

        case "delete":
            let removed: String
            let removedIdx: Int
            if let i = body["index"] as? Int, i >= 0, i < profile.rules.count {
                removed = profile.rules.remove(at: i)
                removedIdx = i
            } else if let targetRule = (body["rule"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !targetRule.isEmpty,
                      let i = profile.rules.firstIndex(where: {
                          $0 == targetRule || $0 == "#!disabled \(targetRule)"
                      }) {
                removed = profile.rules.remove(at: i)
                removedIdx = i
            } else {
                return (400, ["message": "delete 操作需要提供有效的 index 或匹配的 rule"])
            }
            let updatedText = ProfileCodec.serialize(profile, matching: rawText)
            store.replace(text: updatedText, profileID: activeID)
            MergedVPN.shared.applyConfigLive()
            return (200, ["ok": true, "action": "delete", "index": removedIdx, "removed": removed, "total": profile.rules.count])

        default:
            return (400, ["message": "不支持的 action：\(action)，仅支持 add / update / toggle / delete"])
        }
    }

    private static func serializeGeneral(_ g: Profile.GeneralSettings, activeID: String, readOnly: Bool) -> [String: Any] {
        var out: [String: Any] = [
            "active_profile_id": activeID,
            "read_only": readOnly,
            "dns_server": g.dnsServers,
            "encrypted_dns_server": g.encryptedDNSServers,
            "skip_proxy": g.skipProxy,
            "tun_excluded_routes": g.tunExcludedRoutes,
            "tun_included_routes": g.tunIncludedRoutes,
        ]
        if let v = g.logLevel { out["log_level"] = v }
        if let v = g.ipv6 { out["ipv6"] = v }
        if let v = g.ipv6VIF { out["ipv6_vif"] = v }
        if let v = g.httpListen { out["http_listen"] = v }
        if let v = g.socks5Listen { out["socks5_listen"] = v }
        if let v = g.allowWiFiAccess { out["allow_wifi_access"] = v }
        if let v = g.httpAPI { out["http_api"] = v }
        if let v = g.httpAPIWebDashboard { out["http_api_web_dashboard"] = v }
        if let v = g.httpAPITLS { out["http_api_tls"] = v }
        if let v = g.blockQUICMode { out["block_quic_mode"] = v }
        if let v = g.proxyTestURL { out["proxy_test_url"] = v }
        if let v = g.internetTestURL { out["internet_test_url"] = v }
        if let v = g.testTimeout { out["test_timeout"] = v }
        if let v = g.takeoverMode { out["takeover_mode"] = v }
        if let v = g.findProcessMode { out["find_process_mode"] = v }
        if let v = g.tcpConcurrent { out["tcp_concurrent"] = v }
        if let v = g.icmpForwarding { out["icmp_forwarding"] = v }
        if let v = g.interfaceName { out["interface_name"] = v }
        return out
    }

    @MainActor
    private func handleGeneralPatch(_ body: [String: Any]) -> (status: Int, body: [String: Any]) {
        let store = ProfileStore.shared
        store.load()
        let idx = ProfileCatalog.loadIndex()
        let activeID = idx?.activeID ?? store.activeID
        if idx?.entries.first(where: { $0.id == activeID })?.mode == .subscription {
            return (400, ["message": "当前激活配置为订阅档案，不支持直接修改通用设置；请先切换到本地配置"])
        }
        guard let rawText = ProfileCatalog.read(activeID) else {
            return (404, ["message": "无法读取当前 Profile 文件"])
        }
        var profile = ProfileCodec.parse(rawText)
        var changed = false

        if let v = body["log_level"] as? String {
            guard let norm = Profile.GeneralSettings.normalizeLogLevel(v) else {
                return (400, ["message": "无效的 log_level：\(v)"])
            }
            profile.general.logLevel = norm; changed = true
        }
        if let v = body["ipv6"] as? Bool { profile.general.ipv6 = v; changed = true }
        if let v = body["ipv6_vif"] as? String {
            guard let norm = Profile.GeneralSettings.normalizeIPv6VIF(v) else {
                return (400, ["message": "无效的 ipv6_vif：\(v)"])
            }
            profile.general.ipv6VIF = norm; changed = true
        }
        if let v = body["allow_wifi_access"] as? Bool { profile.general.allowWiFiAccess = v; changed = true }
        if let v = body["http_api_web_dashboard"] as? Bool { profile.general.httpAPIWebDashboard = v; changed = true }
        if let v = body["http_api_tls"] as? Bool { profile.general.httpAPITLS = v; changed = true }
        if let v = body["block_quic_mode"] as? String { profile.general.blockQUICMode = v.isEmpty ? nil : v; changed = true }
        if let v = body["proxy_test_url"] as? String { profile.general.proxyTestURL = v.isEmpty ? nil : v; changed = true }
        if let v = body["internet_test_url"] as? String { profile.general.internetTestURL = v.isEmpty ? nil : v; changed = true }
        if let v = body["test_timeout"] as? Int { profile.general.testTimeout = v; changed = true }
        if let v = body["takeover_mode"] as? String { profile.general.takeoverMode = v.isEmpty ? nil : v; changed = true }
        if let v = body["find_process_mode"] as? String { profile.general.findProcessMode = v.isEmpty ? nil : v; changed = true }
        if let v = body["tcp_concurrent"] as? Bool { profile.general.tcpConcurrent = v; changed = true }
        if let v = body["icmp_forwarding"] as? Bool { profile.general.icmpForwarding = v; changed = true }
        if let v = body["interface_name"] as? String { profile.general.interfaceName = v.isEmpty ? nil : v; changed = true }
        if let v = body["dns_server"] as? [String] { profile.general.dnsServers = v; changed = true }
        if let v = body["encrypted_dns_server"] as? [String] { profile.general.encryptedDNSServers = v; changed = true }
        if let v = body["skip_proxy"] as? [String] { profile.general.skipProxy = v; changed = true }
        if let v = body["tun_excluded_routes"] as? [String] { profile.general.tunExcludedRoutes = v; changed = true }
        if let v = body["tun_included_routes"] as? [String] { profile.general.tunIncludedRoutes = v; changed = true }

        guard changed else {
            return (400, ["message": "未提供任何支持的通用设置字段"])
        }
        let updatedText = ProfileCodec.serialize(profile, matching: rawText)
        store.replace(text: updatedText, profileID: activeID)
        MergedVPN.shared.applyConfigLive()
        return (200, Self.serializeGeneral(profile.general, activeID: activeID, readOnly: false))
    }
}
