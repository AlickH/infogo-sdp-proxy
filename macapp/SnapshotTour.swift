import SwiftUI
import FlameShared
import AppKit

/// 进程内窗口快照 + 分页巡览。
///
/// **为什么需要它**：屏幕锁定后系统不再提供窗口内容，`screencapture`
/// 只能拿到锁屏界面。但 App 自己的视图层级还在，可以直接把 NSView
/// 渲染成位图——这条路不经过屏幕合成，锁屏状态下也能出图。
///
/// 触发方式：`touch /tmp/sdp_shot_request`。App 每 0.4 秒看一次，
/// 发现就依次切到各个页面、打开关键 sheet，逐张把窗口渲染成 PNG
/// 写到 `/tmp/sdp_shots/`。
///
/// 这是调试设施，只在用户主动触发时运行，不影响正常使用。
@MainActor
final class SnapshotTour: ObservableObject {
    static let shared = SnapshotTour()

    /// 由巡览驱动的主窗口页面
    @Published var section: MainSection?
    /// 驱动「配置列表」sheet
    @Published var showProfileList = false
    /// 驱动「配置编辑」sheet
    @Published var showProfileEditor = false
    /// 驱动「解密抓包」二级页面（设置 → 解密抓包）
    @Published var captureRoute = false
    /// 代理页的折叠态：true 时两个区块都收成横向滚动
    @Published var proxiesFold: Bool?
    /// 规则页的作用域（"rules" / "providers"），同上
    @Published var rulesScope: String?
    /// 策略组详情的组名；非空时策略页打开该组的 sheet
    @Published var policyGroup: String?
    /// 策略页的折叠态
    @Published var policyFold: Bool?

    // 沙箱进程读不到任意 /tmp 路径，放 App Group 容器里
    private static var containerDir: String {
        SharedStore.fileURL("snapshot")?.deletingLastPathComponent().path ?? ""
    }
    private static var triggerPath: String { containerDir + "/snapshot.request" }
    private static var outDir: String { containerDir + "/snapshots" }
    private var timer: Timer?
    private var running = false

    func start() {
        #if !DEBUG
        guard ProcessInfo.processInfo.environment["FLAME_SNAPSHOT_TOUR"] == "1" else { return }
        #endif
        guard timer == nil else { return }
        timer = Timer.scheduledTimer(withTimeInterval: 0.4, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                // 只打开编辑器、不进快照模式：用于检查真实材质
                let editorOnly = Self.containerDir + "/editor.request"
                if FileManager.default.fileExists(atPath: editorOnly) {
                    try? FileManager.default.removeItem(atPath: editorOnly)
                    self.section = .settings
                    self.showProfileEditor = true
                    return
                }
                guard FileManager.default.fileExists(atPath: Self.triggerPath) else { return }
                try? FileManager.default.removeItem(atPath: Self.triggerPath)
                self.run()
            }
        }
        log("就绪，触发文件：\(Self.triggerPath)")
    }

    // MARK: - 巡览

    private func run() {
        guard !running else { return }
        running = true
        try? FileManager.default.createDirectory(atPath: Self.outDir,
                                                 withIntermediateDirectories: true)
        log("开始巡览")
        // 设置页整段表单远高于默认窗口，截图前临时放大窗口；抓包页按常规
        // 尺寸截，否则 HSplitView 会被拉变形。cacheDisplay 渲染 contentView，
        // 不受屏幕尺寸限制。
        log("截图窗口策略：设置页 980x2200，其余 843x612")

        // (延迟, 动作, 要截的名字)；动作与截图分开排，给 SwiftUI 一次
        // 重新布局的机会，否则截到的是上一页
        var steps: [(Double, () -> Void, String?)] = []
        var t = 0.2

        for s in MainSection.topLevel {
            let largeWindow = s == .settings
            steps.append((t, { SnapshotTour.shared.section = s
                               Self.resizeWindows(large: largeWindow) }, nil))
            t += 0.7
            steps.append((t, {}, "\(s.rawValue)"))
            t += 0.5
            if largeWindow {
                steps.append((t, { Self.resizeWindows(large: false) }, nil))
                t += 0.4
            }
        }

        // 策略页两个区块的展开 / 折叠各截一张
        steps.append((t, { SnapshotTour.shared.section = .policy
                           SnapshotTour.shared.policyFold = false }, nil))
        t += 0.8
        steps.append((t, {}, "policy-expanded"))
        t += 0.4
        steps.append((t, { SnapshotTour.shared.policyFold = true }, nil))
        t += 0.6
        steps.append((t, {}, "policy-folded"))
        t += 0.4
        steps.append((t, { SnapshotTour.shared.policyFold = false }, nil))
        t += 0.4

        // 策略组详情 sheet：成员网格与选中态
        steps.append((t, { SnapshotTour.shared.section = .policy
                           SnapshotTour.shared.policyGroup =
                               ProfileStore.shared.effective.proxyGroups.first(where: {
                                   !$0.proxies.isEmpty
                               })?.name }, nil))
        t += 1.0
        steps.append((t, {}, "policy-group"))
        t += 0.5
        steps.append((t, { SnapshotTour.shared.policyGroup = nil }, nil))
        t += 0.5

        // 代理页两个区块的展开 / 折叠各截一张
        steps.append((t, { SnapshotTour.shared.section = .proxies
                           SnapshotTour.shared.proxiesFold = false }, nil))
        t += 0.8
        steps.append((t, {}, "proxies-expanded"))
        t += 0.4
        steps.append((t, { SnapshotTour.shared.proxiesFold = true }, nil))
        t += 0.6
        steps.append((t, {}, "proxies-folded"))
        t += 0.4
        steps.append((t, { SnapshotTour.shared.proxiesFold = false }, nil))
        t += 0.4

        steps.append((t, { SnapshotTour.shared.section = .rules
                           SnapshotTour.shared.rulesScope = "providers" }, nil))
        t += 0.8
        steps.append((t, {}, "rules-providers"))
        t += 0.4
        steps.append((t, { SnapshotTour.shared.rulesScope = "rules" }, nil))
        t += 0.4

        // 解密抓包二级页：会话列表 + 事务详情（需要容器里已有会话）
        steps.append((t, { SnapshotTour.shared.captureRoute = true }, nil))
        t += 0.9
        steps.append((t, {}, "capture"))
        t += 0.5
        steps.append((t, { SnapshotTour.shared.captureRoute = false }, nil))
        t += 0.5

        // 配置列表 sheet
        steps.append((t, { SnapshotTour.shared.section = .settings
                           SnapshotTour.shared.showProfileList = true }, nil))
        t += 1.0
        steps.append((t, {}, "profile-list"))
        t += 0.4
        steps.append((t, { SnapshotTour.shared.showProfileList = false }, nil))
        t += 0.6

        // 配置编辑（YAML 编辑器）
        steps.append((t, { SnapshotTour.shared.showProfileEditor = true }, nil))
        t += 1.0
        steps.append((t, {}, "profile-editor"))
        // 结尾不关编辑器：留着手动滚动、截滚动遮罩
        t += 0.5

        for (delay, action, name) in steps {
            DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
                action()
                if let name { self.capture(name) }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + t) {
            self.running = false
            self.log("巡览完成，输出目录 \(Self.outDir)")
        }
    }

    /// 截图窗口尺寸：大窗口让设置页的表单完整入镜，常规窗口避免分栏被拉伸。
    private static func resizeWindows(large: Bool) {
        let size = large ? NSSize(width: 980, height: 2200) : NSSize(width: 843, height: 612)
        for window in NSApplication.shared.windows where window.frame.width > 200 {
            window.setFrame(NSRect(x: 40, y: 40,
                                   width: size.width, height: size.height),
                            display: false)
        }
    }

    private static let isoFormatter = ISO8601DateFormatter()

    /// NSLog 在统一日志里会被脱敏，这里直接写文件方便排查
    private func log(_ msg: String) {
        let path = Self.containerDir + "/snapshot.log"
        let line = Self.isoFormatter.string(from: Date()) + " " + msg + "\n"
        if let h = try? FileHandle(forWritingTo: URL(fileURLWithPath: path)) {
            h.seekToEndOfFile(); h.write(Data(line.utf8)); try? h.close()
        } else {
            try? line.write(toFile: path, atomically: true, encoding: .utf8)
        }
    }

    // MARK: - 截图

    /// 把当前所有可见窗口渲染成 PNG。
    ///
    /// 用 `cacheDisplay` 而不是屏幕捕获：它直接走视图绘制，不依赖
    /// 窗口是否在屏幕上可见，锁屏也能用。
    private func capture(_ name: String) {
        let windows = NSApplication.shared.windows.filter {
            $0.isVisible && $0.contentView != nil && $0.frame.width > 200
        }
        guard !windows.isEmpty else {
            log("\(name) 没有可见窗口")
            return
        }

        for (i, w) in windows.enumerated() {
            guard let view = w.contentView else { continue }
            let bounds = view.bounds
            guard bounds.width > 0, bounds.height > 0,
                  let rep = view.bitmapImageRepForCachingDisplay(in: bounds) else { continue }
            view.cacheDisplay(in: bounds, to: rep)
            guard let data = rep.representation(using: .png, properties: [:]) else { continue }
            let suffix = windows.count > 1 ? "-\(i)" : ""
            let path = "\(Self.outDir)/\(name)\(suffix).png"
            try? data.write(to: URL(fileURLWithPath: path))
            log("写出 \(path) (\(Int(bounds.width))x\(Int(bounds.height)))")
        }
    }
}
