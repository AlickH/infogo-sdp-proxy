import Foundation
import FlameShared
import Combine
import UserNotifications

/// App 侧统一的 NE 状态观察器（单一数据源，替代各面板各自启 2s Timer 主线程读盘）。
///
/// 设计要点：
/// - 全部磁盘 `stat()` / `read` / `JSONSerialization` 在后台串行队列执行，绝不阻塞主线程；
/// - 先比对 `state.json` 的 `(ino, size, mtime)` 指纹，未变化时零读取、零解析；
/// - 监听共享目录的 `DispatchSourceFileSystemObject` 写/重命名事件（NE 原子写 `state.json` 后
///   150ms 防抖推送），配 2s 低开销兜底心跳；
/// - 引用计数按需启停：无可见面板订阅时自动停止监听，后台零占用。
@MainActor
final class NEStateStore: ObservableObject {
    static let shared = NEStateStore()

    @Published private(set) var state: [String: Any] = [:]

    private var observerCount = 0
    private let watcher: Watcher

    private init() {
        let w = Watcher()
        self.watcher = w
        w.onSnapshot = { [weak self] parsed in
            nonisolated(unsafe) let stateCopy = parsed
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.state = stateCopy
            }
        }
    }

    func addObserver() {
        observerCount += 1
        if observerCount == 1 {
            watcher.start()
        }
        watcher.refresh(force: false)
    }

    func removeObserver() {
        observerCount = max(0, observerCount - 1)
        if observerCount == 0 {
            watcher.stop()
        }
    }

    func refresh(force: Bool = false) {
        watcher.refresh(force: force)
    }

    private final class Watcher: @unchecked Sendable {
        private let queue = DispatchQueue(label: "com.alick.flame.state.store", qos: .utility)
        private var dirSource: DispatchSourceFileSystemObject?
        private var fallbackTimer: DispatchSourceTimer?
        private var debounceWork: DispatchWorkItem?
        private var lastFileSig: FileSignature?
        var onSnapshot: (([String: Any]) -> Void)?

        private struct FileSignature: Equatable {
            let exists: Bool
            let ino: UInt64
            let size: Int64
            let mtimeSec: Int
            let mtimeNsec: Int
        }

        func start() {
            let dirURL = SharedStore.dataDirectory
            queue.async { [weak self] in
                guard let self else { return }
                if let dirURL, self.dirSource == nil {
                    let fd = open(dirURL.path, O_EVTONLY)
                    if fd >= 0 {
                        let src = DispatchSource.makeFileSystemObjectSource(
                            fileDescriptor: fd,
                            eventMask: [.write, .rename],
                            queue: self.queue)
                        src.setEventHandler { [weak self] in
                            self?.scheduleDebounced()
                        }
                        src.setCancelHandler {
                            close(fd)
                        }
                        self.dirSource = src
                        src.resume()
                    }
                }
                if self.fallbackTimer == nil {
                    let t = DispatchSource.makeTimerSource(queue: self.queue)
                    t.schedule(deadline: .now() + 2, repeating: 2, leeway: .milliseconds(250))
                    t.setEventHandler { [weak self] in
                        self?.reloadLocked(force: false)
                    }
                    self.fallbackTimer = t
                    t.resume()
                }
            }
        }

        func stop() {
            queue.async { [weak self] in
                guard let self else { return }
                self.debounceWork?.cancel()
                self.debounceWork = nil
                self.dirSource?.cancel()
                self.dirSource = nil
                self.fallbackTimer?.cancel()
                self.fallbackTimer = nil
            }
        }

        func refresh(force: Bool) {
            queue.async { [weak self] in
                self?.reloadLocked(force: force)
            }
        }

        private func scheduleDebounced() {
            debounceWork?.cancel()
            let work = DispatchWorkItem { [weak self] in
                self?.reloadLocked(force: false)
            }
            debounceWork = work
            queue.asyncAfter(deadline: .now() + 0.15, execute: work)
        }

        private func reloadLocked(force: Bool) {
            guard let path = SharedStore.stateURL?.path else { return }
            let sig = Self.fileSignature(path: path)
            if !force, sig == lastFileSig { return }
            lastFileSig = sig
            let parsed = SharedStore.readState() ?? [:]
            onSnapshot?(parsed)
        }

        private static func fileSignature(path: String) -> FileSignature {
            var st = stat()
            guard stat(path, &st) == 0 else {
                return FileSignature(exists: false, ino: 0, size: 0, mtimeSec: 0, mtimeNsec: 0)
            }
            return FileSignature(
                exists: true,
                ino: UInt64(st.st_ino),
                size: Int64(st.st_size),
                mtimeSec: st.st_mtimespec.tv_sec,
                mtimeNsec: st.st_mtimespec.tv_nsec
            )
        }
    }
}

/// 策略组自动切换系统通知管理：监听 NE 发出的 Darwin 通知，读取共享事件并弹出系统通知。
@MainActor
final class PolicySwitchNotifier: NSObject, ObservableObject, UNUserNotificationCenterDelegate {
    static let shared = PolicySwitchNotifier()

    @Published private(set) var isEnabled: Bool = SharedStore.policySwitchNotificationsEnabled
    @Published private(set) var authorizationStatus: UNAuthorizationStatus = .notDetermined

    private var started = false
    private var startedAt: Double = Date().timeIntervalSince1970
    private var seenIDs = Set<String>()

    private override init() {
        super.init()
    }

    func start() {
        guard !started else { return }
        started = true
        startedAt = Date().timeIntervalSince1970

        let center = UNUserNotificationCenter.current()
        center.delegate = self

        let darwinCenter = CFNotificationCenterGetDarwinNotifyCenter()
        CFNotificationCenterAddObserver(
            darwinCenter,
            Unmanaged.passUnretained(self).toOpaque(),
            { _, _, _, _, _ in
                Task { @MainActor in
                    PolicySwitchNotifier.shared.handleIncomingEvents()
                }
            },
            SharedStore.policySwitchNotificationName as CFString,
            nil,
            .deliverImmediately
        )

        refreshAuthorizationStatus(requestIfNeeded: isEnabled)
    }

    func setEnabled(_ enabled: Bool) {
        isEnabled = enabled
        SharedStore.policySwitchNotificationsEnabled = enabled
        if enabled {
            requestAuthorization()
        } else {
            refreshAuthorizationStatus(requestIfNeeded: false)
        }
    }

    func refreshAuthorizationStatus(requestIfNeeded: Bool = false) {
        UNUserNotificationCenter.current().getNotificationSettings { [weak self] settings in
            let status = settings.authorizationStatus
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.authorizationStatus != status {
                    self.authorizationStatus = status
                }
                if requestIfNeeded && status == .notDetermined {
                    self.requestAuthorization()
                }
            }
        }
    }

    private func requestAuthorization() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { [weak self] _, _ in
            Task { @MainActor [weak self] in
                self?.refreshAuthorizationStatus(requestIfNeeded: false)
            }
        }
    }

    func handleIncomingEvents() {
        guard isEnabled, SharedStore.policySwitchNotificationsEnabled else { return }
        DispatchQueue.global(qos: .utility).async {
            let events = SharedStore.readPolicySwitchEvents()
            guard !events.isEmpty else { return }
            Task { @MainActor [weak self] in
                self?.deliverIncomingEvents(events)
            }
        }
    }

    private func deliverIncomingEvents(_ events: [PolicySwitchEvent]) {
        guard isEnabled else { return }
        let groups = ProfileStore.shared.profile.proxyGroups
        for event in events {
            guard event.timestamp >= startedAt - 2 else { continue }
            guard !seenIDs.contains(event.id) else { continue }
            if seenIDs.count > 200 {
                seenIDs.removeAll()
            }
            seenIDs.insert(event.id)

            if groups.first(where: { $0.name == event.group })?.noAlert == true {
                continue
            }

            let content = UNMutableNotificationContent()
            content.title = "策略切换 · \(event.group)"
            content.subtitle = event.reason
            content.body = "\(event.from) → \(event.to)"
            content.sound = .default

            let request = UNNotificationRequest(
                identifier: "policy-switch-\(event.id)",
                content: content,
                trigger: nil
            )
            UNUserNotificationCenter.current().add(request)
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound])
    }
}
