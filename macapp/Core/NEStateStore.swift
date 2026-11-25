import Foundation
import Combine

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
    @Published private(set) var requests: [[String: Any]] = []
    @Published private(set) var revision: UInt64 = 0

    private var observerCount = 0
    private let watcher: Watcher

    private init() {
        let w = Watcher()
        self.watcher = w
        w.onSnapshot = { [weak self] parsed, reqs in
            nonisolated(unsafe) let stateCopy = parsed
            nonisolated(unsafe) let reqsCopy = reqs
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.state = stateCopy
                self.requests = reqsCopy
                self.revision &+= 1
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
        private var lastFileSig = ""
        var onSnapshot: (([String: Any], [[String: Any]]) -> Void)?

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
            let reqs = (parsed["requests"] as? [[String: Any]]) ?? []
            onSnapshot?(parsed, reqs)
        }

        private static func fileSignature(path: String) -> String {
            var st = stat()
            guard stat(path, &st) == 0 else { return "missing" }
            return "\(st.st_ino):\(st.st_size):\(st.st_mtimespec.tv_sec).\(st.st_mtimespec.tv_nsec)"
        }
    }
}
