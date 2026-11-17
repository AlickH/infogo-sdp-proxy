import Foundation
import os

/// 扩展侧的诊断日志。
///
/// 合并后三路流量走同一条 flow，出问题时 unified log 里几乎看不到 NSLog
/// （NE 会把扩展进程的输出私有化），所以留一个落盘通道。
/// 只做计数采样，不会把每个包都写进来。
///
/// 载体换成 .appex 后扩展是**沙箱进程**，`/tmp` 不再可写，必须落到 App Group
/// 容器里：这是沙箱进程与宿主 App 都能访问的固定位置。
/// 路径：~/Library/Group Containers/<app-group>/sdpne.log
///
/// 高频日志先进入内存缓冲，由后台队列合并写入，避免每条日志都
/// open/seek/write/close，也避免长时间持有全局锁。
enum Diag {
    private static let lock = NSLock()
    /// 复用一个格式化器：ISO8601DateFormatter 的创建成本不低。
    nonisolated(unsafe) private static let formatter = ISO8601DateFormatter()
    nonisolated(unsafe) private static var buffer: [String] = []
    nonisolated(unsafe) private static var flushScheduled = false
    nonisolated(unsafe) private static var wroteSinceSizeCheck = 0

    private static let queue = DispatchQueue(label: "com.alick.sdp.diag.write",
                                             qos: .utility)
    private static let flushDelay: TimeInterval = 0.5
    private static let maxBufferedLines = 512
    private static let sizeCheckInterval = 4096
    private static let maxLogSize = 4 * 1024 * 1024

    /// App Group 容器内的日志文件；容器不可用时退回统一日志。
    static var path: String? {
        guard let base = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.sdp-proxy")
        else { return nil }
        return base.appendingPathComponent("sdpne.log").path
    }

    static func log(_ tag: String, _ message: String) {
        // 统一日志是异步排队的，先写；它不依赖文件锁。
        os_log("%{public}@", log: OSLog(subsystem: "com.alick.sdp-proxy.tunnel", category: tag),
               type: .default, message)

        lock.lock()
        let line = "\(formatter.string(from: Date())) [\(tag)] \(message)\n"
        buffer.append(line)
        let shouldFlushNow = buffer.count >= maxBufferedLines
        let shouldSchedule = !flushScheduled
        if shouldSchedule { flushScheduled = true }
        lock.unlock()

        if shouldSchedule {
            queue.asyncAfter(deadline: .now() + flushDelay) {
                flush()
            }
        }
        if shouldFlushNow {
            queue.async {
                flush()
            }
        }
    }

    /// 把当前缓冲同步写盘。退出/停止隧道前可以调用，避免最后几行丢失。
    static func flush() {
        lock.lock()
        guard !buffer.isEmpty else {
            flushScheduled = false
            lock.unlock()
            return
        }
        let lines = buffer
        buffer.removeAll(keepingCapacity: true)
        flushScheduled = false
        lock.unlock()

        guard let path else { return }
        let fm = FileManager.default

        // 体积检查按行数节流，不再每条日志 stat 一次。
        wroteSinceSizeCheck += lines.count
        var removeExisting = false
        if wroteSinceSizeCheck >= sizeCheckInterval {
            wroteSinceSizeCheck = 0
            if let n = (try? fm.attributesOfItem(atPath: path))?[.size] as? Int,
               n > maxLogSize {
                removeExisting = true
            }
        }
        if removeExisting { try? fm.removeItem(atPath: path) }

        let data = lines.reduce(into: Data()) { $0.append(Data($1.utf8)) }
        guard !data.isEmpty else { return }
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile(); h.write(data); h.closeFile()
        } else {
            try? data.write(to: URL(fileURLWithPath: path))
        }
    }
}

extension Notification.Name {
    /// 订阅源 / 规则集缓存已被刷新，规则表需要重算。
    static let neProvidersRefreshed = Notification.Name("ne.providers.refreshed")
}
