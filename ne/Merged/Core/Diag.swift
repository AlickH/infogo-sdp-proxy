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
/// 日志调用线程只做 `os_log` + `queue.async`，**不格式化、不拿锁、不碰文件**；
/// 所有格式化与批量写盘都在串行 utility 队列上完成。
enum Diag {
    /// 只由 `queue` 访问。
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

    /// 自检/诊断注入点：非 nil 时每条日志额外投递给它（生产恒为 nil）。
    ///
    /// 只由自检（Tools/ 下的探针）设置，用来断言「rematch 环检测」这类
    /// 只出现在日志里的结论；生产路径不设置，等于零开销。
    nonisolated(unsafe) static var sink: (@Sendable (String, String) -> Void)?

    /// App Group 容器内的日志文件；容器不可用时退回统一日志。
    static var path: String? {
        guard let base = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.sdp-proxy")
        else { return nil }
        return base.appendingPathComponent("sdpne.log").path
    }

    static func log(_ tag: String, _ message: String) {
        // 统一日志是异步排队的，先写；它不依赖文件队列。
        os_log("%{public}@", log: OSLog(subsystem: "com.alick.sdp-proxy.tunnel", category: tag),
               type: .default, message)
        // 自检探针：同步投递一份原文（生产为 nil）。
        if let sink { sink(tag, message) }

        queue.async {
            let line = "\(formatter.string(from: Date())) [\(tag)] \(message)\n"
            buffer.append(line)
            if buffer.count >= maxBufferedLines {
                flushLocked()
                return
            }
            guard !flushScheduled else { return }
            flushScheduled = true
            queue.asyncAfter(deadline: .now() + flushDelay) {
                flushLocked()
            }
        }
    }

    /// 把当前缓冲同步写盘。退出/停止隧道前可以调用，避免最后几行丢失。
    static func flush() {
        queue.sync { flushLocked() }
    }

    /// 只允许在 `queue` 上调用。
    private static func flushLocked() {
        flushScheduled = false
        guard !buffer.isEmpty else { return }
        let lines = buffer
        buffer.removeAll(keepingCapacity: true)

        guard let path else { return }
        let fm = FileManager.default

        wroteSinceSizeCheck += lines.count
        if wroteSinceSizeCheck >= sizeCheckInterval {
            wroteSinceSizeCheck = 0
            if let n = (try? fm.attributesOfItem(atPath: path))?[.size] as? Int,
               n > maxLogSize {
                try? fm.removeItem(atPath: path)
            }
        }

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
