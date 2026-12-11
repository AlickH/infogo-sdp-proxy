import Foundation
import FlameShared

/// 每条规则被命中的**连接**数。
///
/// ## 为什么按连接而不是按包
///
/// 规则判定原本发生在每个 IP 包上，于是「一次网页加载」会让计数器涨几十
/// 上百。那个数字对排查配置几乎没有用——它主要反映响应体被切成了多少片。
/// 按连接计数才对应「这条规则被使用了多少次」。
///
/// ## 为什么用五元组
///
/// 一条 TCP 连接由 `(源 IP, 源端口, 目的 IP, 目的端口, 协议)` 唯一确定。
/// 同一目标发起新请求时，系统会分配新的源端口 —— 五元组随之不同，自然是
/// 新的一次。这正好对上「同一链接发起新请求要重新计数」。
///
/// 换连接就换五元组，所以这里只需要记「这个五元组见过没有」，不需要解析
/// 任何应用层协议，也就没有 HTTP keep-alive 的判断负担。
///
/// ## 生命周期
///
/// 计数存在 NE 进程里并持久化到 App Group 下的 `rule-hits.json`，
/// 只有 `reset()` 才清零；VPN 断开、NE 重启或 App 重装后仍可恢复累计值。
/// 连接表本身是短期状态：连接结束（FIN/RST）或空闲超时即移除，
/// 免得长跑进程把表撑大。
final class RuleHitStore: @unchecked Sendable {
    static let shared = RuleHitStore()

    /// 单条连接的存活上限（300 秒）。TCP 正常结束会由 FIN/RST 主动摘除，这个超时
    /// 只兜住异常断开（拔网线、对端消失）留下的残表。
    private static let connectionIdleTimeoutNs: UInt64 = 300_000_000_000
    private static let sweepIntervalNs: UInt64 = 30_000_000_000
    /// 同一连接 1 秒内重复包跳过 lastSeen 写回，减少热路径字典写入。
    private static let touchGranularityNs: UInt64 = 1_000_000_000
    /// 表的上限。正常用户远达不到；达到后按最旧优先淘汰，防止异常流量
    /// （端口扫描、UDP 泛洪）把内存吃光。
    private static let maxConnections = 20_000

    private struct Connection {
        let rule: String
        var lastSeenNs: UInt64
    }

    /// 规则原文 → 命中连接数
    private var counts: [String: UInt64] = [:]
    /// 五元组 → 该连接首次命中时套用的规则与最近活跃时间（单调时钟纳秒）
    private var connections: [ConnKey: Connection] = [:]
    /// 最近一次清理时间，避免每个包都做一次全表扫描。
    private var lastSweepNs: UInt64 = DispatchTime.now().uptimeNanoseconds
    private var dirty = false
    private let lock = NSLock()

    private init() {}

    // MARK: - 连接键

    /// 数值化的 IPv4 五元组（地址为网络字节序），`ProtocolSniffer` 与本文件共用。
    ///
    /// 地址保持 `IPPrefix.HeaderInfo` 的原始 `UInt32`：pump 与协议嗅探都已经
    /// 拿到解析结果，构造键不再做地址字符串化。
    struct ConnKey: Hashable {
        let src: UInt32
        let srcPort: UInt16
        let dst: UInt32
        let dstPort: UInt16
        let proto: UInt8
    }

    // MARK: - 计数

    /// 一次连接首次命中某条规则时调用。
    ///
    /// 同一五元组重复调用不会重复计数——这正是「一条连接只算一次」。
    /// 返回 true 表示这是一条新连接（用于调用方决定是否打日志）。
    @discardableResult
    func noteConnection(_ key: ConnKey, rule: String) -> Bool {
        let now = DispatchTime.now().uptimeNanoseconds
        lock.lock(); defer { lock.unlock() }

        if var existing = connections[key] {
            if now &- existing.lastSeenNs >= Self.touchGranularityNs {
                existing.lastSeenNs = now
                connections[key] = existing
            }
            return false
        }

        connections[key] = Connection(rule: rule, lastSeenNs: now)
        counts[rule, default: 0] &+= 1
        dirty = true
        sweepIfNeededLocked(now: now)
        return true
    }

    /// 连接结束：TCP 的 FIN/RST 或 UDP 会话结束。
    ///
    /// 只删表，不回滚计数——连接已经发生过，计数是历史事实。
    func closeConnection(_ key: ConnKey) {
        lock.lock(); defer { lock.unlock() }
        connections.removeValue(forKey: key)
    }

    /// 清零全部计数与连接表。由 UI 的「重置规则命中计数」触发。
    func reset() {
        lock.lock(); defer { lock.unlock() }
        counts.removeAll()
        connections.removeAll()
        dirty = true
    }

    func load(from url: URL) {
        guard let data = try? Data(contentsOf: url),
              let loaded = try? JSONDecoder().decode([String: UInt64].self, from: data) else {
            return
        }
        lock.lock(); defer { lock.unlock() }
        for (rule, count) in loaded where count > 0 {
            counts[rule, default: 0] &+= count
        }
    }

    @discardableResult
    func save(to url: URL, force: Bool = false) -> Bool {
        let snap: [String: UInt64]
        lock.lock()
        if !force && !dirty {
            lock.unlock()
            return false
        }
        snap = counts
        dirty = false
        lock.unlock()

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(snap) else {
            lock.lock(); dirty = true; lock.unlock()
            return false
        }
        do {
            try data.write(to: url, options: .atomic)
            SharedStore.secure(url)
            return true
        } catch {
            lock.lock(); dirty = true; lock.unlock()
            return false
        }
    }

    func snapshot() -> [String: UInt64] {
        lock.lock(); defer { lock.unlock() }
        return counts
    }

    /// 发成 JSON：`{"DOMAIN,x.com,PROXY": 12}`。
    func json() -> String {
        var parts: [String] = []
        for (rule, count) in snapshot() {
            guard let key = Self.escape(rule) else { continue }
            parts.append("\"\(key)\":\(count)")
        }
        return "{" + parts.joined(separator: ",") + "}"
    }

    // MARK: - 清理

    /// 每 30 秒最多扫一次，且只在表明显变大时才扫。
    ///
    /// 放在加锁区内调用（`sweepIfNeededLocked`），调用方已持锁。
    private func sweepIfNeededLocked(now: UInt64) {
        guard now &- lastSweepNs >= Self.sweepIntervalNs else { return }
        lastSweepNs = now
        guard !connections.isEmpty else { return }

        // 就地摘除过期项：无过期连接时零字典重建。
        var expired: [ConnKey] = []
        for (k, v) in connections where now &- v.lastSeenNs >= Self.connectionIdleTimeoutNs {
            expired.append(k)
        }
        for k in expired { connections.removeValue(forKey: k) }

        if connections.count > Self.maxConnections {
            // 超限时按最近活跃时间淘汰最旧的一批。
            let keep = connections
                .sorted { $0.value.lastSeenNs > $1.value.lastSeenNs }
                .prefix(Self.maxConnections / 2)
            connections = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
        }
    }

    private static func escape(_ raw: String) -> String? {
        var out = ""
        out.reserveCapacity(raw.count)
        for ch in raw.unicodeScalars {
            switch ch {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if ch.value < 0x20 {
                    out += String(format: "\\u%04x", ch.value)
                } else {
                    out.unicodeScalars.append(ch)
                }
            }
        }
        return out
    }
}
