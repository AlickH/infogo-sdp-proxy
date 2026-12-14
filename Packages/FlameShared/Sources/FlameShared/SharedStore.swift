import Foundation
import CryptoKit
import Darwin

/// UI 与 NE 扩展之间的文件通信（两端都在 App Group 容器里）。
///
/// 为什么不用 `sendProviderMessage` / `providerConfiguration`：
/// - `providerConfiguration` 只能通过修改 VPN 配置来更新，而改配置会让
///   NetworkExtension 重建会话——隧道真的会断一次。
/// - `sendProviderMessage` 是「UI 主动问」的模型，扩展无法主动推送。
///
/// 所有落盘数据（配置、日志、各功能设置）都放在 **App Group 容器**里。
/// 启用沙箱后这是 UI 与扩展同时可写的唯一位置：沙箱进程不能写
/// `~/.sdp-proxy/` 或 `/tmp/`，只有 group container 两边都能访问。
public enum SharedStore {
    /// App Group 标识。entitlement 里声明的值必须与此完全一致。
    public static let groupID = "KLU8GF65GP.com.alick.flame"

    /// App Group 容器根目录（UI 沙箱与扩展沙箱都能访问）。
    ///
    /// 容器路径是进程生命周期内的常量，但 `containerURL` 每次调用都会进
    /// containermanager 的 XPC/系统调用。日志、状态写盘等热路径每行都走
    /// 这里时，扩展里会出现大量 `container_create_or_lookup_app_group_path`
    /// 系统日志，并可能拖慢主队列。缓存一次即可。
    private static let cachedDirectory: URL? = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: groupID)

    public static var directory: URL? { cachedDirectory }

    /// 数据子目录：配置、日志、各功能设置都放这里。
    private static let cachedDataDirectory: URL? = {
        guard let dir = cachedDirectory?.appendingPathComponent("data") else { return nil }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }()

    public static var dataDirectory: URL? { cachedDataDirectory }

    /// 给某个文件名生成容器内路径；容器不可用时返回 nil。
    public static func fileURL(_ name: String) -> URL? {
        dataDirectory?.appendingPathComponent(name)
    }

    /// 常用数据文件路径（字符串形式，供现有按路径编程的代码使用）
    public static var configPath: String { fileURL("sdp-config.json")?.path ?? "" }
    public static var appLogPath: String { fileURL("flame-app.log")?.path ?? "" }
    public static var tsConfigPath: String { fileURL("tailscale.json")?.path ?? "" }
    public static var tsLogPath: String { fileURL("tailscale.log")?.path ?? "" }
    /// UI 诊断日志（原来是 /tmp/sdpvpn.log，沙箱下不可写）
    public static var vpnLogPath: String { fileURL("vpn.log")?.path ?? "" }

    /// 统一三端诊断日志与状态标记路径
    public static var neLogURL: URL? { directory?.appendingPathComponent("flame-ne.log") }
    public static var neLogBackupURL: URL? { directory?.appendingPathComponent("flame-ne.log.1") }
    public static var eventsLogURL: URL? { fileURL("flame-events.jsonl") }
    public static var eventsLogBackupURL: URL? { fileURL("flame-events.jsonl.1") }
    public static var appLogURL: URL? { fileURL("flame-app.log") }
    public static var appLogBackupURL: URL? { fileURL("flame-app.log.1") }
    public static var dirtyShutdownMarkerURL: URL? { fileURL("flame-ne-running.pid") }

    /// 扩展读取的运行配置（UI 写）
    public static var configURL: URL? { fileURL("ne-config.json") }
    /// 扩展自述状态（扩展写，UI 只读，仅用于展示引擎细节）
    public static var stateURL: URL? { fileURL("state.json") }
    /// 规则命中计数持久化文件（NE 定期与退出时落盘，启动时加载；UI 离线时兜底读取）。
    public static var ruleHitsURL: URL? { fileURL("rule-hits.json") }

    public static func readRuleHits() -> [String: Int] {
        guard let url = ruleHitsURL,
              let data = try? Data(contentsOf: url),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Int] else {
            return [:]
        }
        return obj
    }

    public static func clearRuleHits() {
        guard let url = ruleHitsURL else { return }
        _ = writeSecurely(Data("{}".utf8), to: url)
    }

    // MARK: - 配置（UI 写，NE 读）

    /// 配置文件/令牌文件只允许当前用户读写。App Group 目录本身是
    /// 用户私有的，但文件默认仍是 0644；其它本地用户不应读到 privateKey/token。
    public static func secure(_ url: URL) {
        try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                               ofItemAtPath: url.path)
    }

    /// 写同目录 0600 临时文件后 rename 替换目标：目标文件从出现的第一刻
    /// 就是 0600，不需要「原子写完再 chmod」的权限窗口。
    private static func writeSecurely(_ data: Data, to url: URL) -> Bool {
        let tmp = url.deletingLastPathComponent()
            .appendingPathComponent(".\(url.lastPathComponent).tmp-\(UUID().uuidString)")
        guard FileManager.default.createFile(
            atPath: tmp.path, contents: nil,
            attributes: [.posixPermissions: 0o600]) else { return false }
        let handle: FileHandle
        do {
            handle = try FileHandle(forWritingTo: tmp)
        } catch {
            try? FileManager.default.removeItem(at: tmp)
            return false
        }
        defer { try? handle.close() }
        do {
            try handle.write(contentsOf: data)
            try? handle.synchronize()
        } catch {
            try? FileManager.default.removeItem(at: tmp)
            return false
        }
        secure(tmp)
        guard rename(tmp.path, url.path) == 0 else {
            try? FileManager.default.removeItem(at: tmp)
            return false
        }
        return true
    }

    public static func writeConfig(_ payload: [String: Any]) {
        guard let url = configURL,
              let data = try? JSONSerialization.data(withJSONObject: payload,
                                                     options: [.sortedKeys]) else { return }
        _ = writeSecurely(data, to: url)
    }

    /// 内容不变就不写，避免 App 启动时无条件刷新 mtime，触发 NE 热应用。
    ///
    /// 使用 sortedKeys 让同一份字典得到稳定字节序；读端只关心内容，不关心
    /// 键顺序。返回 true 表示实际写入。
    @discardableResult
    public static func writeConfigIfChanged(_ payload: [String: Any]) -> Bool {
        guard let url = configURL,
              let data = try? JSONSerialization.data(withJSONObject: payload,
                                                     options: [.sortedKeys]) else {
            return false
        }
        if let old = try? Data(contentsOf: url), old == data { return false }
        return writeSecurely(data, to: url)
    }

    /// 给订阅/规则集缓存写 sidecar 元数据：来源、更新时间、字节数、SHA-256。
    public static func writeCacheMeta(for file: URL, source: String, text: String) {
        let data = Data(text.utf8)
        let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let payload: [String: Any] = [
            "source": source,
            "updatedAt": Date().timeIntervalSince1970,
            "bytes": data.count,
            "sha256": hash,
        ]
        guard let meta = try? JSONSerialization.data(withJSONObject: payload,
                                                     options: [.sortedKeys]) else { return }
        let url = URL(fileURLWithPath: file.path + ".meta.json")
        _ = writeSecurely(meta, to: url)
    }

    public static func readConfig() -> [String: Any]? {
        guard let url = configURL, let data = try? Data(contentsOf: url),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return obj
    }

    // MARK: - 状态（NE 写，UI 读）

    /// 用原子写：读端永远看到完整 JSON，不会读到写了一半的内容。
    public static func writeState(_ payload: [String: Any]) {
        guard let url = stateURL,
              let data = try? JSONSerialization.data(withJSONObject: payload) else { return }
        _ = writeSecurely(data, to: url)
    }

    /// 读取扩展写的状态。原子写的 rename 窗口里可能瞬时读失败，重试一次。
    public static func readState() -> [String: Any]? {
        guard let url = stateURL else { return nil }
        for _ in 0..<2 {
            if let data = try? Data(contentsOf: url),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                return obj
            }
        }
        return nil
    }

    public static func clearState() {
        if let url = stateURL { try? FileManager.default.removeItem(at: url) }
    }

    // MARK: - 敏感字段（UI 写，NE 读）

    /// 敏感字段文件。`profile.yaml` 只写普通配置，password / privateKey /
    /// token 等值单独存这里（0600），扩展读回配置后按代理名+字段合并。
    public static var secretsURL: URL? { fileURL("secrets.json") }

    public static func readSecrets() -> Data? {
        guard let url = secretsURL else { return nil }
        return try? Data(contentsOf: url)
    }

    /// 原子写敏感字段文件，并收紧到 0600（默认 0644 时同机其它用户可读）。
    /// 返回是否写成功：调用方据此决定要不要继续写 profile.yaml，
    /// 避免出现「配置文件更新了、对应敏感值没落盘」的半套状态。
    @discardableResult
    public static func writeSecrets(_ data: Data) -> Bool {
        guard let url = secretsURL else { return false }
        if writeSecurely(data, to: url) { return true }
        NSLog("[shared] %@", "写入 secrets.json 失败")
        return false
    }
}

extension ProfileSecrets {
    /// 读同目录的 secrets.json。首次运行（文件不存在）返回空集合；
    /// 内容损坏时记录日志并返回空——配置会以「缺敏感值」的形式暴露出来，
    /// 但不能因为一个文件坏了就让整份配置载入失败。
    public static func load() -> ProfileSecrets {
        guard let data = SharedStore.readSecrets() else { return ProfileSecrets() }
        do {
            return try JSONDecoder().decode(ProfileSecrets.self, from: data)
        } catch {
            NSLog("[profile] %@", "secrets.json 解析失败: \(error.localizedDescription)")
            return ProfileSecrets()
        }
    }

    /// 写 secrets.json（原子写 + 0600）。返回是否写成功。
    @discardableResult
    public func save() -> Bool {
        let encoder = JSONEncoder()
        // 同一份内容得到稳定字节序，便于诊断时逐行比对
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(self) else {
            NSLog("[profile] %@", "secrets.json 编码失败")
            return false
        }
        return SharedStore.writeSecrets(data)
    }
}

/// 策略组自动切换事件（NE 写入 App Group 容器后通过 Darwin 通知唤醒 App 发送系统通知）。
public struct PolicySwitchEvent: Codable, Sendable {
    public let id: String
    public let group: String
    public let groupType: String
    public let from: String
    public let to: String
    public let reason: String
    public let timestamp: Double

    public init(id: String, group: String, groupType: String, from: String, to: String, reason: String, timestamp: Double) {
        self.id = id
        self.group = group
        self.groupType = groupType
        self.from = from
        self.to = to
        self.reason = reason
        self.timestamp = timestamp
    }
}

extension SharedStore {
    public static let policySwitchNotificationName = "KLU8GF65GP.com.alick.flame.policy-switch"
    public static var policySwitchEventsURL: URL? { fileURL("policy-switch-events.json") }
    private static let policySwitchLock = NSLock()

    /// 全局开关：是否在代理组自动切换时发送系统通知（默认开启）。
    public static var policySwitchNotificationsEnabled: Bool {
        get {
            guard let defaults = UserDefaults(suiteName: groupID),
                  defaults.object(forKey: "policySwitchNotificationsEnabled") != nil else {
                return true
            }
            return defaults.bool(forKey: "policySwitchNotificationsEnabled")
        }
        set {
            UserDefaults(suiteName: groupID)?.set(newValue, forKey: "policySwitchNotificationsEnabled")
        }
    }

    /// 写入一条策略切换事件并广播 Darwin 通知（线程安全，保留最近 120 秒内最多 20 条）。
    public static func appendPolicySwitchEvent(_ event: PolicySwitchEvent) {
        guard let url = policySwitchEventsURL else { return }
        policySwitchLock.lock()
        let cutoff = Date().timeIntervalSince1970 - 120
        var list = (try? Data(contentsOf: url)).flatMap {
            try? JSONDecoder().decode([PolicySwitchEvent].self, from: $0)
        } ?? []
        list = list.filter { $0.timestamp >= cutoff }
        list.append(event)
        if list.count > 20 {
            list = Array(list.suffix(20))
        }
        if let data = try? JSONEncoder().encode(list) {
            _ = writeSecurely(data, to: url)
        }
        policySwitchLock.unlock()

        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(policySwitchNotificationName as CFString),
            nil,
            nil,
            true
        )
    }

    /// 读取最近写入的策略切换事件。
    public static func readPolicySwitchEvents() -> [PolicySwitchEvent] {
        guard let url = policySwitchEventsURL else { return [] }
        policySwitchLock.lock()
        defer { policySwitchLock.unlock() }
        guard let data = try? Data(contentsOf: url),
              let list = try? JSONDecoder().decode([PolicySwitchEvent].self, from: data) else {
            return []
        }
        return list
    }
}
