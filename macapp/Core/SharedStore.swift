import Foundation

/// UI 与 NE 扩展之间的文件通信（两端都在 App Group 容器里）。
///
/// 为什么不用 `sendProviderMessage` / `providerConfiguration`：
/// - `providerConfiguration` 只能通过修改 VPN 配置来更新，而改配置会让
///   NetworkExtension 重建会话——隧道真的会断一次。
/// - `sendProviderMessage` 是「UI 主动问」的模型，扩展无法主动推送。
///
/// 这里改成文件：
/// - `config.json`：UI 写入，扩展启动时/收到通知后读取
/// - `state.json`：扩展写入运行状态，UI 只读
///
/// 这样 UI 与扩展没有任何 NE API 耦合，UI 退出也不影响扩展运行。
enum SharedStore {
    /// App Group 容器（UI 沙箱与扩展沙箱都能访问）
    static var directory: URL? {
        guard let base = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.sdp-proxy")
        else { return nil }
        return base
    }

    static var configURL: URL? { directory?.appendingPathComponent("config.json") }
    static var stateURL: URL? { directory?.appendingPathComponent("state.json") }

    // MARK: - 配置（UI 写，NE 读）

    static func writeConfig(_ payload: [String: Any]) {
        guard let url = configURL,
              let data = try? JSONSerialization.data(withJSONObject: payload) else { return }
        try? data.write(to: url, options: .atomic)
    }

    static func readConfig() -> [String: Any]? {
        guard let url = configURL, let data = try? Data(contentsOf: url),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return obj
    }

    // MARK: - 状态（NE 写，UI 读）

    static func writeState(_ payload: [String: Any]) {
        guard let url = stateURL,
              let data = try? JSONSerialization.data(withJSONObject: payload) else { return }
        try? data.write(to: url, options: .atomic)
    }

    static func readState() -> [String: Any]? {
        guard let url = stateURL, let data = try? Data(contentsOf: url),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return obj
    }

    static func clearState() {
        if let url = stateURL { try? FileManager.default.removeItem(at: url) }
    }
}
