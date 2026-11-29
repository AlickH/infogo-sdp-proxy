import Foundation

/// 一次成功握手中拿到的会话恢复材料。
struct QUICSessionCacheEntry {
    /// `SSL_SESSION_to_bytes` 的序列化结果。
    let session: Data
    /// 签发 ticket 时服务端的 transport parameters（0-RTT 期间要用它做流控）。
    let peerTransportParameters: Data
    let savedAt: Date

    var age: TimeInterval { Date().timeIntervalSince(savedAt) }
}

/// TLS 1.3 session ticket + QUIC transport parameters 缓存（ngtcp2 风格）。
///
/// 内存池总是可用；传入 `directory`（例如 App Group 容器）时会把条目落盘，
/// 进程重启或 Network Extension 重新拉起后仍能 0-RTT。文件按
/// host|port|alpn|SNI 的 base64url 命名，内容是不含敏感明文的 JSON
/// （session 与 transport params 本身都是 TLS 加密材料，仍需放在受保护
/// 容器里）。
final class QUICSessionCache: @unchecked Sendable {
    static let shared = QUICSessionCache()

    /// 与 aioquic 默认 ticket 生命周期一致；过期条目直接作废并删除。
    static let maximumAge: TimeInterval = 24 * 60 * 60

    private let lock = NSLock()
    private let directory: URL?
    private var memory: [String: QUICSessionCacheEntry] = [:]

    init(directory: URL? = nil) {
        self.directory = directory
        if let directory {
            try? FileManager.default.createDirectory(at: directory,
                                                     withIntermediateDirectories: true)
        }
    }

    func entry(host: String, port: UInt16, alpn: String,
               serverName: String?, policy: String = "") -> QUICSessionCacheEntry? {
        let key = Self.key(host: host, port: port, alpn: alpn,
                           serverName: serverName, policy: policy)
        lock.lock()
        defer { lock.unlock() }
        if let cached = memory[key] {
            if cached.age <= Self.maximumAge { return cached }
            memory.removeValue(forKey: key)
            removeFile(key)
            return nil
        }
        guard let loaded = loadFile(key) else { return nil }
        guard loaded.age <= Self.maximumAge else {
            removeFile(key)
            return nil
        }
        memory[key] = loaded
        return loaded
    }

    func store(_ entry: QUICSessionCacheEntry, host: String, port: UInt16,
               alpn: String, serverName: String?, policy: String = "") {
        let key = Self.key(host: host, port: port, alpn: alpn,
                           serverName: serverName, policy: policy)
        lock.lock()
        defer { lock.unlock() }
        memory[key] = entry
        persist(entry, key: key)
    }

    func remove(host: String, port: UInt16, alpn: String,
                serverName: String?, policy: String = "") {
        let key = Self.key(host: host, port: port, alpn: alpn,
                           serverName: serverName, policy: policy)
        lock.lock()
        defer { lock.unlock() }
        memory.removeValue(forKey: key)
        removeFile(key)
    }

    // MARK: - 持久化

    private static func key(host: String, port: UInt16, alpn: String,
                            serverName: String?, policy: String) -> String {
        "\(host)|\(port)|\(alpn)|\(serverName ?? "")|\(policy)"
    }

    private func fileURL(_ key: String) -> URL? {
        guard let directory else { return nil }
        var name = Data(key.utf8).base64EncodedString()
        name = name.replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "=", with: "")
        return directory.appendingPathComponent(name + ".json")
    }

    private func persist(_ entry: QUICSessionCacheEntry, key: String) {
        guard let url = fileURL(key) else { return }
        let object: [String: Any] = [
            "session": entry.session.base64EncodedString(),
            "transport_params": entry.peerTransportParameters.base64EncodedString(),
            "saved_at": entry.savedAt.timeIntervalSince1970,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: object) else {
            return
        }
        try? data.write(to: url, options: .atomic)
    }

    private func loadFile(_ key: String) -> QUICSessionCacheEntry? {
        guard let url = fileURL(key), let data = try? Data(contentsOf: url),
              let object = try? JSONSerialization.jsonObject(with: data)
                as? [String: Any],
              let sessionText = object["session"] as? String,
              let session = Data(base64Encoded: sessionText),
              let paramsText = object["transport_params"] as? String,
              let params = Data(base64Encoded: paramsText),
              let savedAt = object["saved_at"] as? Double else {
            return nil
        }
        return QUICSessionCacheEntry(
            session: session, peerTransportParameters: params,
            savedAt: Date(timeIntervalSince1970: savedAt))
    }

    private func removeFile(_ key: String) {
        guard let url = fileURL(key) else { return }
        try? FileManager.default.removeItem(at: url)
    }
}
