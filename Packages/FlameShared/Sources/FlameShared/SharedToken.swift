import Foundation

/// App 与 NE 扩展共享的登录令牌。
///
/// 两端都在 App Group 容器里（UI 沙箱与扩展沙箱共用），
/// 因此直接用容器内的文件，不需要 `/Users/Shared` 这类沙箱外路径。
/// 旧实现用 `/Users/Shared/SDPProxy`，那是 SystemExtension 以 root 运行
/// 时代的遗留；现在两端都是普通沙箱进程，走 group container 即可。
public enum SharedToken {
    public static let authStateNotificationName = "com.alick.flame.sdp.authStateChanged"

    private static var fileURL: URL? { SharedStore.fileURL("token.txt") }
    private static var expiredFileURL: URL? { SharedStore.fileURL("sdp-token-expired") }

    public static func write(_ token: String?) {
        guard let url = fileURL else { return }
        let value = token ?? ""
        guard let data = value.data(using: .utf8) else { return }
        try? data.write(to: url, options: .atomic)
        SharedStore.secure(url)
        if !value.isEmpty {
            clearExpired()
        }
    }

    public static func read() -> String? {
        guard let url = fileURL,
              let data = try? Data(contentsOf: url),
              let s = String(data: data, encoding: .utf8), !s.isEmpty else { return nil }
        return s
    }

    public static func markExpired(reason: String = "token_expired") {
        guard let url = expiredFileURL else { return }
        let payload = "\(Int(Date().timeIntervalSince1970)):\(reason)"
        if let data = payload.data(using: .utf8) {
            try? data.write(to: url, options: .atomic)
            SharedStore.secure(url)
        }
        postAuthStateChanged()
    }

    public static func clearExpired() {
        guard let url = expiredFileURL else { return }
        let existed = FileManager.default.fileExists(atPath: url.path)
        if existed {
            try? FileManager.default.removeItem(at: url)
            postAuthStateChanged()
        }
    }

    public static func isExpired() -> Bool {
        guard let url = expiredFileURL else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }

    private static func postAuthStateChanged() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(authStateNotificationName as CFString),
            nil,
            nil,
            true
        )
    }
}
