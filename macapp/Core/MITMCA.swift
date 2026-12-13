import Foundation
import FlameShared
import Security

/// MITM 根证书的安装与信任管理（主 App 侧）。
///
/// ## 谁来生成 CA
///
/// **NE 生成**，App 只负责引导用户信任。原因：CA 是纯本机工具，不需要交互；
/// 放在 NE 里生成可以保证「配置一开就有证书」，不必在两个进程里各写一套证书
/// 逻辑。App 要做的只有三件事：读到证书、装进用户信任域、把状态告诉用户。
///
/// ## 为什么用 `security` 命令而不是 Security API 写信任
///
/// 往用户信任域写 trust settings 的公开 API（`SecTrustSettingsSetTrustSettings`）
/// 需要管理员或已授权的上下文，直接调用会静默失败；`security add-trusted-cert`
/// 是系统自带的、行为明确的路径，失败时也有可读错误。代价是会弹一次系统确认，
/// 这正好符合「装根证书必须用户知情」的要求。
///
/// ## 边界
///
/// - 只操作**用户**信任域，不碰系统钥匙串（不要求 root）；
/// - 装机器的所有用户不会受影响；
/// - 删除信任后所有被解密的站点立刻校验失败——这是预期的安全语义。
enum MITMCA {
    enum Status: Equatable {
        /// NE 还没生成证书（MITM 未启用或隧道还没起来）。
        case notGenerated
        /// 证书已生成，但用户还没信任。
        case notTrusted
        /// 已安装并信任。
        case trusted
        /// 证书文件存在但解析失败。
        case invalid(String)

        var title: String {
            switch self {
            case .notGenerated: return "尚未生成"
            case .notTrusted: return "已生成，未信任"
            case .trusted: return "已信任"
            case .invalid(let reason): return "证书异常：\(reason)"
            }
        }

        var isTrusted: Bool { self == .trusted }
    }

    /// NE 写证书的位置：共享容器的 `mitm/ca-cert.pem`。
    static var certificateURL: URL? {
        SharedStore.dataDirectory?
            .appendingPathComponent("mitm", isDirectory: true)
            .appendingPathComponent("ca-cert.pem")
    }


    // MARK: - 状态

    static func status() -> Status {
        guard let url = certificateURL, FileManager.default.fileExists(atPath: url.path)
        else { return .notGenerated }
        guard let der = certificateDER() else { return .invalid("证书无法解析") }
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            return .invalid("证书无法解析")
        }
        return isTrusted(certificate) ? .trusted : .notTrusted
    }

    /// 证书是否在**用户**信任域里。
    ///
    /// 只查用户域：NE 解密只依赖本机用户信任；查系统域会误报「已信任」而实际
    /// 当前用户没同意过。
    static func isTrusted(_ certificate: SecCertificate) -> Bool {
        var certificates: CFArray?
        let status = SecTrustSettingsCopyCertificates(.user, &certificates)
        guard status == errSecSuccess, let list = certificates as? [SecCertificate] else {
            return false
        }
        let target = SecCertificateCopyData(certificate) as Data
        guard let matched = list.first(where: { SecCertificateCopyData($0) as Data == target }) else {
            return false
        }
        // 校验实际信任策略：用户可能在钥匙串中设为「永不信任（Deny）」，
        // 仅出现在信任列表中不代表已被信任。
        var trustSettings: CFArray?
        let tsStatus = SecTrustSettingsCopyTrustSettings(matched, .user, &trustSettings)
        guard tsStatus == errSecSuccess, let records = trustSettings as? [[String: Any]] else {
            return false
        }
        // 空数组在 Apple SecTrustSettings 语义中等价于「始终信任（TrustRoot）」。
        if records.isEmpty { return true }
        for record in records {
            guard let raw = record[kSecTrustSettingsResult as String] as? NSNumber else {
                // 未显式写 result 键时默认视为 trustRoot。
                return true
            }
            let result = SecTrustSettingsResult(rawValue: raw.uint32Value)
            if result == .trustRoot || result == .trustAsRoot {
                return true
            }
        }
        return false
    }

    /// 证书 DER（从 PEM 解 base64）。
    static func certificateDER() -> Data? {
        guard let url = certificateURL,
              let pem = try? String(contentsOf: url, encoding: .utf8) else {
            return nil
        }
        let base64 = pem
            .components(separatedBy: .newlines)
            .filter { !$0.isEmpty && !$0.hasPrefix("-----") }
            .joined()
        return Data(base64Encoded: base64)
    }

    // MARK: - 安装 / 移除

    /// 把证书装进用户信任域。失败抛出带 stderr 的错误。
    static func install() throws {
        guard let url = certificateURL, FileManager.default.fileExists(atPath: url.path)
        else {
            throw MITMCAError.notGenerated
        }
        try runSecurity(["add-trusted-cert", "-r", "trustRoot", url.path])
        guard status() == .trusted else {
            throw MITMCAError.notEffective
        }
    }

    /// 移除用户信任。证书文件保留，方便重新安装。
    static func removeTrust() throws {
        guard let url = certificateURL, FileManager.default.fileExists(atPath: url.path)
        else {
            throw MITMCAError.notGenerated
        }
        try runSecurity(["remove-trusted-cert", url.path])
        guard status() != .trusted else {
            throw MITMCAError.stillTrusted
        }
    }

    /// 将 CA 证书导出为 `.crt`（PEM）文件。
    static func exportCRT(to destination: URL) throws {
        guard let url = certificateURL, FileManager.default.fileExists(atPath: url.path) else {
            throw MITMCAError.notGenerated
        }
        let data = try Data(contentsOf: url)
        try data.write(to: destination, options: .atomic)
    }

    // MARK: - 内部

    private static func runSecurity(_ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        process.arguments = arguments
        let stderr = Pipe()
        process.standardError = stderr
        process.standardOutput = FileHandle.nullDevice
        try process.run()
        // 先读尽 stderr 再 waitUntilExit，避免子进程输出撑满管道缓冲导致死锁。
        let errData = stderr.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let message = String(data: errData, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if message.localizedCaseInsensitiveContains("canceled by the user")
                || message.localizedCaseInsensitiveContains("user canceled")
                || message.contains("-60006") {
                throw MITMCAError.userCanceled
            }
            throw MITMCAError.commandFailed(process.terminationStatus,
                                            message.isEmpty ? "security 命令失败" : message)
        }
    }
}

enum MITMCAError: LocalizedError {
    case notGenerated
    case notEffective
    case stillTrusted
    case userCanceled
    case commandFailed(Int32, String)

    var errorDescription: String? {
        switch self {
        case .notGenerated:
            return "还没有 CA 证书。请先启用 HTTPS 解密并连接一次隧道，系统会自动生成证书。"
        case .notEffective:
            return "已执行安装命令，但证书仍未进入信任域。请检查系统弹窗是否被取消。"
        case .stillTrusted:
            return "已执行移除命令，但证书仍在信任域。请检查系统弹窗是否被取消。"
        case .userCanceled:
            return nil
        case .commandFailed(let code, let message):
            return "security 命令失败（\(code)）：\(message)"
        }
    }
}
