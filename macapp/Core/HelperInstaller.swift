import Foundation

/// 安装 helper 为 LaunchAgent，并确保它在运行。
///
/// helper 是 App 包内 Contents/Library/LoginItems 下的独立 .app
/// （自己持有 App ID 与 Developer ID profile），随登录启动、不依赖 UI。
enum HelperInstaller {
    static var plistPath: String {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/\(HelperProtocol.label).plist").path
    }

    static var helperBinary: String? {
        guard let exe = Bundle.main.executableURL?.deletingLastPathComponent() else { return nil }
        // Contents/MacOS → Contents/Library/LoginItems/SDPHelper.app/Contents/MacOS/SDPHelper
        let p = exe.deletingLastPathComponent()
            .appendingPathComponent("Library/LoginItems/SDPHelper.app/Contents/MacOS/SDPHelper")
        return FileManager.default.isExecutableFile(atPath: p.path) ? p.path : nil
    }

    static func ensureRunning() {
        guard let binary = helperBinary else {
            NSLog("[helper] 未找到可执行文件（构建时未内嵌？）")
            return
        }
        if HelperClient.shared.isAlive() { return }

        let plist: [String: Any] = [
            "Label": HelperProtocol.label,
            "ProgramArguments": [binary],
            "RunAtLoad": true,
            "KeepAlive": true,
            // 必须跑在当前用户的 Aqua 会话里，才能访问该用户的 NE 配置
            "LimitLoadToSessionType": "Aqua",
        ]
        guard let data = try? PropertyListSerialization.data(
            fromPropertyList: plist, format: .xml, options: 0) else { return }
        try? FileManager.default.createDirectory(
            atPath: (plistPath as NSString).deletingLastPathComponent,
            withIntermediateDirectories: true)
        try? data.write(to: URL(fileURLWithPath: plistPath))
        _ = run("/bin/launchctl", ["unload", plistPath])
        _ = run("/bin/launchctl", ["load", plistPath])
        NSLog("[helper] LaunchAgent 已加载")
    }

    @discardableResult
    private static func run(_ path: String, _ args: [String]) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do {
            try p.run()
            p.waitUntilExit()
            return p.terminationStatus
        } catch {
            return -1
        }
    }
}
