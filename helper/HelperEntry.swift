import Foundation

/// helper 入口。由 LaunchAgent 拉起，常驻持有 NE 会话。
@main
struct SDPHelperMain {
    static func main() {
        HelperDaemon.shared.run()
    }
}
