import Foundation

/// MASQUE 的调试日志：`MASQUE_DEBUG=1` 时输出到系统日志，正常路径不产生
/// 噪音。H3、h2 与 MASQUE 核心共用。
func masqueLog(_ message: @autoclosure () -> String) {
    if ProcessInfo.processInfo.environment["MASQUE_DEBUG"] != nil {
        NSLog("[masque] %@", message())
    }
}
