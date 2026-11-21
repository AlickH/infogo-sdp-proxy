import Foundation

/// MITM / 抓包的全局设置（不属于单份配置档案）。
///
/// ## 为什么放在 UserDefaults 而不是 profile YAML
///
/// 这两项是**本机能力开关**，和 DNS 模式、跳过代理网段一样：换一份机场配置
/// 不该改变「我这台机器解不解密 HTTPS」。真正随配置走的是规则（URL-REGEX /
/// USER-AGENT）与改写规则，它们本来就在 profile 里。
///
/// 主 App 只负责存这两个开关并把它们写进 `ne-config.json`；
/// 证书生成在 NE、信任安装在主 App（见 `MITMCA`）。
enum MITMSettings {
    private enum Key {
        static let enabled = "mitm.enabled"
        static let hostnames = "mitm.hostnames"
        static let capture = "mitm.capture"
    }

    /// 是否启用 HTTPS 解密。默认关闭——解密是侵入性能力，必须显式打开。
    static var isEnabled: Bool {
        UserDefaults.standard.bool(forKey: Key.enabled)
    }

    /// 解密名单的原始文本：一行一个 Surge 风格 host 模式。
    static var hostnameText: String {
        UserDefaults.standard.string(forKey: Key.hostnames) ?? ""
    }

    /// 解析后的 host 模式列表（去掉空行与行内空白）。
    static var hostnames: [String] {
        hostnameText
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    /// 是否把请求/响应 body、头落盘。默认关闭，只留内存里的最近事务。
    static var isCaptureEnabled: Bool {
        UserDefaults.standard.bool(forKey: Key.capture)
    }

    static func save(enabled: Bool, hostnameText: String, capture: Bool) {
        let defaults = UserDefaults.standard
        defaults.set(enabled, forKey: Key.enabled)
        defaults.set(hostnameText, forKey: Key.hostnames)
        defaults.set(capture, forKey: Key.capture)
    }
}
