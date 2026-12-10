import Foundation

/// kcptun 的 KCP 参数档位（对齐 `std.PredefinedModes`）。
///
/// 任务要求的 `nodelay=1 interval=10 resend=2 nc=1` 对应 kcptun 的 `fast3`。
struct KCPTunMode {
    let name: String
    let nodelay: Int
    let interval: Int
    let resend: Int
    let congestionControlOff: Int

    static let presets: [String: KCPTunMode] = [
        "fast3": KCPTunMode(name: "fast3", nodelay: 1, interval: 10, resend: 2,
                            congestionControlOff: 1),
        "fast2": KCPTunMode(name: "fast2", nodelay: 1, interval: 20, resend: 2,
                            congestionControlOff: 1),
        "fast": KCPTunMode(name: "fast", nodelay: 0, interval: 30, resend: 2,
                           congestionControlOff: 1),
        "normal": KCPTunMode(name: "normal", nodelay: 0, interval: 40, resend: 2,
                             congestionControlOff: 1),
    ]

    static func named(_ name: String) -> KCPTunMode? {
        presets[name.lowercased()]
    }
}

/// 一个 ss 节点上的 kcptun 客户端参数。
///
/// 字段来源有两种，优先级从高到低：
/// 1. 界面 schema 的 `kcptun-server` / `kcptun-key` / `kcptun-crypt` / `kcptun-mode`；
/// 2. Clash 订阅的 `plugin: kcptun` + `plugin-opts: {host, port, key, crypt, mode}`。
struct KCPTunOptions {
    var host: String
    var port: UInt16
    var key: String
    var cipher: KCPTunCipher
    var mode: KCPTunMode
    /// kcptun 的 UDP 包大小；KCP 的 mtu 会扣掉 crypt 包头。
    var mtu = 1350
    var sendWindow = 128
    var receiveWindow = 512
    /// 默认压缩（kcptun 服务端默认开）；`plugin-opts.nocomp: true` 时关闭。
    var compression = true
    /// 我们自己向对端通告的 smux 接收窗口。
    var streamBuffer = 1 << 20
    var frameSize = 8192

    /// 节点是否启用了 kcptun 传输。
    static func isEnabled(config: [String: String]) -> Bool {
        config["plugin"]?.lowercased() == "kcptun"
            || !(config["kcptun-server"] ?? "").isEmpty
    }

    /// 是否是界面 schema 里的显式字段（不是订阅的 plugin-opts）。
    static func isExplicit(config: [String: String]) -> Bool {
        !(config["kcptun-server"] ?? "").isEmpty
    }

    static func from(config: [String: String],
                     maps: [String: [String: String]]) throws -> KCPTunOptions {
        let pluginOptions = maps["plugin-opts"] ?? [:]
        let explicit = isExplicit(config: config)

        let serverText: String
        if explicit {
            serverText = config["kcptun-server"] ?? ""
        } else {
            let host = pluginOptions["host"] ?? config["server"] ?? ""
            let port = pluginOptions["port"] ?? config["port"] ?? ""
            if host.contains(":") && !host.hasPrefix("[") {
                serverText = "[\(host)]:\(port)"
            } else {
                serverText = "\(host):\(port)"
            }
        }
        guard let endpoint = parseEndpoint(serverText) else {
            throw DialerError.badConfig(
                "kcptun 需要 host:port（界面字段 kcptun-server，订阅写 plugin-opts.port 或节点 port）")
        }

        let rawKey = explicit
            ? (config["kcptun-key"] ?? "")
            : (pluginOptions["key"] ?? "")
        let key = rawKey.isEmpty ? "it's a secrect" : rawKey

        let cryptName = explicit
            ? (config["kcptun-crypt"] ?? "aes")
            : (pluginOptions["crypt"] ?? "aes")
        guard let cipher = KCPTunCipher(name: cryptName) else {
            if cryptName.lowercased() == "sm4" {
                throw DialerError.badConfig(
                    "kcptun 不支持 crypt=sm4（kcp-go 有该算法，原生实现明确不接入）；"
                        + "请改用 " + KCPTunCipher.supportedNames.joined(separator: "/"))
            }
            throw DialerError.badConfig(
                "kcptun 不支持 crypt=\(cryptName)；原生实现只支持 "
                    + KCPTunCipher.supportedNames.joined(separator: "/"))
        }

        let rawMode = explicit
            ? (config["kcptun-mode"] ?? "")
            : (pluginOptions["mode"] ?? "")
        let modeName = rawMode.isEmpty ? "fast" : rawMode
        guard let mode = KCPTunMode.named(modeName) else {
            throw DialerError.badConfig(
                "kcptun 不支持 mode=\(modeName)；可选 "
                    + KCPTunMode.presets.keys.sorted().joined(separator: "/"))
        }

        // FEC（datashard/parityshard）与 smux v1 没有实现：mihomo 订阅缺省为
        // datashard=10 / parityshard=3，因此订阅模式省略或非零均明确拒绝，
        // 避免静默按 0/0 拨号造成对端解不开。
        if !explicit {
            let dsText = (pluginOptions["datashard"] ?? "").trimmingCharacters(in: .whitespaces)
            let psText = (pluginOptions["parityshard"] ?? "").trimmingCharacters(in: .whitespaces)
            let ds = dsText.isEmpty ? 10 : (Int(dsText) ?? -1)
            let ps = psText.isEmpty ? 3 : (Int(psText) ?? -1)
            if ds != 0 {
                throw DialerError.badConfig("kcptun 原生实现未实现 FEC（datashard=\(dsText.isEmpty ? "缺省10" : dsText)）")
            }
            if ps != 0 {
                throw DialerError.badConfig("kcptun 原生实现未实现 FEC（parityshard=\(psText.isEmpty ? "缺省3" : psText)）")
            }
        }
        if let version = Int(pluginOptions["smuxver"] ?? "2"), version != 2 {
            throw DialerError.badConfig("kcptun 原生实现只支持 smuxver=2（收到 \(version)）")
        }

        var options = KCPTunOptions(host: endpoint.host, port: endpoint.port,
                                    key: key, cipher: cipher, mode: mode)
        options.compression = !["true", "1", "yes"].contains(
            (pluginOptions["nocomp"] ?? "").lowercased())
        return options
    }

    /// 订阅里出现原生实现覆盖不了的能力时，让节点注册失败，而不是注册一个
    /// 会在拨号时才报错的实现。
    static func supportsSubscription(config: [String: String],
                                     maps: [String: [String: String]]) -> Bool {
        if isExplicit(config: config) { return true }
        return (try? from(config: config, maps: maps)) != nil
    }

    /// `host:port` 与 `[::1]:port`。
    static func parseEndpoint(_ text: String) -> (host: String, port: UInt16)? {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("[") {
            guard let close = trimmed.firstIndex(of: "]") else { return nil }
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
            let rest = trimmed[trimmed.index(after: close)...]
            guard rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()) else { return nil }
            return host.isEmpty ? nil : (host, port)
        }
        guard let colon = trimmed.lastIndex(of: ":") else { return nil }
        let host = String(trimmed[..<colon])
        guard !host.isEmpty, let port = UInt16(trimmed[trimmed.index(after: colon)...]) else {
            return nil
        }
        return (host, port)
    }
}
