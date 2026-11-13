import Foundation
import Combine

/// 配置档案的读写。
///
/// 规则、代理、策略组都只存在于这一个 YAML 文件里——它们是**用户数据**，
/// 不是代码常量。这样用户能直接看到实际生效的全部规则，也能手改、
/// 导出、同步。
///
/// 存两份：
/// - App Group 里一份，扩展读它（沙箱进程只能访问容器）
/// - 用户可见位置一份，供编辑与备份
final class ProfileStore: ObservableObject, @unchecked Sendable {
    static let shared = ProfileStore()

    /// 当前档案
    @Published private(set) var profile = Profile()
    /// 原始 YAML 文本（界面文本框直接编辑它）
    @Published private(set) var text = ""

    private let lock = NSLock()
    private var loaded = false

    private init() {}

    // MARK: - 路径

    /// 扩展读的那份（App Group 容器内）
    static var containerPath: String {
        SharedStore.fileURL("profile.yaml")?.path ?? ""
    }

    /// 用户可直接打开的那份（在 App 支持目录，可用 Finder 访问）
    static var userVisibleURL: URL? {
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory,
                                                  in: .userDomainMask).first else { return nil }
        let dir = base.appendingPathComponent("SDPProxy", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("profile.yaml")
    }

    // MARK: - 读写

    func load() {
        lock.lock(); defer { lock.unlock() }
        guard !loaded else { return }
        loaded = true

        // 优先读用户可见位置（用户可能手工编辑过），没有再读容器内
        var raw: String?
        if let url = Self.userVisibleURL, let s = try? String(contentsOf: url, encoding: .utf8) {
            raw = s
        } else if !Self.containerPath.isEmpty,
                  let s = try? String(contentsOfFile: Self.containerPath, encoding: .utf8) {
            raw = s
        }

        if let raw, !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            text = raw
            profile = ProfileYAML.parse(raw)
        } else {
            // 首次运行：写入默认档案。默认内容只是「能跑通」的最小集，
            // 不预置任何企业内网规则——那些属于用户数据。
            let defaults = Self.defaultProfile()
            let s = ProfileYAML.serialize(defaults)
            text = s
            profile = defaults
            persist(s)
        }
        NSLog("[profile] 载入：代理 %d / 规则 %d", profile.proxies.count, profile.rules.count)
    }

    /// 用一段新的 YAML 文本替换当前档案。
    /// 返回解析结果是否包含有效规则（供界面提示）。
    @discardableResult
    func replace(text newText: String) -> Bool {
        let parsed = ProfileYAML.parse(newText)
        lock.lock()
        text = newText
        profile = parsed
        persist(newText)
        lock.unlock()
        return !parsed.rules.isEmpty
    }

    /// 校验一段 YAML，返回问题描述（空数组表示没问题）
    func validate(_ candidate: String) -> [String] {
        var problems: [String] = []
        let parsed = ProfileYAML.parse(candidate)

        if parsed.rules.isEmpty {
            problems.append("没有任何规则：所有流量都会走系统默认路由")
        }
        let hasMatch = parsed.rules.contains {
            ProfileRule.parse($0)?.kind == .match
        }
        if !hasMatch {
            problems.append("缺少 MATCH 兜底规则：未命中的流量将直连")
        }

        // 规则里引用的策略必须存在
        let known = Set(parsed.proxies.map(\.name) + parsed.proxyGroups.map(\.name)
                        + ["DIRECT", "REJECT"])
        for line in parsed.rules {
            guard let r = ProfileRule.parse(line) else {
                problems.append("无法解析的规则：\(line)")
                continue
            }
            if !known.contains(r.policy) {
                problems.append("规则引用了不存在的策略「\(r.policy)」：\(line)")
            }
        }
        return problems
    }

    // MARK: - 持久化

    private func persist(_ content: String) {
        if !Self.containerPath.isEmpty {
            try? content.write(toFile: Self.containerPath, atomically: true, encoding: .utf8)
        }
        if let url = Self.userVisibleURL {
            try? content.write(to: url, atomically: true, encoding: .utf8)
        }
    }

    // MARK: - 默认档案

    static func defaultProfile() -> Profile {
        var p = Profile()
        p.proxies = [
            .init(name: "SDP", type: "sdp"),
            .init(name: "WG", type: "wireguard"),
            .init(name: "TS", type: "tailscale"),
        ]
        p.rules = [
            "MATCH,DIRECT",
        ]
        return p
    }

}
