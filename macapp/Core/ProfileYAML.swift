import Foundation

/// 配置档案的 YAML 读写，兼容 Clash 的常用子集。
///
/// 为什么不引 YAML 库：Clash 配置用到的语法很窄——三层键、
/// 映射列表、字符串列表，没有锚点、多文档、复杂类型。为此引一个
/// 通用库反而要处理它支持而我们用不到的边界。这里只实现实际出现的
/// 结构，遇到不认识的键原样跳过（不报错、不丢失）。
enum ProfileYAML {

    // MARK: - 读

    static func parse(_ text: String) -> Profile {
        var profile = Profile()
        var section = ""            // proxies / proxy-groups / rules
        var current: [String: Any] = [:]   // 当前正在收集的映射项
        var currentList: [String] = []     // 当前正在收集的字符串列表
        var currentKey = ""
        var providerName = ""
        var providerIndent = Int.max

        func flush() {
            if !current.isEmpty {
                append(item: current, to: &profile, section: section)
                current = [:]
            }
            if !currentList.isEmpty {
                appendList(currentList, key: currentKey, to: &profile, section: section)
                currentList = []
                currentKey = ""
            }
        }

        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(raw)
            // 去掉整行注释与行尾空白（不处理引号内的 #，配置里极少见）
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }

            let indent = line.prefix { $0 == " " }.count

            // 顶层键
            if indent == 0, trimmed.hasSuffix(":") {
                flush()
                section = String(trimmed.dropLast()).lowercased()
                continue
            }
            if indent == 0, let colon = trimmed.firstIndex(of: ":") {
                // 顶层的其他标量键（port / mode 等）忽略，但不算错误
                flush()
                section = ""
                _ = colon
                continue
            }

            switch section {
            case "rules":
                if trimmed.hasPrefix("- ") {
                    let v = String(trimmed.dropFirst(2))
                    appendRule(v, to: &profile)
                } else if trimmed.hasPrefix("-") {
                    // 允许 `-` 单独一行表示空项，直接跳过
                    continue
                }
            case "rule-providers", "rule_providers":
                // 形如：
                //   rule-providers:
                //     apple:
                //       type: http
                //       behavior: classical
                //       url: "https://..."
                // 缩进按**相对层级**判断，不写死空格数：本地配置常见
                // 2 空格，YAML 也允许 4 空格。写死会在另一种缩进风格下
                // 整个块都解析不出来。
                if let colon = trimmed.firstIndex(of: ":") {
                    let key = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
                    let rest = String(trimmed[trimmed.index(after: colon)...])
                        .trimmingCharacters(in: .whitespaces)

                    if rest.isEmpty {
                        // `corp:` —— 新的一层：如果 providerName 已经有值，
                        // 说明这是 provider 内部的子块（type/behavior），忽略；
                        // 否则它就是 provider 名字。
                        if indent <= providerIndent {
                            providerName = key
                            providerIndent = indent
                        }
                    } else if key == "url", !providerName.isEmpty {
                        profile.ruleProviders[providerName] = unquote(rest)
                    }
                }

            case "proxies", "proxy-groups", "proxy_groups":
                if trimmed.hasPrefix("- ") {
                    flush()
                    let rest = String(trimmed.dropFirst(2))
                    if let colon = rest.firstIndex(of: ":") {
                        let k = String(rest[..<colon]).trimmingCharacters(in: .whitespaces)
                        let v = String(rest[rest.index(after: colon)...])
                            .trimmingCharacters(in: .whitespaces)
                        current[k] = unquote(v)
                    } else {
                        current["name"] = unquote(rest)
                    }
                } else if indent >= 2, let colon = trimmed.firstIndex(of: ":") {
                    let k = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
                    let v = String(trimmed[trimmed.index(after: colon)...])
                        .trimmingCharacters(in: .whitespaces)
                    if v.isEmpty {
                        // 后面跟的是列表（如 proxies:）
                        flush()
                        currentKey = k
                    } else if v.hasPrefix("[") {
                        // 行内列表 [a, b]
                        let inner = v.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                        current[k] = inner.split(separator: ",")
                            .map { unquote($0.trimmingCharacters(in: .whitespaces)) }
                    } else {
                        current[k] = unquote(v)
                    }
                } else if indent >= 4, trimmed.hasPrefix("- "), !currentKey.isEmpty {
                    currentList.append(unquote(String(trimmed.dropFirst(2))))
                }
            default:
                continue
            }
        }
        flush()
        return profile
    }

    private static func appendRule(_ line: String, to profile: inout Profile) {
        let v = unquote(line.trimmingCharacters(in: .whitespaces))
        guard !v.isEmpty else { return }
        profile.rules.append(v)
    }

    private static func append(item: [String: Any], to profile: inout Profile, section: String) {
        switch section {
        case "proxies":
            guard let name = item["name"] as? String, !name.isEmpty else { return }
            let type = (item["type"] as? String) ?? ""
            var fields: [String: String] = [:]
            for (k, v) in item {
                if let s = v as? String { fields[k] = s }
            }
            profile.proxies.append(.init(name: name, type: type, fields: fields))
        case "proxy-groups", "proxy_groups":
            guard let name = item["name"] as? String, !name.isEmpty else { return }
            let type = (item["type"] as? String) ?? "select"
            let list = (item["proxies"] as? [String]) ?? []
            profile.proxyGroups.append(.init(name: name, type: type, proxies: list))
        default:
            break
        }
    }

    private static func appendList(_ list: [String], key: String,
                                   to profile: inout Profile, section: String) {
        guard key == "proxies", !list.isEmpty else { return }
        let last = profile.proxies.count - 1
        guard last >= 0 else { return }
        // 形如 `proxies:` 后跟列表的策略组字段
        if section == "proxy-groups" || section == "proxy_groups" {
            let groupLast = profile.proxyGroups.count - 1
            if groupLast >= 0 { profile.proxyGroups[groupLast].proxies = list }
        }
    }

    private static func unquote(_ s: String) -> String {
        var v = s
        if v.count >= 2, (v.hasPrefix("\"") && v.hasSuffix("\"")) ||
                        (v.hasPrefix("'") && v.hasSuffix("'")) {
            v = String(v.dropFirst().dropLast())
        }
        return v
    }

    // MARK: - 写

    static func serialize(_ profile: Profile) -> String {
        var out: [String] = []

        out.append("proxies:")
        for p in profile.proxies {
            out.append("  - name: \(p.name)")
            out.append("    type: \(p.type)")
            for (k, v) in p.fields.sorted(by: { $0.key < $1.key })
            where k != "name" && k != "type" {
                out.append("    \(k): \(v)")
            }
        }

        out.append("proxy-groups:")
        for g in profile.proxyGroups {
            out.append("  - name: \(g.name)")
            out.append("    type: \(g.type)")
            out.append("    proxies: [\(g.proxies.joined(separator: ", "))]")
        }

        out.append("rules:")
        for r in profile.rules {
            out.append("  - \(r)")
        }
        return out.joined(separator: "\n") + "\n"
    }
}
