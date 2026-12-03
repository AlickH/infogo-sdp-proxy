import Foundation

/// 配置档案的 YAML 读写，兼容 Clash 的常用子集。
///
/// 为什么不引 YAML 库：Clash 配置用到的语法很窄——三层键、
/// 映射列表、字符串列表，没有锚点、多文档、复杂类型。为此引一个
/// 通用库反而要处理它支持而我们用不到的边界。这里只实现实际出现的
/// 结构，遇到不认识的键原样跳过（不报错、不丢失）。
public enum ProfileYAML {

    /// 块式嵌套 map 的键：这些键的下一层缩进是 map 的字段。
    ///
    /// 第二层 map（如 `ws-opts.headers`）不需要列在这里——解析器按缩进
    /// 自动识别，见 parse() 里的 nestedSubKey。
    private static let nestedMapKeys: Set<String> = [
        "reality-opts", "ws-opts", "grpc-opts",
        "http-opts", "xhttp-opts", "h2-opts", "httpupgrade-opts", "plugin-opts",
        "ech-opts", "realm-opts", "mkcp-opts", "kcp-opts", "mekya-opts",
        "restls-opts", "shadow-tls-opts", "jls-opts", "tlsmirror-opts", "obfs-opts",
        "smux", "httpmask", "headers", "ip-stack", "amnezia-wg-option",
        "ss-opts", "ws-headers", "peer-info", "mux",
    ]

    /// 块式 map 列表的键（`peers:` / `orbit:`），每项本身是一个子映射。
    private static let mapListKeys: Set<String> = [
        "peers", "orbit",
    ]

    // MARK: - 读

    public static func parse(_ text: String) -> Profile {
        // 订阅是不可信输入：限制总大小，避免一份超大 YAML 拖垮主线程/NE。
        guard text.utf8.count <= 16 * 1024 * 1024 else { return Profile() }
        var profile = Profile()
        var section = ""            // proxies / proxy-groups / rules
        var current: [String: Any] = [:]   // 当前正在收集的映射项
        var currentList: [String] = []     // 当前正在收集的字符串列表
        var currentKey = ""
        /// 块式嵌套 map（目前覆盖 reality-opts / ws-opts / grpc-opts 的第一层）
        var nestedKey: String?
        var nestedIndent = 0
        var nestedMap: [String: String] = [:]
        /// 嵌套 map 里**再一层或多层** map 的键栈，如 ws-opts.headers 或
        /// xhttp-opts.download-settings.reality-opts。
        ///
        /// 值是扁平 key（`headers.Host`），因为 `Profile.Proxy.maps` 只有两层；
        /// 这个编码由 `FlowMap` 负责还原。
        var nestedSubStack: [(key: String, indent: Int)] = []
        /// 嵌套 map 里的块列表（如 realm-opts.stun-servers 写成 `- a`）。
        /// 取值压成逗号串存进 maps（maps 只有两层、值为字符串）。
        var nestedListKey: String?
        var nestedListValues: [String] = []
        /// 块式 map 列表（如 wireguard `peers:`、zerotier `orbit:`）。
        var mapListKey: String?
        var mapListIndent = 0
        var mapListItemIndent: Int?
        var mapListItems: [[String: Any]] = []
        var mapListCurrent: [String: Any] = [:]
        var mapListSubKey: String?
        var mapListSubValues: [String] = []
        var providerName = ""
        /// provider 直接子层级的缩进，用于排除 health-check 等嵌套子块里的同名字段
        var providerFieldIndent: Int? = nil
        var providerOverrideIndent: Int? = nil
        /// proxies / proxy-groups 段里条目的缩进层级，用于区分条目与列表值
        var itemIndent: Int? = nil
        var providerIndent = Int.max
        var providerExcludeFilters: [String: String] = [:]
        /// 顶层 `sub-rules:` 段里正在收集的子规则名
        var subRuleName = ""
        var subRuleNames = Set<String>()

        func currentNestedPrefix() -> String {
            nestedSubStack.map(\.key).joined(separator: ".")
        }

        func flushNestedList() {
            if let listKey = nestedListKey, !nestedListValues.isEmpty {
                nestedMap[listKey] = nestedListValues.joined(separator: ",")
            }
            nestedListKey = nil
            nestedListValues = []
        }

        /// 退出缩进 >= indent 的所有子 map 层级；仅在该键下没有任何子键/列表值时
        /// 才保留空串（例如 `short-id:` 后无值），避免为已有子键的父 map（如
        /// `headers:`、`kcp:`）写入多余的 `""` 键。
        func popNestedSub(to indent: Int) {
            while let top = nestedSubStack.last, indent <= top.indent {
                let popped = nestedSubStack.removeLast()
                let parentPrefix = currentNestedPrefix()
                let fullKey = parentPrefix.isEmpty ? popped.key : "\(parentPrefix).\(popped.key)"
                if !nestedMap.keys.contains(where: { $0 == fullKey || $0.hasPrefix(fullKey + ".") }) {
                    nestedMap[fullKey] = ""
                }
            }
        }

        func flushNested() {
            flushNestedList()
            popNestedSub(to: Int.min)
            if let key = nestedKey, !nestedMap.isEmpty {
                current[key] = nestedMap
            }
            nestedKey = nil
            nestedMap = [:]
            nestedSubStack = []
            nestedListKey = nil
            nestedListValues = []
        }

        func flushMapListSub() {
            if let sub = mapListSubKey, !mapListSubValues.isEmpty {
                mapListCurrent[sub] = mapListSubValues
            }
            mapListSubKey = nil
            mapListSubValues = []
        }

        func flushMapList() {
            flushMapListSub()
            if !mapListCurrent.isEmpty {
                mapListItems.append(mapListCurrent)
                mapListCurrent = [:]
            }
            if let key = mapListKey, !mapListItems.isEmpty {
                current[key] = mapListItems
            }
            mapListKey = nil
            mapListIndent = 0
            mapListItemIndent = nil
            mapListItems = []
            mapListCurrent = [:]
            mapListSubKey = nil
            mapListSubValues = []
        }

        /// 把正在收集的列表挂到当前条目上。
        ///
        /// **不能等 flush 时再挂**：原先遇到 `use:`（值为空、后跟块列表）
        /// 就先 flush 了整个条目，于是 `use:` 之后的 `exclude-filter`、
        /// `uselightgbm` 等字段全部落到一个新的空条目里，随后被丢弃。
        /// 实测表现是机场订阅的 exclude-filter 不生效，auto 组选中了
        /// 「剩余流量：3.11 TB」这类不可拨号的假节点。
        func flushList() {
            if !currentList.isEmpty, !currentKey.isEmpty {
                current[currentKey] = currentList
            }
            currentList = []
            currentKey = ""
        }

        func flush() {
            flushNested()
            flushMapList()
            flushList()
            if !current.isEmpty {
                append(item: current, to: &profile, section: section)
                current = [:]
            }
        }

        // Swift 把 CRLF 视为一个 Character，`split(separator: "\n")` 不会
        // 在 CRLF 处切分；订阅文本来自 Windows/HTTP 时整份配置会变成一行。
        // 先归一化换行，再逐行解析。
        let normalized = text
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        for raw in normalized.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(raw)
            // 去掉整行注释与行尾空白（不处理引号内的 #，配置里极少见）
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }

            let indent = line.prefix { $0 == " " }.count

            // 顶层键（0 缩进的 `- ` 列表项属于当前段，不能清空 section）
            let isSeqItem = trimmed.hasPrefix("- ") || trimmed == "-"
            if indent == 0, !isSeqItem, trimmed.hasSuffix(":") {
                flush()
                section = String(trimmed.dropLast()).lowercased()
                // 每个顶层段的条目缩进可能不同，进入新段时重新探测
                itemIndent = nil
                continue
            }
            if indent == 0, !isSeqItem, let colon = trimmed.firstIndex(of: ":") {
                // 顶层标量键：既结束上一段，本身也可能是要接管的设置
                // （Clash 的 port / mixed-port / socks-port / allow-lan）。
                flush()
                section = ""
                let key = trimmed[trimmed.startIndex..<colon]
                    .trimmingCharacters(in: .whitespaces).lowercased()
                let value = trimmed[trimmed.index(after: colon)...]
                    .trimmingCharacters(in: .whitespaces)
                applyClashListener(key: key, value: unquote(value), into: &profile)
                continue
            }

            switch section {
            // Clash 的 `authentication` 是块列表（`- "user:pass"`），
            // 本项目只支持一个本地代理账号，取第一条即止。
            case "authentication":
                if trimmed.hasPrefix("- "), profile.general.localProxyUser.isEmpty {
                    let item = unquote(String(trimmed.dropFirst(2))
                        .trimmingCharacters(in: .whitespaces))
                    if let colon = item.firstIndex(of: ":") {
                        profile.general.localProxyUser = String(item[..<colon])
                        profile.general.localProxyPassword = String(item[item.index(after: colon)...])
                    }
                }
            case "rules":
                if trimmed.hasPrefix("- ") {
                    let v = String(trimmed.dropFirst(2))
                    appendRule(v, to: &profile)
                } else if trimmed.hasPrefix("-") {
                    // 允许 `-` 单独一行表示空项，直接跳过
                    continue
                }
            case "sub-rules", "sub_rules":
                // mihomo 顶层子规则表：
                //   sub-rules:
                //     sub1:
                //       - MATCH,REJECT
                //     sub2: [DOMAIN,example.com,DIRECT, MATCH,DIRECT]
                //
                // 名字是精确字符串（区分大小写），重复声明在 YAML 语义里是
                // 非法配置——不静默合并，记进 parseIssues 由上层明确报错。
                if trimmed.hasPrefix("- ") {
                    let line = unquote(String(trimmed.dropFirst(2))
                        .trimmingCharacters(in: .whitespaces))
                    guard !subRuleName.isEmpty, !line.isEmpty else { continue }
                    profile.subRules[subRuleName, default: []].append(line)
                } else if let colon = trimmed.firstIndex(of: ":") {
                    let key = unquote(String(trimmed[..<colon])
                        .trimmingCharacters(in: .whitespaces))
                    let rest = String(trimmed[trimmed.index(after: colon)...])
                        .trimmingCharacters(in: .whitespaces)
                    guard !key.isEmpty else { continue }
                    subRuleName = key
                    if subRuleNames.insert(key).inserted {
                        profile.subRules[key] = []
                    } else {
                        profile.parseIssues.append("sub-rules 名字重复：\(key)")
                    }
                    if rest.hasPrefix("[") {
                        profile.subRules[key] = parseFlowList(rest)
                    } else if !rest.isEmpty {
                        profile.parseIssues.append(
                            "sub-rules「\(key)」应为规则列表（块列表或 [..]），实际是「\(rest)」")
                    }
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
                            providerFieldIndent = nil
                        }
                    } else if !providerName.isEmpty {
                        // 只认 provider 的**直接子层级**字段。
                        //
                        // health-check 子块里也有一个 url，嵌套更深：
                        //   kuiben:
                        //     url: https://订阅地址      ← 要这个
                        //     health-check:
                        //       url: http://...204        ← 不能要这个
                        // 之前不区分层级，后出现的覆盖了前者，四个订阅源全部
                        // 指向了健康检查地址，拉回来的内容当然一个节点都没有。
                        let fieldIndent = indent
                        if providerFieldIndent == nil || fieldIndent < providerFieldIndent! {
                            providerFieldIndent = fieldIndent
                        }
                        if fieldIndent == providerFieldIndent {
                            var p = profile.ruleProviders[providerName]
                                ?? RuleProvider(url: "")
                            switch key {
                            case "url": p.url = unquote(rest)
                            case "behavior": p.behavior = unquote(rest)
                            case "interval": p.interval = Int(unquote(rest)) ?? p.interval
                            default: break
                            }
                            profile.ruleProviders[providerName] = p
                        }
                    }
                }

            case "proxy-providers", "proxy_providers":
                // 形如：
                //   proxy-providers:
                //     kuiben:
                //       type: http
                //       url: "https://..."
                // 与 rule-providers 同样是两级缩进，用相对层级判定。
                if let colon = trimmed.firstIndex(of: ":") {
                    let key = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
                    let rest = String(trimmed[trimmed.index(after: colon)...])
                        .trimmingCharacters(in: .whitespaces)

                    if rest.isEmpty {
                        if indent <= providerIndent {
                            providerName = key
                            providerIndent = indent
                            providerFieldIndent = nil
                            providerOverrideIndent = nil
                        } else if !providerName.isEmpty, key == "override" {
                            providerOverrideIndent = indent
                        } else if !providerName.isEmpty,
                                  let ovIndent = providerOverrideIndent,
                                  indent <= ovIndent {
                            providerOverrideIndent = nil
                        }
                    } else if !providerName.isEmpty {
                        if let ovIndent = providerOverrideIndent, indent > ovIndent {
                            var entry = profile.proxyProviders[providerName]
                                ?? Profile.ProxyProvider(name: providerName, url: "")
                            let val = unquote(rest)
                            let low = val.lowercased()
                            switch key {
                            case "additional-prefix", "prefix": entry.overridePrefix = val
                            case "additional-suffix", "suffix": entry.overrideSuffix = val
                            case "udp":
                                if ["true", "yes", "1", "on"].contains(low) { entry.overrideUDP = true }
                                else if ["false", "no", "0", "off"].contains(low) { entry.overrideUDP = false }
                            case "block-quic":
                                if ["true", "yes", "1", "on"].contains(low) { entry.overrideBlockQUIC = true }
                                else if ["false", "no", "0", "off"].contains(low) { entry.overrideBlockQUIC = false }
                            case "dialer-proxy": entry.overrideDialerProxy = val
                            default: break
                            }
                            profile.proxyProviders[providerName] = entry
                        } else {
                            providerOverrideIndent = nil
                            // 同上：只认直接子层级的 url，跳过 health-check 里的
                            let fieldIndent = indent
                            if providerFieldIndent == nil || fieldIndent < providerFieldIndent! {
                                providerFieldIndent = fieldIndent
                            }
                            if fieldIndent == providerFieldIndent {
                                var entry = profile.proxyProviders[providerName]
                                    ?? Profile.ProxyProvider(name: providerName, url: "")
                                switch key {
                                case "url":            entry.url = unquote(rest)
                                case "filter":         entry.filter = unquote(rest)
                                case "exclude-filter": providerExcludeFilters[providerName] = unquote(rest)
                                case "interval":       entry.interval = Int(unquote(rest)) ?? entry.interval
                                case "append":
                                    let inner = rest.trimmingCharacters(
                                        in: CharacterSet(charactersIn: "[]"))
                                    entry.append = inner.split(separator: ",")
                                        .map { unquote($0.trimmingCharacters(in: .whitespaces)) }
                                        .filter { !$0.isEmpty }
                                default: break
                                }
                                profile.proxyProviders[providerName] = entry
                            }
                        }
                    }
                }

            case "proxies", "proxy-groups", "proxy_groups":
                // 区分「新条目」和「条目的列表值」。
                //
                // 两者都以 `- ` 开头，只能靠缩进判断：
                //   proxy-groups:
                //     - name: PROXY        ← indent 2，新条目
                //       use:               ← 字段名
                //         - kuiben         ← indent 6，列表值
                //
                // 之前只看 `- ` 前缀，把 kuiben/snow/... 全部当成了新组，
                // 于是 6 个组被解析成 18 个，而且 use 字段永远为空。
                let isNewItem = trimmed.hasPrefix("- ")
                    && (itemIndent == nil || indent <= itemIndent!)
                if mapListKey != nil {
                    if isNewItem || indent <= mapListIndent {
                        flushMapList()
                    } else if trimmed.hasPrefix("- ") {
                        let rest = String(trimmed.dropFirst(2))
                        if mapListItemIndent == nil || indent <= mapListItemIndent! {
                            flushMapListSub()
                            if !mapListCurrent.isEmpty {
                                mapListItems.append(mapListCurrent)
                                mapListCurrent = [:]
                            }
                            if mapListItemIndent == nil { mapListItemIndent = indent }
                            if rest.hasPrefix("{") {
                                mapListCurrent = parseFlowMap(rest)
                            } else if let colon = rest.firstIndex(of: ":") {
                                let k = String(rest[..<colon]).trimmingCharacters(in: .whitespaces)
                                let v = String(rest[rest.index(after: colon)...])
                                    .trimmingCharacters(in: .whitespaces)
                                if v.isEmpty {
                                    mapListSubKey = k
                                    mapListSubValues = []
                                } else if v.hasPrefix("[") {
                                    mapListCurrent[k] = parseFlowList(v)
                                } else {
                                    mapListCurrent[k] = unquote(v)
                                }
                            }
                        } else {
                            // 子列表（如 peer 内的 allowed-ips / reserved）
                            mapListSubValues.append(unquote(rest))
                        }
                        continue
                    } else if let colon = trimmed.firstIndex(of: ":") {
                        flushMapListSub()
                        let k = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
                        let v = String(trimmed[trimmed.index(after: colon)...])
                            .trimmingCharacters(in: .whitespaces)
                        if v.isEmpty {
                            mapListSubKey = k
                            mapListSubValues = []
                        } else if v.hasPrefix("[") {
                            mapListCurrent[k] = parseFlowList(v)
                        } else {
                            mapListCurrent[k] = unquote(v)
                        }
                        continue
                    }
                }
                if nestedKey != nil {
                    // 嵌套 map 里的块列表：
                    //   realm-opts:
                    //     stun-servers:
                    //       - stun.example.com:3478
                    // 条目以 `- ` 开头且缩进比 nestedKey 深，不是新的节点条目。
                    if trimmed.hasPrefix("- "), indent > nestedIndent {
                        let value = unquote(String(trimmed.dropFirst(2)))
                        let listKey: String
                        if let top = nestedSubStack.last, indent > top.indent {
                            listKey = currentNestedPrefix()
                        } else {
                            listKey = nestedKey ?? ""
                        }
                        if nestedListKey != listKey {
                            flushNestedList()
                            nestedListKey = listKey
                            nestedListValues = []
                        }
                        nestedListValues.append(value)
                        continue
                    }
                    if isNewItem || indent <= nestedIndent {
                        flushNested()
                    } else if indent > nestedIndent,
                              let colon = trimmed.firstIndex(of: ":") {
                        if let top = nestedSubStack.last, indent <= top.indent {
                            flushNestedList()
                            popNestedSub(to: indent)
                        }
                        let k = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
                        let v = String(trimmed[trimmed.index(after: colon)...])
                            .trimmingCharacters(in: .whitespaces)
                        let prefix = currentNestedPrefix()
                        let fullKey = prefix.isEmpty ? k : "\(prefix).\(k)"
                        // 多层缩进：ws-opts.headers / xhttp-opts.download-settings.reality-opts
                        // 值落成扁平 key（`headers.Host`）。
                        if v.isEmpty {
                            nestedSubStack.append((key: k, indent: indent))
                        } else if v.hasPrefix("{") {
                            let flattened = FlowMap.flatten(parseFlowMap(v))
                            for (sub, value) in flattened {
                                nestedMap["\(fullKey).\(sub)"] = value
                            }
                        } else if v.hasPrefix("[") {
                            let items = parseFlowList(v)
                            if !items.isEmpty {
                                nestedMap[fullKey] = items.joined(separator: ",")
                            }
                        } else {
                            nestedMap[fullKey] = unquote(v)
                        }
                        continue
                    }
                }
                let isListValue = trimmed.hasPrefix("- ") && !currentKey.isEmpty
                    && itemIndent != nil && indent > itemIndent!
                if isListValue {
                    currentList.append(unquote(String(trimmed.dropFirst(2))))
                } else if trimmed.hasPrefix("- "),
                          itemIndent == nil || indent <= itemIndent! {
                    if itemIndent == nil { itemIndent = indent }
                    flushNested()
                    flushMapList()
                    flush()
                    let rest = String(trimmed.dropFirst(2))
                    if rest.hasPrefix("{") {
                        // 行内映射：`- { name: x, server: 1.2.3.4, port: 443 }`
                        // 机场订阅几乎都这么写，节点多、写得紧凑。
                        // 不支持的话整项会因为没有 name 被丢弃，表现为
                        // 「订阅拉下来了但一个节点都没有」。
                        current = parseFlowMap(rest)
                    } else if let colon = rest.firstIndex(of: ":") {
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
                        // 后面跟的是块列表（如 proxies: / use:）、块式 map 列表（peers: / orbit:）
                        // 或块式 opts map（reality-opts: 换行 public-key: ...）。
                        // 只记录 key，条目继续收集，等真正换条目时再提交。
                        flushList()
                        if Self.nestedMapKeys.contains(k) {
                            nestedKey = k
                            nestedIndent = indent
                            nestedMap = [:]
                        } else if section == "proxies", Self.mapListKeys.contains(k) {
                            mapListKey = k
                            mapListIndent = indent
                            mapListItemIndent = nil
                            mapListItems = []
                            mapListCurrent = [:]
                        } else {
                            currentKey = k
                        }
                    } else if v.hasPrefix("["), v.contains("{") {
                        // map 列表：`peers: [{public-key: x}, {public-key: y}]`
                        // mihomo 的 wireguard 多 peer 就是这么写的。
                        flushList()
                        current[k] = parseFlowMapList(v)
                    } else if v.hasPrefix("{") {
                        // 行内 map：`reality-opts: { public-key: x, short-id: y }`。
                        flushList()
                        current[k] = parseFlowMap(v)
                    } else if v.hasPrefix("[") {
                        // 行内列表 [a, b]
                        flushList()
                        current[k] = parseFlowList(v)
                    } else {
                        flushList()
                        current[k] = unquote(v)
                    }
                }
            default:
                continue
            }
        }
        flush()
        for (name, exclude) in providerExcludeFilters where !exclude.isEmpty {
            if var entry = profile.proxyProviders[name] {
                entry.filter = Profile.combineFilter(include: entry.filter, exclude: exclude)
                profile.proxyProviders[name] = entry
            }
        }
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
            var maps: [String: [String: String]] = [:]
            var mapLists: [String: [[String: String]]] = [:]
            for (k, v) in item {
                if let s = v as? String {
                    fields[k] = s
                } else if let list = v as? [String] {
                    // 行内列表（如 `alpn: [h2, http/1.1]`）。节点的 fields 是
                    // 字符串字典，下游（ProxyTLS、trojan 的 alpn）都按逗号
                    // 切分，所以这里还原成逗号分隔的文本。
                    let joined = list.joined(separator: ",")
                    if !joined.isEmpty { fields[k] = joined }
                } else if let nested = v as? [String: Any] {
                    // 嵌套 map：值里偶尔还有 null，转成字符串时跳过。
                    // 第二层 map 压成扁平 key（`headers.Host`），因为
                    // `Profile.Proxy.maps` 的类型只有两层。
                    let sub = FlowMap.flatten(nested)
                    if !sub.isEmpty { maps[k] = sub }
                } else if let list = v as? [[String: Any]] {
                    // map 列表（如 wireguard 的多个 peers、zerotier 的 orbit）
                    let sub = list.map { m -> [String: String] in
                        var out: [String: String] = [:]
                        for (nk, nv) in m {
                            if let ns = nv as? String {
                                out[nk] = ns
                            } else if let nl = nv as? [String] {
                                let joined = nl.joined(separator: ",")
                                if !joined.isEmpty { out[nk] = joined }
                            }
                        }
                        return out
                    }.filter { !$0.isEmpty }
                    if !sub.isEmpty { mapLists[k] = sub }
                }
            }
            profile.proxies.append(.init(name: name, type: type,
                                         fields: fields, maps: maps,
                                         mapLists: mapLists))
        case "proxy-groups", "proxy_groups":
            guard let name = item["name"] as? String, !name.isEmpty else { return }
            let type = (item["type"] as? String) ?? "select"
            let list = (item["proxies"] as? [String]) ?? []
            let use = (item["use"] as? [String]) ?? []
            let rawFilter = (item["filter"] as? String) ?? ""
            let rawExclude = (item["exclude-filter"] as? String) ?? ""
            let filter = Profile.combineFilter(include: rawFilter, exclude: rawExclude)
            let testURL = (item["url"] as? String) ?? (item["test-url"] as? String) ?? ""
            let explicitInterval = (item["interval"] as? Int)
                ?? (item["interval"] as? String).flatMap { Int($0.trimmingCharacters(in: .whitespaces)) }
            let interval = explicitInterval ?? 300
            let hasExplicitInterval = (explicitInterval != nil)
            let explicitTimeout = (item["timeout"] as? Int)
                ?? (item["timeout"] as? String).flatMap { Int($0.trimmingCharacters(in: .whitespaces)) }
            let timeout = explicitTimeout ?? 5
            let hasExplicitTimeout = (explicitTimeout != nil)
            let lazy: Bool = {
                if let b = item["lazy"] as? Bool { return b }
                if let s = item["lazy"] as? String {
                    return !["false", "0", "no"].contains(s.trimmingCharacters(in: .whitespaces).lowercased())
                }
                return true
            }()
            let underlying = (item["underlying-proxy"] as? String) ?? ""
            let dialer = (item["dialer-proxy"] as? String) ?? ""
            let policyPriority = (item["policy-priority"] as? String) ?? ""
            let preferASN: Bool = {
                if let b = item["prefer-asn"] as? Bool { return b }
                if let s = item["prefer-asn"] as? String {
                    return ["true", "yes", "1", "on"].contains(s.trimmingCharacters(in: .whitespaces).lowercased())
                }
                return false
            }()
            let tolerance = (item["tolerance"] as? Int)
                ?? (item["tolerance"] as? String).flatMap { Int($0.trimmingCharacters(in: .whitespaces)) }
                ?? 0
            let noAlert: Bool = {
                if let b = item["no-alert"] as? Bool { return b }
                if let s = item["no-alert"] as? String {
                    return ["true", "yes", "1", "on"].contains(s.trimmingCharacters(in: .whitespaces).lowercased())
                }
                return false
            }()
            let category = (item["category"] as? String) ?? ""
            let strategy = ((item["strategy"] as? String) ?? "").lowercased()
            let expectedStatus = (item["expected-status"] as? String)
                ?? (item["expected-status"] as? Int).map(String.init)
                ?? ""
            let maxFailedTimes = (item["max-failed-times"] as? Int)
                ?? (item["max-failed-times"] as? String).flatMap { Int($0.trimmingCharacters(in: .whitespaces)) }
                ?? 0
            let icon = (item["icon"] as? String) ?? ""
            profile.proxyGroups.append(.init(name: name, type: type,
                                             proxies: list, use: use,
                                             filter: filter,
                                             testURL: testURL,
                                             interval: interval,
                                             hasExplicitInterval: hasExplicitInterval,
                                             timeout: timeout,
                                             hasExplicitTimeout: hasExplicitTimeout,
                                             lazy: lazy,
                                             underlyingProxy: underlying,
                                             dialerProxy: dialer,
                                             policyPriority: policyPriority,
                                             preferASN: preferASN,
                                             tolerance: max(0, tolerance),
                                             noAlert: noAlert,
                                             category: category,
                                             strategy: strategy,
                                             expectedStatus: expectedStatus,
                                             maxFailedTimes: max(0, maxFailedTimes),
                                             icon: icon))
        default:
            break
        }
    }

    private static func appendList(_ list: [String], key: String,
                                   to profile: inout Profile, section: String) {
        guard !list.isEmpty else { return }
        guard section == "proxy-groups" || section == "proxy_groups" else { return }
        let groupLast = profile.proxyGroups.count - 1
        guard groupLast >= 0 else { return }
        // 形如 `proxies:` / `use:` 后跟块列表的策略组字段
        switch key {
        case "proxies": profile.proxyGroups[groupLast].proxies = list
        case "use":     profile.proxyGroups[groupLast].use = list
        default:        break
        }
    }

    /// 解析行内的 map 列表：`[{a: 1}, {b: 2}]`
    ///
    /// 每项本身是行内 map，交给 `parseFlowMap` 递归。切分同样按顶层逗号——
    /// 括号内的逗号是各自 map 的分隔符，不能在这一层切。
    /// Clash 的监听设置 → 模型里的对应字段。
    ///
    /// `authentication` 是块列表（`- "user:pass"`），这里先按单行处理；
    /// 块式写法由调用方逐行传入，第一条即生效——本项目只支持一个本地
    /// 代理账号，多账号没有意义。
    private static func applyClashListener(key: String, value: String,
                                           into profile: inout Profile) {
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return }
        switch key {
        case "port", "mixed-port":
            if let port = Int(trimmed), (1...65535).contains(port) {
                profile.general.httpListen = "0.0.0.0:\(port)"
            }
        case "socks-port":
            if let port = Int(trimmed), (1...65535).contains(port) {
                profile.general.socks5Listen = "0.0.0.0:\(port)"
            }
        case "allow-lan":
            profile.general.allowWiFiAccess = (trimmed.lowercased() == "true")
        case "authentication":
            // 行内列表或单值都可能是 `user:pass`
            let item = trimmed
                .trimmingCharacters(in: CharacterSet(charactersIn: "[]\"-"))
                .trimmingCharacters(in: .whitespaces)
            if let colon = item.firstIndex(of: ":") {
                profile.general.localProxyUser = String(item[..<colon])
                profile.general.localProxyPassword = String(item[item.index(after: colon)...])
            }
        case "ipv6":
            profile.general.ipv6 = (trimmed.lowercased() == "true")
        case "log-level":
            if let norm = Profile.GeneralSettings.normalizeLogLevel(trimmed) {
                profile.general.logLevel = norm
            }
        case "tcp-concurrent":
            profile.general.tcpConcurrent = (trimmed.lowercased() == "true")
        case "unified-delay":
            profile.general.unifiedDelay = (trimmed.lowercased() == "true")
        case "find-process-mode":
            let v = trimmed.lowercased()
            if ["strict", "always", "off"].contains(v) {
                profile.general.findProcessMode = v
            }
        case "keep-alive-interval":
            if let n = Int(trimmed), n > 0 {
                profile.general.keepAliveInterval = n
            }
        case "global-client-fingerprint":
            let v = trimmed.lowercased()
            if ["chrome", "firefox", "safari", "ios", "android", "edge", "random", "none"].contains(v) {
                profile.general.globalClientFingerprint = v
            }
        case "geodata-mode":
            profile.general.geodataMode = (trimmed.lowercased() == "true")
        case "external-controller":
            let addr = trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            if !addr.isEmpty {
                if let existing = profile.general.httpAPI, existing.hasSuffix("@") {
                    profile.general.httpAPI = existing + addr
                } else {
                    profile.general.httpAPI = addr
                }
            }
        case "secret":
            let sec = trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            if !sec.isEmpty {
                if let existing = profile.general.httpAPI, !existing.isEmpty, !existing.contains("@") {
                    profile.general.httpAPI = "\(sec)@\(existing)"
                } else if profile.general.httpAPI == nil {
                    profile.general.httpAPI = "\(sec)@"
                }
            }
        default:
            break
        }
    }

    public static func parseFlowMapList(_ s: String) -> [[String: Any]] {
        var body = s.trimmingCharacters(in: .whitespaces)
        if body.hasPrefix("[") { body.removeFirst() }
        if body.hasSuffix("]") { body.removeLast() }

        return splitTopLevel(body).compactMap { raw -> [String: Any]? in
            let t = raw.trimmingCharacters(in: .whitespaces)
            guard !t.isEmpty else { return nil }
            let m = parseFlowMap(t)
            return m.isEmpty ? nil : m
        }
    }

    /// 解析 YAML 的行内映射：`{ name: 'a', server: 1.2.3.4, port: 443 }`
    ///
    /// 只在**顶层**逗号处切分。两层都要看：
    ///
    ///   - 引号：名称里常含逗号（'剩余流量：3.11 TB'），简单 split(",") 会切坏。
    ///   - 花括号深度：嵌套 map 的逗号属于它自己，不是本层的分隔符。
    ///
    /// 深度这一条原先漏了，于是订阅里的
    ///
    ///     reality-opts: { public-key: PU, short-id: 67af2e70 }
    ///
    /// 被切成 `reality-opts: { public-key: PU` 与 `short-id: 67af2e70 }` 两段：
    /// 前者递归解析只拿到 public-key，后者变成一个节外的 `short-id` 字段。
    /// 结果 REALITY 节点用**空 shortId** 握手，服务端认证不过就转发到伪装
    /// 站点、回真实证书，表现为「REALITY 认证失败：收到真实证书」。配置里
    /// 带 shortId 的节点（订阅里很常见）全都会这样失败。
    public static func parseFlowMap(_ s: String, depth: Int = 0) -> [String: Any] {
        guard depth < 8, s.utf8.count <= 1024 * 1024 else { return [:] }
        var body = s.trimmingCharacters(in: .whitespaces)
        if body.hasPrefix("{") { body.removeFirst() }
        if body.hasSuffix("}") { body.removeLast() }

        var out: [String: Any] = [:]
        for part in splitTopLevel(body) {
            guard let colon = firstTopLevelColon(part) else { continue }
            let k = part[..<colon].trimmingCharacters(in: .whitespaces)
            let v = part[part.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard !k.isEmpty else { continue }
            if v.hasPrefix("{") {
                // 嵌套 map：reality-opts / ws-opts / grpc-opts 长这样
                out[k] = parseFlowMap(v, depth: depth + 1)
            } else if v.hasPrefix("[") {
                // 行内列表：`alpn: [h2, http/1.1]` 或 map 列表 `peers: [{...}]`
                let inner = v.dropFirst().trimmingCharacters(in: .whitespaces)
                if inner.hasPrefix("{") {
                    out[k] = parseFlowMapList(v)
                } else {
                    out[k] = parseFlowList(v)
                }
            } else {
                out[k] = unquote(v)
            }
        }
        return out
    }

    /// 解析行内列表：`[h2, http/1.1]` → `["h2", "http/1.1"]`。
    ///
    /// 与行内 map 一样按引号外的顶层逗号切分；列表项本身也可能是 map
    /// （`peers: [{...}, {...}]`），由调用方先判断形态再选这里或 `parseFlowMapList`。
    public static func parseFlowList(_ s: String) -> [String] {
        guard s.utf8.count <= 1024 * 1024 else { return [] }
        var body = s.trimmingCharacters(in: .whitespaces)
        if body.hasPrefix("[") { body.removeFirst() }
        if body.hasSuffix("]") { body.removeLast() }
        guard !body.trimmingCharacters(in: .whitespaces).isEmpty else { return [] }
        return splitTopLevel(body)
            .map { unquote($0.trimmingCharacters(in: .whitespaces)) }
            .filter { !$0.isEmpty }
    }

    /// 按**顶层**逗号切分（行内 map 与行内列表共用）。
    ///
    /// 三种情况都不能切：
    ///   - 引号内：名称里常含逗号（'剩余流量：3.11 TB'）。
    ///   - `{}` / `[]` 内：嵌套结构与列表自己的分隔符。
    ///
    /// 少看任何一种都会把结构切碎。花括号深度原先漏了——订阅里
    /// `reality-opts: { public-key: X, short-id: Y }` 就是从中间被切开的，
    /// short-id 掉到 reality-opts 之外，REALITY 因此拿空 shortId 握手。
    private static func splitTopLevel(_ body: String) -> [String] {
        var parts: [String] = []
        var buf = ""
        var depth = 0
        var inSingle = false
        var inDouble = false
        for ch in body {
            let quoted = inSingle || inDouble
            if ch == "'" && !inDouble { inSingle.toggle(); buf.append(ch); continue }
            if ch == "\"" && !inSingle { inDouble.toggle(); buf.append(ch); continue }
            if !quoted {
                if ch == "{" || ch == "[" {
                    depth += 1
                } else if ch == "}" || ch == "]" {
                    depth -= 1
                } else if ch == "," && depth == 0 {
                    parts.append(buf); buf = ""
                    continue
                }
            }
            buf.append(ch)
        }
        if !buf.isEmpty { parts.append(buf) }
        return parts
    }

    /// 键值对里分隔键与值的冒号：第一个**不在引号里**的冒号。
    ///
    /// 值本身可能带冒号（嵌套的 `headers: { Host: a.example.com }`），但键
    /// 后面紧跟着的就是分隔符，扫到第一个即可；跳过引号内的冒号是为了名称
    /// 里那种 `'剩余流量：3.11 TB'` 不把键切错。
    private static func firstTopLevelColon(_ part: String) -> String.Index? {
        var inSingle = false
        var inDouble = false
        for i in part.indices {
            let ch = part[i]
            if ch == "'" && !inDouble { inSingle.toggle(); continue }
            if ch == "\"" && !inSingle { inDouble.toggle(); continue }
            if ch == ":" && !inSingle && !inDouble { return i }
        }
        return nil
    }

    private static func unquote(_ s: String) -> String {
        var v = s
        if v.count >= 2, (v.hasPrefix("\"") && v.hasSuffix("\"")) ||
                        (v.hasPrefix("'") && v.hasSuffix("'")) {
            v = String(v.dropFirst().dropLast())
        }
        return v
    }

    // MARK: - 嵌套 map 的扁平编码

    /// 嵌套 map ↔ `[String: String]` 的编码。
    ///
    /// `Profile.Proxy.maps` 是两层的 `[String: [String: String]]`，装不下
    /// `ws-opts.headers` 这种第三层结构。编码方式是把第二层 key 用 `.` 拼成
    /// 扁平 key（`headers.Host` / `headers.X-Foo`），类型不变，下游所有
    /// `maps["ws-opts"]["path"]` 之类的读取都不需要改；只有传输层在取
    /// headers 时按前缀还原（见 WebSocketOptions）。
    public enum FlowMap {
        /// 嵌套 map → 扁平 key。只保留字符串值，深度上限 4 层。
        public static func flatten(_ map: [String: Any], prefix: String = "",
                            depth: Int = 0) -> [String: String] {
            guard depth < 4 else { return [:] }
            var out: [String: String] = [:]
            for (key, value) in map {
                guard !key.isEmpty else { continue }
                let name = prefix.isEmpty ? key : "\(prefix).\(key)"
                if let scalar = value as? String {
                    out[name] = scalar
                } else if let list = value as? [String] {
                    let joined = list.joined(separator: ",")
                    if !joined.isEmpty { out[name] = joined }
                } else if let sub = value as? [String: Any] {
                    for (k, v) in flatten(sub, prefix: name, depth: depth + 1) {
                        out[k] = v
                    }
                }
            }
            return out
        }

        /// 扁平 key 按第一段分组：`headers.Host` → ("headers", ["Host": ...])。
        public static func groups(_ flat: [String: String]) -> [(String, [String: String])] {
            var out: [String: [String: String]] = [:]
            for (key, value) in flat {
                guard let dot = key.firstIndex(of: ".") else { continue }
                let group = String(key[..<dot])
                let name = String(key[key.index(after: dot)...])
                guard !group.isEmpty, !name.isEmpty else { continue }
                out[group, default: [:]][name] = value
            }
            return out.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
        }

        /// 行内 map 里的标量值。含分隔符或首尾空格时必须加引号，否则
        /// 序列化 → 解析一次结构就被切碎（headers 的值里出现逗号很常见）。
        public static func scalar(_ value: String) -> String {
            let needsQuote = value.contains(",") || value.contains("{")
                || value.contains("}") || value.contains("[") || value.contains("]")
                || value.contains("#")
                || value.trimmingCharacters(in: .whitespaces) != value
            guard needsQuote else { return value }
            if value.contains("'") {
                let escaped = value
                    .replacingOccurrences(of: "\\", with: "\\\\")
                    .replacingOccurrences(of: "\"", with: "\\\"")
                return "\"\(escaped)\""
            }
            return "'\(value)'"
        }

        /// 行内 map 的文本：`{ a: 1, b: 2 }`，第二层 map 递归成
        /// `{ headers: { Host: x } }`。
        public static func inline(_ map: [String: String]) -> String {
            let flat = map.filter { !$0.key.contains(".") }
            var parts = flat.sorted { $0.key < $1.key }
                .map { "\($0.key): \(scalar($0.value))" }
            for (group, items) in groups(map) {
                let inner = items.sorted { $0.key < $1.key }
                    .map { "\($0.key): \(scalar($0.value))" }
                    .joined(separator: ", ")
                parts.append("\(group): { \(inner) }")
            }
            return "{ \(parts.joined(separator: ", ")) }"
        }
    }

    // MARK: - 写

    public static func serialize(_ profile: Profile) -> String {
        var out: [String] = []

        out.append("proxies:")
        for p in profile.proxies {
            out.append("  - name: \(p.name)")
            out.append("    type: \(p.type)")
            for (k, v) in p.fields.sorted(by: { $0.key < $1.key })
            where k != "name" && k != "type" {
                out.append("    \(k): \(v)")
            }
            // 嵌套 map 用行内写法输出，与订阅里的原样一致。
            // 第二层 map（ws-opts.headers）由 FlowMap 还原成嵌套行内 map。
            for (k, sub) in p.maps.sorted(by: { $0.key < $1.key }) {
                out.append("    \(k): \(FlowMap.inline(sub))")
            }
            // map 列表同样用行内写法
            for (k, list) in p.mapLists.sorted(by: { $0.key < $1.key }) {
                let items = list.map { sub in
                    FlowMap.inline(sub)
                }.joined(separator: ", ")
                out.append("    \(k): [\(items)]")
            }
        }

        out.append("proxy-groups:")
        func quoted(_ value: String) -> String {
            let escaped = value
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
            return "\"\(escaped)\""
        }
        for g in profile.proxyGroups {
            out.append("  - name: \(g.name)")
            out.append("    type: \(g.type)")
            out.append("    proxies: [\(g.proxies.joined(separator: ", "))]")
            if !g.use.isEmpty {
                out.append("    use: [\(g.use.joined(separator: ", "))]")
            }
            // filter 是组选择节点的唯一范围约束；之前序列化
            // 直接丢掉，导致 App 里带 filter 的组在 NE 读的 profile.yaml 里
            // 变成「全部节点」，选了 AI 组也会跑到美国节点。
            if !g.filter.isEmpty {
                out.append("    filter: \(quoted(g.filter))")
            }
            if !g.testURL.isEmpty {
                out.append("    url: \(quoted(g.testURL))")
            }
            if !g.underlyingProxy.isEmpty {
                out.append("    underlying-proxy: \(quoted(g.underlyingProxy))")
            }
            if !g.dialerProxy.isEmpty {
                out.append("    dialer-proxy: \(quoted(g.dialerProxy))")
            }
            if !g.policyPriority.isEmpty {
                out.append("    policy-priority: \(quoted(g.policyPriority))")
            }
            if g.preferASN {
                out.append("    prefer-asn: true")
            }
            if g.tolerance > 0 {
                out.append("    tolerance: \(g.tolerance)")
            }
            out.append("    interval: \(g.interval)")
            if !g.lazy {
                out.append("    lazy: false")
            }
            if g.noAlert {
                out.append("    no-alert: true")
            }
            if !g.category.isEmpty {
                out.append("    category: \(quoted(g.category))")
            }
            if !g.icon.isEmpty {
                out.append("    icon: \(quoted(g.icon))")
            }
            let isSmartRR = g.type.lowercased() == "smart" && g.strategy.lowercased() == "round-robin"
            let isLBNonDefault = g.type.lowercased() == "load-balance" && !g.strategy.isEmpty && g.strategy.lowercased() != "round-robin"
            if isSmartRR || isLBNonDefault {
                out.append("    strategy: \(g.strategy.lowercased())")
            }
            if !g.expectedStatus.isEmpty {
                out.append("    expected-status: \(quoted(g.expectedStatus))")
            }
            if g.maxFailedTimes > 0 {
                out.append("    max-failed-times: \(g.maxFailedTimes)")
            }
            if g.hasExplicitTimeout || g.timeout != 5 {
                out.append("    timeout: \(g.timeout)")
            }
        }

        // 两个 providers 段都必须输出。
        //
        // 之前漏掉了规则集声明：用户只要在配置面板点一次保存，rule-providers
        // 整段就被抹掉，之后所有 RULE-SET 规则失效，而且没有任何提示。
        // 那是最难排查的一类问题——配置文件看起来还在，规则却全没了。
        if !profile.ruleProviders.isEmpty {
            out.append("rule-providers:")
            for name in profile.ruleProviders.keys.sorted() {
                guard let p = profile.ruleProviders[name] else { continue }
                out.append("  \(name):")
                out.append("    type: http")
                out.append("    behavior: \(p.behavior)")
                out.append("    url: \"\(p.url)\"")
                out.append("    interval: \(p.interval)")
            }
        }
        if !profile.proxyProviders.isEmpty {
            out.append("proxy-providers:")
            for name in profile.proxyProviders.keys.sorted() {
                guard let p = profile.proxyProviders[name] else { continue }
                out.append("  \(name):")
                out.append("    type: http")
                out.append("    url: \"\(p.url)\"")
                out.append("    interval: \(p.interval)")
                if !p.filter.isEmpty { out.append("    filter: \"\(p.filter)\"") }
                if !p.append.isEmpty {
                    out.append("    append: [\(p.append.joined(separator: ", "))]")
                }
                if !p.overridePrefix.isEmpty || !p.overrideSuffix.isEmpty
                    || p.overrideUDP != nil || p.overrideBlockQUIC != nil
                    || !p.overrideDialerProxy.isEmpty {
                    out.append("    override:")
                    if !p.overridePrefix.isEmpty {
                        out.append("      additional-prefix: \(quoted(p.overridePrefix))")
                    }
                    if !p.overrideSuffix.isEmpty {
                        out.append("      additional-suffix: \(quoted(p.overrideSuffix))")
                    }
                    if let udp = p.overrideUDP {
                        out.append("      udp: \(udp ? "true" : "false")")
                    }
                    if let bq = p.overrideBlockQUIC {
                        out.append("      block-quic: \(bq ? "true" : "false")")
                    }
                    if !p.overrideDialerProxy.isEmpty {
                        out.append("      dialer-proxy: \(quoted(p.overrideDialerProxy))")
                    }
                }
            }
        }

        out.append("rules:")
        for r in profile.rules {
            out.append("  - \(r)")
        }
        // 子规则表整体输出在 rules 之后。空表时一行都不写，保持与旧版本
        // 完全相同的落盘结果（sub-rules 未出现的配置序列化结果不变）。
        if !profile.subRules.isEmpty {
            out.append("sub-rules:")
            for name in profile.subRules.keys.sorted() {
                let rules = profile.subRules[name] ?? []
                if rules.isEmpty {
                    out.append("  \(name): []")
                    continue
                }
                out.append("  \(name):")
                for r in rules { out.append("    - \(r)") }
            }
        }
        return out.joined(separator: "\n") + "\n"
    }
}

// MARK: - 敏感字段分离

/// 一个代理节点里被拆出去的敏感值。
///
/// 三类容器与 `Profile.Proxy` 一一对应：`fields`（标量字段）、`maps`
/// （行内 map，如 plugin-opts）、`mapLists`（map 列表，如 wireguard 的
/// peers）。`maps` / `mapLists` 只保存被摘掉的那部分键，普通键留在 YAML 里。
public struct ProxySecrets: Codable, Equatable {
    /// 字段名 → 值
    public var fields: [String: String] = [:]
    /// map 名 → 被摘掉的键值
    public var maps: [String: [String: String]] = [:]
    /// map 列表名 → 与原文同序的「每项被摘掉的键值」
    public var mapLists: [String: [[String: String]]] = [:]

    public var isEmpty: Bool { fields.isEmpty && maps.isEmpty && mapLists.isEmpty }
}

/// `secrets.json` 的内容：按**代理名 + 字段**保存当前生效档案的敏感值。
///
/// 为什么不按档案分别存：档案原文在 `profiles/<id>.yaml` 里是完整的
/// （含敏感值），只有扩展读的 `profile.yaml` 是脱敏派生版，所以这里
/// 只需要、也只有当前生效档案的这一份。切换档案时由 ProfileStore 重写。
public struct ProfileSecrets: Codable, Equatable {
    public static let currentVersion = 1
    /// 格式版本，便于以后迁移
    public var version: Int = ProfileSecrets.currentVersion
    /// 代理名 → 该节点的敏感值
    public var proxies: [String: ProxySecrets] = [:]
}

extension Profile {
    /// 不能写进 `profile.yaml` 的字段名。
    ///
    /// 名单覆盖界面 schema 里标了 `secret` 的字段，以及订阅里实际出现的
    /// 凭据字段（uuid / secret / cursor 等）。同一个语义在 Clash 配置里
    /// 有驼峰和连字符两种写法，两种都列：订阅是外部输入，写法不受我们控制。
    public static let sensitiveFieldKeys: Set<String> = [
        "password", "passwd",
        "privateKey", "private-key", "private-key-passphrase",
        "token",
        "auth", "auth-str", "authKey", "auth-key",
        "psk", "uuid",
        "secret", "cursor",
        "obfs-password",
        "identity-secret", "identitySecret",
        "network-secret", "networkSecret",
        "kcptun-key",
        "key",
        "ca", "cert",
        "tls-auth", "tls-crypt", "tls-crypt-v2",
        "preshared-key", "presharedKey",
    ]

    /// 整个 map 都算敏感的键。plugin-opts 的内容由插件解释（kcptun 的
    /// key、obfs 的密码都在里面），逐键判断容易漏，整体搬走。
    public static let sensitiveMapNames: Set<String> = ["plugin-opts"]

    /// ws/http/xhttp 的嵌套 headers 里算凭据的头名。
    ///
    /// 这些值会随请求发出去（用户可能把 token 写进 Authorization），
    /// 不能留在可读的 profile.yaml 里，跟着其它敏感字段一起进 secrets.json。
    public static let sensitiveHeaderNames: Set<String> = [
        "authorization", "proxy-authorization", "cookie", "set-cookie",
        "x-api-key", "x-auth-token",
    ]

    public static func isSensitiveField(_ key: String) -> Bool {
        if sensitiveFieldKeys.contains(key) { return true }
        // 扁平编码的嵌套头：`headers.Authorization`
        guard key.hasPrefix("headers.") else { return false }
        return sensitiveHeaderNames.contains(
            String(key.dropFirst("headers.".count)).lowercased())
    }

    /// 拆成「可落盘的普通配置」+「敏感值」。
    ///
    /// `profile.yaml` 是扩展读取、用户可直接打开的文件，敏感值不能出现在
    /// 里面。拆出来的部分由调用方写进 `secrets.json`（0600）；扩展解析
    /// `profile.yaml` 后再用 `mergingSecrets` 合并回节点的
    /// fields / maps / mapLists。
    public func splitSecrets() -> (profile: Profile, secrets: ProfileSecrets) {
        var clean = self
        var secrets = ProfileSecrets()
        for i in clean.proxies.indices {
            let proxy = clean.proxies[i]
            var extracted = ProxySecrets()

            for (key, value) in proxy.fields where Self.isSensitiveField(key) {
                if !value.isEmpty { extracted.fields[key] = value }
            }
            clean.proxies[i].fields = proxy.fields.filter { !Self.isSensitiveField($0.key) }

            var maps = proxy.maps
            for (name, sub) in proxy.maps {
                if Self.sensitiveMapNames.contains(name) {
                    if !sub.isEmpty { extracted.maps[name] = sub }
                    maps.removeValue(forKey: name)
                    continue
                }
                let secret = sub.filter { Self.isSensitiveField($0.key) }
                guard !secret.isEmpty else { continue }
                extracted.maps[name] = secret
                let rest = sub.filter { !Self.isSensitiveField($0.key) }
                if rest.isEmpty { maps.removeValue(forKey: name) } else { maps[name] = rest }
            }
            clean.proxies[i].maps = maps

            var mapLists = proxy.mapLists
            for (name, items) in proxy.mapLists {
                let secretItems = items.map { item in
                    item.filter { Self.isSensitiveField($0.key) }
                }
                guard secretItems.contains(where: { !$0.isEmpty }) else { continue }
                extracted.mapLists[name] = secretItems
                let rest = items.map { item in
                    item.filter { !Self.isSensitiveField($0.key) }
                }
                if rest.allSatisfy({ $0.isEmpty }) {
                    mapLists.removeValue(forKey: name)
                } else {
                    mapLists[name] = rest
                }
            }
            clean.proxies[i].mapLists = mapLists

            if !extracted.isEmpty { secrets.proxies[proxy.name] = extracted }
        }
        return (clean, secrets)
    }

    /// 把 `secrets.json` 里的敏感值合并回各代理字段。
    ///
    /// 只在 YAML 里**没有**这个值时补：档案原文（profiles/*.yaml）里
    /// 用户刚改过的值优先，不能被旧的 secrets 覆盖。
    public func mergingSecrets(_ secrets: ProfileSecrets) -> Profile {
        guard !secrets.proxies.isEmpty else { return self }
        var out = self
        for i in out.proxies.indices {
            guard let extracted = secrets.proxies[out.proxies[i].name] else { continue }
            for (key, value) in extracted.fields where out.proxies[i].fields[key] == nil {
                out.proxies[i].fields[key] = value
            }
            for (name, sub) in extracted.maps {
                var merged = out.proxies[i].maps[name] ?? [:]
                for (key, value) in sub where merged[key] == nil {
                    merged[key] = value
                }
                out.proxies[i].maps[name] = merged
            }
            for (name, items) in extracted.mapLists {
                var merged = out.proxies[i].mapLists[name] ?? []
                // YAML 里整段列表都被摘掉了（每项只剩敏感键）：用 secrets 还原
                if merged.isEmpty {
                    out.proxies[i].mapLists[name] = items
                    continue
                }
                for (index, secretItem) in items.enumerated() where index < merged.count {
                    for (key, value) in secretItem where merged[index][key] == nil {
                        merged[index][key] = value
                    }
                }
                out.proxies[i].mapLists[name] = merged
            }
        }
        return out
    }
}
