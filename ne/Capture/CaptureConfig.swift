import Foundation

/// 抓包配置（`ne-config.json` 的 `capture` 对象）。
///
/// ## 与解密范围的关系
///
/// 这里的开关只决定**记录什么**，不决定**解密什么**。两者混在一起会让用户
/// 以为「限制了抓包范围就不会解密全部流量」——那是错的。解密范围在
/// `MITMConfig.hostname`。
struct CaptureConfig: Equatable {
    /// 抓包总开关。关掉时 NE 不实例化 body/header store，也不会写会话目录。
    var enabled = false
    /// 记录过滤。
    var filter = CaptureFilter()
    /// 会话限额（时间/条数/字节）。
    var limits = CaptureLimits()
    /// body 落盘限额；`singleBody == 0` 表示不抓 body。
    var bodyLimits = BodyLimits.disabled
    /// 头存储与脱敏策略。
    var headerPolicy = HeaderPolicy()
    /// 会话保留天数；0 表示不自动清理。
    var retentionDays = 7

    var isBodyCaptureEnabled: Bool { bodyLimits.isEnabled }
    var isHeaderCaptureEnabled: Bool { headerPolicy.isEnabled }

    // MARK: - 解析

    static func parse(_ raw: [String: Any]?) -> (config: CaptureConfig, issues: [ConfigIssue]) {
        var config = CaptureConfig()
        var issues: [ConfigIssue] = []
        guard let raw else { return (config, issues) }

        config.enabled = ConfigValue.bool(raw, "enabled", path: "capture.enabled",
                                          fallback: false, issues: &issues)

        if let filterRaw = raw["filter"] as? [String: Any] {
            // `http-only` / `hide-udp` 已移除：当前通路只有 HTTP 事务，旧键直接忽略。
            config.filter.hideApple = ConfigValue.bool(
                filterRaw, "hide-apple", path: "capture.filter.hide-apple",
                fallback: true, issues: &issues)
            config.filter.hideCrashReporters = ConfigValue.bool(
                filterRaw, "hide-crash-reporters",
                path: "capture.filter.hide-crash-reporters",
                fallback: true, issues: &issues)
            config.filter.keywords = ConfigValue.stringList(
                filterRaw, "keywords", path: "capture.filter.keywords", issues: &issues)
            if let pattern = filterRaw["pattern"] as? String, !pattern.isEmpty {
                config.filter.pattern = pattern
            } else if let value = filterRaw["pattern"] {
                issues.append(.error("capture.filter.pattern",
                                     "期望字符串，得到 \(type(of: value))；已忽略"))
            }
            config.filter.methods = Set(
                ConfigValue.stringList(filterRaw, "methods",
                                       path: "capture.filter.methods",
                                       issues: &issues).map { $0.uppercased() })
            config.filter.statuses = Set(
                ConfigValue.stringList(filterRaw, "statuses",
                                       path: "capture.filter.statuses", issues: &issues)
                    .compactMap { Int($0) })
            config.filter.graphqlOperations = Set(
                ConfigValue.stringList(filterRaw, "graphql-operations",
                                       path: "capture.filter.graphql-operations",
                                       issues: &issues)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { !$0.isEmpty })
            if let logicRaw = filterRaw["logic"] as? String,
               let logic = CaptureFilter.Logic(rawValue: logicRaw.lowercased()) {
                config.filter.logic = logic
            }
            config.filter.hostContains = (filterRaw["host-contains"] as? String) ?? ""
            config.filter.queryContains = (filterRaw["query-contains"] as? String) ?? ""
            if let schemeRaw = filterRaw["scheme"] as? String, !schemeRaw.isEmpty {
                config.filter.scheme = schemeRaw.lowercased()
            }
            if let classRaw = filterRaw["status-class"] as? String, !classRaw.isEmpty {
                config.filter.statusClass = classRaw.lowercased()
            }
            config.filter.requestHeaderContains =
                (filterRaw["request-header-contains"] as? String) ?? ""
            config.filter.responseHeaderContains =
                (filterRaw["response-header-contains"] as? String) ?? ""
            config.filter.processNameContains =
                (filterRaw["process-contains"] as? String) ?? ""
            config.filter.minDurationMs = Self.optionalInt(filterRaw["min-duration-ms"])
            config.filter.maxDurationMs = Self.optionalInt(filterRaw["max-duration-ms"])
            config.filter.minResponseBodyBytes =
                Self.optionalInt(filterRaw["min-response-body-bytes"])
            config.filter.maxResponseBodyBytes =
                Self.optionalInt(filterRaw["max-response-body-bytes"])
            if filterRaw["statuses"] != nil, config.filter.statuses.isEmpty {
                issues.append(.warning("capture.filter.statuses",
                                       "状态码列表为空或无法解析，等同不限制"))
            }
        } else if raw["filter"] != nil {
            issues.append(.error("capture.filter",
                                 "期望对象，得到 \(type(of: raw["filter"]!))；已忽略"))
        }

        if let limitsRaw = raw["limits"] as? [String: Any] {
            // 负数回退默认值而不是 0（不限）：`ConfigValue.int` 对负数返回 0，
            // 在这一层先拦住，避免误写成无限额。
            if Self.isNegativeNumber(limitsRaw, "seconds") {
                config.limits.seconds = 180
                issues.append(.error("capture.limits.seconds",
                                     "不能为负数，已回退默认值 180"))
            } else {
                config.limits.seconds = TimeInterval(ConfigValue.int(
                    limitsRaw, "seconds", path: "capture.limits.seconds",
                    fallback: 180, issues: &issues))
            }
            if Self.isNegativeNumber(limitsRaw, "requests") {
                config.limits.requests = 100
                issues.append(.error("capture.limits.requests",
                                     "不能为负数，已回退默认值 100"))
            } else {
                config.limits.requests = ConfigValue.int(
                    limitsRaw, "requests", path: "capture.limits.requests",
                    fallback: 100, issues: &issues)
            }
            if Self.isNegativeNumber(limitsRaw, "bytes") {
                config.limits.bytes = 50 * 1024 * 1024
                issues.append(.error("capture.limits.bytes",
                                     "不能为负数，已回退默认值 \(50 * 1024 * 1024)"))
            } else {
                config.limits.bytes = ConfigValue.uint64(
                    limitsRaw, "bytes", path: "capture.limits.bytes",
                    fallback: 50 * 1024 * 1024, issues: &issues)
            }
        }

        if let bodiesRaw = raw["bodies"] as? [String: Any] {
            let enabled = ConfigValue.bool(bodiesRaw, "enabled",
                                           path: "capture.bodies.enabled",
                                           fallback: false, issues: &issues)
            if enabled {
                let single = ConfigValue.int(bodiesRaw, "single-body",
                                             path: "capture.bodies.single-body",
                                             fallback: 4 * 1024 * 1024,
                                             allowZero: false, issues: &issues)
                let total = ConfigValue.uint64(bodiesRaw, "session-total",
                                               path: "capture.bodies.session-total",
                                               fallback: 50 * 1024 * 1024,
                                               issues: &issues)
                config.bodyLimits = BodyLimits(singleBody: single, sessionTotal: total)
            }
        } else if raw["bodies"] is Bool {
            // 兼容旧写法：`bodies: true` 用默认限额。
            if raw["bodies"] as? Bool == true {
                config.bodyLimits = BodyLimits()
            }
        } else if raw["bodies"] != nil {
            issues.append(.error("capture.bodies", "期望对象或布尔值；已忽略"))
        }

        if let headersRaw = raw["headers"] as? [String: Any] {
            var policy = HeaderPolicy()
            policy.enabled = ConfigValue.bool(headersRaw, "enabled",
                                              path: "capture.headers.enabled",
                                              fallback: false, issues: &issues)
            policy.maskSensitive = ConfigValue.bool(
                headersRaw, "mask-sensitive", path: "capture.headers.mask-sensitive",
                fallback: true, issues: &issues)
            let extra = ConfigValue.stringList(headersRaw, "sensitive-names",
                                               path: "capture.headers.sensitive-names",
                                               issues: &issues)
            policy.sensitiveNames.formUnion(extra.map { $0.lowercased() })
            if headersRaw["max-bytes"] != nil {
                policy.maxBytes = ConfigValue.int(headersRaw, "max-bytes",
                                                  path: "capture.headers.max-bytes",
                                                  fallback: 32 * 1024,
                                                  allowZero: false, issues: &issues)
            }
            config.headerPolicy = policy
        } else if raw["headers"] is Bool {
            if raw["headers"] as? Bool == true {
                config.headerPolicy.enabled = true
            }
        }

        if Self.isNegativeNumber(raw, "retention-days") {
            config.retentionDays = 7
            issues.append(.error("capture.retention-days",
                                 "不能为负数，已回退默认值 7"))
        } else {
            config.retentionDays = ConfigValue.int(raw, "retention-days",
                                                   path: "capture.retention-days",
                                                   fallback: 7, issues: &issues)
        }

        // 交叉校验：body 总量比整个会话的字节上限还大，说明两个数字互相矛盾
        // （会话先因 size-limit 结束，body 永远到不了自己的上限）。
        if config.enabled, config.bodyLimits.isEnabled,
           config.limits.bytes > 0,
           config.bodyLimits.sessionTotal > config.limits.bytes {
            issues.append(.warning(
                "capture.bodies.session-total",
                "body 总量上限（\(config.bodyLimits.sessionTotal)）大于会话字节上限（\(config.limits.bytes)），body 永远到不了自己的上限"))
        }
        // 抓包开着但什么都没记录：最常见的「我以为在抓」。
        if config.enabled, !config.filter.keywords.isEmpty,
           config.filter.pattern == nil, config.filter.methods.isEmpty {
            issues.append(.warning("capture.filter.keywords",
                                   "只有关键词过滤，注意匹配的是完整 URL（含域名与路径）"))
        }
        return (config, issues)
    }

    /// 原始配置值是否为负数（与 `ConfigValue.int` 接受的 Int/Double/字符串一致）。
    private static func optionalInt(_ value: Any?) -> Int? {
        if let int = value as? Int { return int >= 0 ? int : nil }
        if let number = value as? NSNumber, number.intValue >= 0 { return number.intValue }
        if let text = value as? String, let parsed = Int(text), parsed >= 0 { return parsed }
        return nil
    }

    private static func isNegativeNumber(_ raw: [String: Any], _ key: String) -> Bool {
        guard let value = raw[key] else { return false }
        if let int = value as? Int { return int < 0 }
        if let double = value as? Double { return double < 0 }
        if let number = value as? NSNumber { return number.doubleValue < 0 }
        if let text = value as? String {
            if let int = Int(text) { return int < 0 }
            if let double = Double(text) { return double < 0 }
        }
        return false
    }
}
