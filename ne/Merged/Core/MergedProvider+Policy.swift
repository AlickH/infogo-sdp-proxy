import Foundation
import FlameShared
import Network
import NetworkExtension
import Darwin

extension MergedProvider {
    /// 构建用户规则。
    ///
    /// 规则按顺序生效、首条命中即决定出站，因此能表达「某段直连、
    /// 其余走隧道」这类顺序语义——前缀树做不到（它按最长前缀匹配）。
    ///
    /// 来源有两处：
    /// - `directRoutes`：简化的直连网段列表（界面上的「直连网段」区块）
    /// - `rules`：完整规则数组（type / value / outbound），优先级更高
    ///
    /// 两者都没有时返回 nil，dispatcher 退回引擎路由。
    /// 唯一的「策略名 → 出站」解析实现。
    ///
    /// 冷启动和每 2 秒的规则表重建必须用同一份。原先各写一套，重建那份
    /// 不认识流式上游，结果启动时正确的规则表在 2 秒后被覆盖成
    /// 「PROXY 组解析不出来、相关规则全丢弃」——日志里表现为规则数骤减
    /// 加上大量「未知策略 PROXY」。
    static func makeResolver(profile: Profile,
                             engines: [TunnelEngine],
                             selections: [String: String],
                             stream: StreamProxyEngine?) -> (String) -> Outbound? {
        let ctxResolver = makeContextResolver(profile: profile, engines: engines,
                                              selections: selections, stream: stream)
        return { policy in ctxResolver(policy, nil) }
    }

    private final class AutoSwitchTracker: @unchecked Sendable {
        private let lock = NSLock()
        private var lastMember: [String: String] = [:]
        private var lastNotifiedAt: [String: TimeInterval] = [:]

        func record(group: Profile.ProxyGroup, member: String, reason: String) {
            guard !group.noAlert else { return }
            let now = Date().timeIntervalSince1970
            let prev: String?
            lock.lock()
            prev = lastMember[group.name]
            lastMember[group.name] = member
            if let prev, prev != member {
                let minInterval: TimeInterval = (group.type.lowercased() == "smart") ? 15 : 3
                if let last = lastNotifiedAt[group.name], now - last < minInterval {
                    lock.unlock()
                    return
                }
                lastNotifiedAt[group.name] = now
            } else {
                lock.unlock()
                return
            }
            lock.unlock()

            guard let from = prev else { return }
            EventLog.record(category: "policy", severity: "notify",
                            title: "策略组「\(group.name)」切换",
                            detail: "\(from) → \(member)（\(reason)）")
            guard SharedStore.policySwitchNotificationsEnabled else { return }
            let event = PolicySwitchEvent(
                id: UUID().uuidString,
                group: group.name,
                groupType: group.type.lowercased(),
                from: from,
                to: member,
                reason: reason,
                timestamp: now
            )
            DispatchQueue.global(qos: .utility).async {
                SharedStore.appendPolicySwitchEvent(event)
            }
        }
    }

    /// Smart / load-balance 组的解析结果短缓存。
    ///
    /// 这两种组的出口按连接上下文变化，RuleEngine 因此把它们排除在 3 秒
    /// 静态缓存外；但同一秒内的重复解析会反复遍历全部成员并逐个加
    /// LatencyStore 锁。TTL 1 秒，命中直接返回上次结果，过期后重算。
    /// 每个 `makeContextResolver` 实例各持一份：规则表重建或组选择变化时
    /// 解析器会被重新构造，缓存随之丢弃，不需要额外失效。
    private final class GroupResolutionCache: @unchecked Sendable {
        struct Key: Hashable {
            let group: String
            let proto: String
            let site: String?
            let asn: UInt64?
            let target: String?
            let strategy: String?
            let source: UInt32?
        }

        struct Entry {
            let outbound: Outbound
            let score: Double?
            let storedAt: UInt64
            /// 写入时的健康状态版本；失败/恢复/粘性选择变化后旧条目立即失效。
            let healthEpoch: UInt64
        }

        private let lock = NSLock()
        private var entries: [Key: Entry] = [:]
        private static let ttlNs: UInt64 = 1_000_000_000
        private static let purgeThreshold = 512

        func lookup(_ key: Key) -> Entry? {
            let now = DispatchTime.now().uptimeNanoseconds
            let epoch = LatencyStore.healthEpochValue
            lock.lock()
            defer { lock.unlock() }
            guard let entry = entries[key],
                  entry.healthEpoch == epoch,
                  now &- entry.storedAt < Self.ttlNs else {
                PerfMetrics.bumpGroupCacheMiss()
                return nil
            }
            PerfMetrics.bumpGroupCacheHit()
            return entry
        }

        func store(outbound: Outbound, score: Double?, for key: Key, healthEpoch: UInt64) {
            let now = DispatchTime.now().uptimeNanoseconds
            lock.lock()
            if entries.count > Self.purgeThreshold {
                entries = entries.filter { now &- $0.value.storedAt < Self.ttlNs }
            }
            entries[key] = Entry(outbound: outbound, score: score, storedAt: now,
                                 healthEpoch: healthEpoch)
            lock.unlock()
        }
    }

    /// 带连接上下文的策略解析器：支持 smart 组按「主域名 → 目标 ASN → 全局节点」三级评分选点。
    static func makeContextResolver(profile: Profile,
                                    engines: [TunnelEngine],
                                    selections: [String: String],
                                    stream: StreamProxyEngine?) -> (String, MatchContext?) -> Outbound? {
        var normalizedSelections: [String: String] = [:]
        for (k, v) in selections {
            let trimmed = v.trimmingCharacters(in: .whitespaces)
            if !trimmed.isEmpty { normalizedSelections[k.lowercased()] = trimmed }
        }
        var byName: [String: TunnelEngine] = [:]
        for e in engines { byName[e.name.lowercased()] = e }

        var groups: [String: Profile.ProxyGroup] = [:]
        var smartPriorities: [String: SmartPriority] = [:]
        for g in profile.proxyGroups {
            let key = g.name.lowercased()
            groups[key] = g
            if g.type.lowercased() == "smart", !g.policyPriority.isEmpty {
                smartPriorities[key] = SmartPriority(g.policyPriority)
            }
        }

        // 流式上游的名字映射（小写键 → 规范名）：它们不各自成引擎，统一由
        // stream 承载；四层隧道节点同样按策略名经 stream 拨号（链解析走
        // engines: [] 时靠这张表命中，与完整列表的 byName 小写口径对齐）。
        let streamNameByLower: [String: String] = Dictionary(
            profile.proxies.filter {
                isStreamProxy($0) || isL4TunnelProxy($0)
            }.map { ($0.name.lowercased(), $0.name) },
            uniquingKeysWith: { first, _ in first }
        )
        let lbLock = NSLock()
        var lbCursor = 0
        var smartRRCursor: [String: Int] = [:]
        var lbSticky: [String: (member: String, expiresAt: TimeInterval)] = [:]
        let autoSwitchTracker = AutoSwitchTracker()
        let groupResolutionCache = GroupResolutionCache()

        func fnv1a64(_ s: String) -> UInt64 {
            var hash: UInt64 = 14695981039346656037
            for b in s.utf8 {
                hash ^= UInt64(b)
                hash &*= 1099511628211
            }
            return hash
        }

        // 策略解析只有一条规则：从被引用的策略一路递归到最终出站。
        // 组可以选择另一个组，组也可以选择具体节点；不再在解析失败时
        // 悄悄回退到“组里第一个成员”——那会让用户强制选择的节点被忽略。
        func resolveMember(_ rawPolicy: String,
                           _ visited: inout Set<String>,
                           _ ctx: MatchContext?) -> Outbound? {
            let raw = rawPolicy.trimmingCharacters(in: .whitespaces)
            guard !raw.isEmpty else { return nil }
            let key = raw.lowercased()
            if key == "direct" { return .direct }
            if let rejectPolicy = RejectPolicy.parse(key) { return .reject(rejectPolicy) }
            if let e = byName[key] {
                if e.operatesAsL4Tunnel {
                    // stream 不存在时回退 .tunnel 会落入无回程的坏路径，
                    // 按无法解析处理，走既有告警路径。
                    guard let st = stream else { return nil }
                    return .stream(st, policy: e.name)
                }
                return .tunnel(e)
            }
            if let canonical = streamNameByLower[key], let st = stream {
                return .stream(st, policy: canonical)
            }
            guard let group = groups[key] else { return nil }
            return resolveGroup(group, &visited, ctx)
        }

        func policyName(of out: Outbound) -> String? {
            switch out {
            case .tunnel(let e): return e.name
            case .stream(_, let policy): return policy
            case .direct, .reject: return nil
            }
        }

        func isConfirmedHealthy(_ out: Outbound, maxFailedTimes: Int = 1) -> Bool {
            switch out {
            case .tunnel(let e): return e.health() != false
            case .stream(_, let policy):
                return LatencyStore.shared.latency(for: policy) != nil
                    && !LatencyStore.shared.isFailing(policy, maxFailedTimes: maxFailedTimes)
            case .direct, .reject: return true
            }
        }

        func isNotFailing(_ out: Outbound, maxFailedTimes: Int = 1) -> Bool {
            switch out {
            case .tunnel(let e): return e.health() != false
            case .stream(_, let policy):
                return !LatencyStore.shared.isFailing(policy, maxFailedTimes: maxFailedTimes)
            case .direct, .reject: return true
            }
        }

        func groupResolutionKey(_ group: Profile.ProxyGroup,
                                _ key: String,
                                _ ctx: MatchContext?) -> GroupResolutionCache.Key? {
            let type = group.type.lowercased()
            guard type == "smart" || type == "load-balance" else { return nil }
            let strategy = group.strategy.lowercased()
            // round-robin（含 smart-rr）每次解析都应换成员；缓存会把轮询冻结在
            // 同一个节点上，直接破坏负载均衡语义。
            if strategy == "round-robin" { return nil }
            if type == "load-balance",
               strategy != "consistent-hashing", strategy != "sticky-sessions" {
                return nil
            }
            let isUDP = ctx?.ipProtocol == 17
            let site = SmartGroupRanking.siteKey(for: ctx?.domain)
            let targetIP = ctx?.realIP ?? (ctx.flatMap { $0.destination != 0 ? $0.destination : nil })
            let asn = targetIP.flatMap { GeoIPStore.shared.autonomousSystem(of: $0)?.number }
            let proto = isUDP ? "udp" : "tcp"
            if type == "load-balance" {
                let target: String = {
                    if let domain = ctx?.domain, !domain.isEmpty { return domain.lowercased() }
                    return String(targetIP ?? 0)
                }()
                // sticky-sessions 的成员选择还取决于来源地址（见下面的 lbSticky 键）。
                let source: UInt32? = strategy == "sticky-sessions" ? (ctx?.source ?? 0) : nil
                return GroupResolutionCache.Key(group: key, proto: proto, site: site, asn: asn,
                                                target: target, strategy: strategy, source: source)
            }
            return GroupResolutionCache.Key(group: key, proto: proto, site: site, asn: asn,
                                            target: nil, strategy: nil, source: nil)
        }

        func resolveGroup(_ group: Profile.ProxyGroup,
                          _ visited: inout Set<String>,
                          _ ctx: MatchContext?) -> Outbound? {
            let key = group.name.lowercased()
            guard !visited.contains(key) else {
                Diag.log(.warning, "rule", "策略组循环引用：\(group.name)")
                return nil
            }
            LatencyStore.shared.recordGroupHit(group.name)
            // 缓存只用于顶层调用：嵌套调用的结果受 visited 里的祖先链影响，
            // 命中缓存会改变循环引用的判定。
            let cacheKey: GroupResolutionCache.Key? = visited.isEmpty
                ? groupResolutionKey(group, key, ctx) : nil
            if let cacheKey, let cached = groupResolutionCache.lookup(cacheKey) {
                return cached.outbound
            }
            // 解析前取健康版本：解析期间若发生失败/恢复，写入的条目带旧版本，
            // 下一次命中会立即失效，不会把本次决策当成健康状态之后的结果。
            let cacheEpoch = cacheKey == nil ? 0 : LatencyStore.healthEpochValue
            var path = visited
            path.insert(key)
            var score: Double?
            var exploration = false
            guard let out = resolveGroupBody(group, &path, ctx, score: &score,
                                             exploration: &exploration) else { return nil }
            if let cacheKey, !exploration {
                groupResolutionCache.store(outbound: out, score: score, for: cacheKey,
                                           healthEpoch: cacheEpoch)
            }
            return out
        }

        func resolveGroupBody(_ group: Profile.ProxyGroup,
                              _ path: inout Set<String>,
                              _ ctx: MatchContext?,
                              score: inout Double?,
                              exploration: inout Bool) -> Outbound? {
            let key = group.name.lowercased()

            // 用户强制选择优先于任何组类型；强制成员解析失败就明确失败，
            // 不回退到组内其它成员，否则用户看到的选择和实际出口不一致。
            if let picked = normalizedSelections[key],
               !picked.isEmpty {
                if let out = resolveMember(picked, &path, ctx) {
                    Diag.log(.verbose, "rule", "组「\(group.name)」强制 →「\(picked)」")
                    return out
                }
                Diag.log(.warning, "rule", "组「\(group.name)」强制成员「\(picked)」无法解析")
                return nil
            }

            let members = group.proxies.filter { !Profile.isInfoNode($0) }

            let maxFail = group.maxFailedTimes > 0 ? group.maxFailedTimes : 2
            switch group.type.lowercased() {
            case "persistent":
                let persistedKey = "flame.merged.persistent." + key
                let defaults = UserDefaults(suiteName: "KLU8GF65GP.com.alick.flame")
                var savedCandidate: Outbound?
                if let saved = defaults?.string(forKey: persistedKey),
                   let out = resolveMember(saved, &path, ctx) {
                    if isNotFailing(out, maxFailedTimes: maxFail) {
                        return out
                    }
                    savedCandidate = out
                }
                var notFailingFirst: (String, Outbound)?
                var firstResolvable: (String, Outbound)?
                for member in members {
                    guard let out = resolveMember(member, &path, ctx) else { continue }
                    if firstResolvable == nil { firstResolvable = (member, out) }
                    if isConfirmedHealthy(out, maxFailedTimes: maxFail) {
                        defaults?.set(member, forKey: persistedKey)
                        Diag.log(.verbose, "rule", "persistent「\(group.name)」→「\(member)」")
                        return out
                    }
                    if notFailingFirst == nil && isNotFailing(out, maxFailedTimes: maxFail) {
                        notFailingFirst = (member, out)
                    }
                }
                if let fallbackPick = notFailingFirst {
                    defaults?.set(fallbackPick.0, forKey: persistedKey)
                    Diag.log(.verbose, "rule", "persistent「\(group.name)」→「\(fallbackPick.0)」")
                    return fallbackPick.1
                }
                if let savedCandidate {
                    return savedCandidate
                }
                if let first = firstResolvable {
                    defaults?.set(first.0, forKey: persistedKey)
                    Diag.log(.error, "rule", "persistent「\(group.name)」全部失败，回退「\(first.0)」")
                    return first.1
                }
                Diag.log(.warning, "rule", "persistent「\(group.name)」没有可用成员")
                return nil

            case "load-balance":
                var confirmedCandidates: [(String, Outbound)] = []
                var notFailingCandidates: [(String, Outbound)] = []
                var allResolvable: [(String, Outbound)] = []
                for member in members {
                    guard let out = resolveMember(member, &path, ctx) else { continue }
                    allResolvable.append((member, out))
                    if isConfirmedHealthy(out, maxFailedTimes: maxFail) {
                        confirmedCandidates.append((member, out))
                    } else if isNotFailing(out, maxFailedTimes: maxFail) {
                        notFailingCandidates.append((member, out))
                    }
                }
                let candidates: [(String, Outbound)]
                if !confirmedCandidates.isEmpty {
                    candidates = confirmedCandidates
                } else if !notFailingCandidates.isEmpty {
                    candidates = notFailingCandidates
                } else {
                    candidates = allResolvable
                }
                guard !candidates.isEmpty else {
                    Diag.log(.warning, "rule", "load-balance「\(group.name)」没有可用成员")
                    return nil
                }
                let strat = group.strategy.lowercased()
                let targetKey: String = {
                    if let d = ctx?.domain, !d.isEmpty { return d.lowercased() }
                    let ip = ctx?.realIP ?? ctx?.destination ?? 0
                    return String(ip)
                }()
                let pick: (String, Outbound)
                if strat == "consistent-hashing" {
                    let idx = Int(fnv1a64(targetKey) % UInt64(candidates.count))
                    pick = candidates[idx]
                } else if strat == "sticky-sessions" {
                    let sKey = "\(group.name)|\(ctx?.source ?? 0)|\(targetKey)"
                    let now = Date().timeIntervalSince1970
                    lbLock.lock()
                    if let cached = lbSticky[sKey], cached.expiresAt > now,
                       let match = candidates.first(where: { $0.0 == cached.member }) {
                        pick = match
                    } else {
                        let idx = Int(fnv1a64(targetKey) % UInt64(candidates.count))
                        pick = candidates[idx]
                        if lbSticky.count > 512 {
                            lbSticky = lbSticky.filter { $0.value.expiresAt > now }
                        }
                        lbSticky[sKey] = (pick.0, now + 300)
                    }
                    lbLock.unlock()
                } else {
                    lbLock.lock()
                    pick = candidates[lbCursor % candidates.count]
                    lbCursor &+= 1
                    lbLock.unlock()
                }
                Diag.log(.verbose, "rule", "load-balance「\(group.name)」→「\(pick.0)」")
                return pick.1

            case "fallback":
                var notFailingFirst: (String, Outbound)?
                var firstResolvable: (String, Outbound)?
                for member in members {
                    guard let out = resolveMember(member, &path, ctx) else { continue }
                    if firstResolvable == nil { firstResolvable = (member, out) }
                    if isConfirmedHealthy(out, maxFailedTimes: maxFail) {
                        autoSwitchTracker.record(group: group, member: member, reason: "故障转移")
                        return out
                    }
                    if notFailingFirst == nil && isNotFailing(out, maxFailedTimes: maxFail) {
                        notFailingFirst = (member, out)
                    }
                }
                if let unprobed = notFailingFirst {
                    Diag.log(.error, "rule", "fallback「\(group.name)」切换至未失败成员「\(unprobed.0)」")
                    autoSwitchTracker.record(group: group, member: unprobed.0, reason: "故障转移")
                    return unprobed.1
                }
                if let first = firstResolvable {
                    Diag.log(.error, "rule", "fallback「\(group.name)」全部成员均失败，回退首个可用成员「\(first.0)」")
                    autoSwitchTracker.record(group: group, member: first.0, reason: "故障转移")
                    return first.1
                }
                Diag.log(.warning, "rule", "fallback「\(group.name)」没有可用成员")
                return nil

            case "smart":
                let isUDP = (ctx?.ipProtocol == 17)
                let site = SmartGroupRanking.siteKey(for: ctx?.domain)
                let targetIP = ctx?.realIP ?? (ctx.flatMap { $0.destination != 0 ? $0.destination : nil })
                let asn = targetIP.flatMap { GeoIPStore.shared.autonomousSystem(of: $0)?.number }
                let priority = smartPriorities[key]
                let now = Date()
                var confirmedRanked: [(member: String, name: String, out: Outbound, score: Double)] = []
                var unprobedRanked: [(member: String, name: String, out: Outbound, score: Double)] = []
                var fallback: (String, Outbound)?
                for member in members {
                    guard let out = resolveMember(member, &path, ctx) else { continue }
                    if fallback == nil { fallback = (member, out) }
                    // Smart 组只允许代理成员（与服务端语义一致）：DIRECT/
                    // REJECT 没有可比较的延迟与失败状态。
                    guard let name = policyName(of: out) else { continue }
                    guard !LatencyStore.shared.isFailing(name, isUDP: isUDP, maxFailedTimes: maxFail) else { continue }
                    let factor = priority?.multiplier(for: member) ?? 1.0
                    let score = LatencyStore.shared.smartScore(
                        for: name,
                        site: site,
                        asn: asn,
                        preferASN: group.preferASN,
                        priorityFactor: factor,
                        isUDP: isUDP,
                        now: now)
                    let entry = (member, name, out, score)
                    if isConfirmedHealthy(out, maxFailedTimes: maxFail) {
                        confirmedRanked.append(entry)
                    } else {
                        unprobedRanked.append(entry)
                    }
                }
                let ranked = confirmedRanked.isEmpty ? unprobedRanked : confirmedRanked
                guard let best = ranked.min(by: { $0.score < $1.score }) else {
                    if let fallback {
                        Diag.log(.warning, "rule", "smart「\(group.name)」没有健康成员，回退「\(fallback.0)」")
                        return fallback.1
                    }
                    Diag.log(.warning, "rule", "smart「\(group.name)」没有可用成员")
                    return nil
                }
                let protoTag = isUDP ? "udp" : "tcp"
                if group.strategy.lowercased() == "round-robin" {
                    let sorted = ranked.sorted { $0.score < $1.score }
                    let band = max(best.score * 2.0, best.score + 0.25)
                    let bandPool = sorted.filter { $0.score <= band }
                    let pool = bandPool.isEmpty ? sorted : bandPool
                    lbLock.lock()
                    let idx = smartRRCursor[key, default: 0] % pool.count
                    smartRRCursor[key] = idx &+ 1
                    lbLock.unlock()
                    let chosen = pool[idx]
                    Diag.log(.verbose, "rule", "smart-rr「\(group.name)」[\(protoTag)]→「\(chosen.member)」 分数 \(String(format: "%.0f", chosen.score * 1000))ms")
                    autoSwitchTracker.record(
                        group: group,
                        member: chosen.member,
                        reason: "智能轮询 · \(Int(chosen.score * 1000))ms"
                    )
                    score = chosen.score
                    return chosen.out
                }
                let scopeKey = site ?? (asn.map { "as\($0)" } ?? "*")
                let stickyKey = "\(key)|\(protoTag)|\(scopeKey)"
                let sticky = LatencyStore.shared.smartStickySelection(for: stickyKey)
                let toleranceSec = group.tolerance > 0 ? Double(group.tolerance) / 1000.0 : 0.01
                var chosen = best
                if let sticky,
                   let current = ranked.first(where: { $0.member == sticky.member }),
                   !SmartGroupRanking.isSharpDegradation(previousScore: sticky.score,
                                                         currentScore: current.score),
                   !SmartGroupRanking.shouldSwitch(current: current.score,
                                                   candidate: best.score,
                                                   toleranceSec: toleranceSec) {
                    chosen = current
                }
                if sticky?.member != chosen.member {
                    LatencyStore.shared.setSmartSelectedMember(
                        chosen.member, score: chosen.score, for: stickyKey)
                    Diag.log(.verbose, "rule", "smart「\(group.name)」[\(protoTag)/\(scopeKey)]→「\(chosen.member)」"
                             + " 分数 \(String(format: "%.0f", chosen.score * 1000))ms")
                }
                // 低比例探索（5%）：对闲置 >30 分钟的健康候选节点做一次真实探测，不覆盖粘性缓存。
                if ranked.count > 1 {
                    let candidates = ranked.map {
                        (member: $0.member,
                         score: $0.score,
                         lastActivity: LatencyStore.shared.lastActivityTimestamp(
                             for: $0.name, isUDP: isUDP))
                    }
                    if let exploreMember = SmartGroupRanking.pickExplorationCandidate(
                        candidates: candidates, excluding: chosen.member, now: now),
                       let explored = ranked.first(where: { $0.member == exploreMember }) {
                        Diag.log(.verbose, "rule", "smart「\(group.name)」[\(protoTag)/\(scopeKey)] 探索「\(explored.member)」")
                        score = explored.score
                        exploration = true
                        return explored.out
                    }
                }
                autoSwitchTracker.record(
                    group: group,
                    member: chosen.member,
                    reason: "智能选优 · \(Int(chosen.score * 1000))ms"
                )
                score = chosen.score
                return chosen.out

            case "url-test":
                LatencyStore.shared.recordGroupHit(group.name)
                var resolved: [(member: String, out: Outbound, policy: String)] = []
                var first: (String, Outbound)?
                for member in members {
                    guard let out = resolveMember(member, &path, ctx) else { continue }
                    if first == nil { first = (member, out) }
                    if let name = policyName(of: out) {
                        resolved.append((member, out, name))
                    }
                }
                let tol = group.tolerance > 0 ? group.tolerance : 50
                let candidateNames = resolved.map(\.policy)
                if let pickedPolicy = LatencyStore.shared.selectURLTest(
                    group: group.name, members: candidateNames, toleranceMs: tol,
                    maxFailedTimes: maxFail),
                   let match = resolved.first(where: { $0.policy == pickedPolicy }) {
                    let rtt = LatencyStore.shared.latency(for: pickedPolicy)
                    if let rtt {
                        Diag.log(.verbose, "rule", "url-test「\(group.name)」→「\(match.member)」RTT \(Int(rtt * 1000))ms")
                    }
                    let reason = rtt.map { "自动测速 · \(Int($0 * 1000))ms" } ?? "自动测速"
                    autoSwitchTracker.record(group: group, member: match.member, reason: reason)
                    return match.out
                }
                if let first {
                    autoSwitchTracker.record(group: group, member: first.0, reason: "自动测速")
                    return first.1
                }
                Diag.log(.warning, "rule", "url-test「\(group.name)」没有可用成员")
                return nil

            default: // select
                LatencyStore.shared.recordGroupHit(group.name)
                for member in members {
                    if let out = resolveMember(member, &path, ctx) { return out }
                }
                Diag.log(.warning, "rule", "select「\(group.name)」没有可用成员")
                return nil
            }
        }

        return { policy, ctx in
            var visited = Set<String>()
            if let out = resolveMember(policy, &visited, ctx) { return out }
            return nil
        }
    }

    /// Smart 策略组透明故障转移解析器：当某个候选节点建连失败或慢握手时，
    /// 排除已尝试节点，返回同组内下一个综合评分最优的健康流式节点名。
    /// 若该组不是 smart 类型或已被用户强制锁定，则返回 nil。
    static func makeSmartFailoverResolver(
        profile: Profile,
        selections: [String: String]
    ) -> @Sendable (_ group: String, _ domain: String?, _ realIP: UInt32?, _ excluding: Set<String>) -> String? {
        var groups: [String: Profile.ProxyGroup] = [:]
        var priorities: [String: SmartPriority] = [:]
        for g in profile.proxyGroups where g.type.lowercased() == "smart" {
            let k = g.name.lowercased()
            groups[k] = g
            if !g.policyPriority.isEmpty {
                priorities[k] = SmartPriority(g.policyPriority)
            }
        }
        var normalizedSelections: [String: String] = [:]
        for (k, v) in selections {
            let trimmed = v.trimmingCharacters(in: .whitespaces)
            if !trimmed.isEmpty { normalizedSelections[k.lowercased()] = trimmed }
        }
        let streamNames = Set(profile.proxies.filter {
            isStreamProxy($0) || isL4TunnelProxy($0)
        }.map { $0.name.lowercased() })
        let smartGroups = groups
        let smartPriorities = priorities
        let forcedMap = normalizedSelections
        return { groupName, domain, realIP, excluding in
            let key = groupName.trimmingCharacters(in: .whitespaces).lowercased()
            guard let group = smartGroups[key], forcedMap[key] == nil else { return nil }
            let site = SmartGroupRanking.siteKey(for: domain)
            let asn = realIP.flatMap { GeoIPStore.shared.autonomousSystem(of: $0)?.number }
            let priority = smartPriorities[key]
            let now = Date()
            var best: (member: String, score: Double)?
            for member in group.proxies where !Profile.isInfoNode(member) {
                guard !excluding.contains(member) else { continue }
                guard streamNames.contains(member.lowercased()) || DialerRegistry.shared.dialer(for: member) != nil else {
                    continue
                }
                guard !LatencyStore.shared.isFailing(member, isUDP: false) else { continue }
                let factor = priority?.multiplier(for: member) ?? 1.0
                let score = LatencyStore.shared.smartScore(
                    for: member,
                    site: site,
                    asn: asn,
                    preferASN: group.preferASN,
                    priorityFactor: factor,
                    isUDP: false,
                    now: now)
                if best == nil || score < best!.score {
                    best = (member, score)
                }
            }
            return best?.member
        }
    }

    static func buildRuleEngine(cfg: [String: Any],
                                        engines: [TunnelEngine],
                                        stream: StreamProxyEngine? = nil) -> RuleEngine? {
        // **规则只有一个来源：profile.yaml**。
        //
        // 规则是用户数据，写在配置文件里、用户可读可改。原先还有
        // cfg["rules"] 字典数组和 directRoutes 两个旁路，三者合并的
        // 优先级藏在代码里，用户既看不到实际生效的规则，也无法预测
        // 改一处会影响什么。
        let profile = loadProfile()
        // 初始化 GEOIP 数据：只装 MaxMind 库。文件由 GeoIPRefresher 在 NE 内
        // 定时更新；缺失时 GEOIP 规则不命中（规则表继续走 FINAL），不猜结果。
        if let configured = (cfg["geositePath"] as? String),
           !configured.trimmingCharacters(in: .whitespaces).isEmpty {
            GeoSiteStore.shared.load(path: configured)
        } else if let dir = SharedStore.dataDirectory?.appendingPathComponent("geoip") {
            GeoSiteStore.shared.load(path: dir.appendingPathComponent("geosite.dat").path)
        }
        if let dir = SharedStore.dataDirectory?.appendingPathComponent("geoip") {
            let country = dir.appendingPathComponent("GeoLite2-Country.mmdb").path
            let asn = dir.appendingPathComponent("GeoLite2-ASN.mmdb").path
            let hasCountry = FileManager.default.fileExists(atPath: country)
            let hasASN = FileManager.default.fileExists(atPath: asn)
            GeoIPStore.shared.loadMaxMind(countryPath: hasCountry ? country : nil,
                                          asnPath: hasASN ? asn : nil)
        }

        // 策略名 → 出站。DIRECT / REJECT 是保留名，其余按引擎名查。
        // 这一段把「规则只写名字」和「实际投递给谁」解耦：以后加新的
        // 代理类型或多节点，只要名字能查到引擎，规则格式不用变。
        // 名字匹配**不区分大小写**：配置文件里写 SDP / WG / TS 更自然，
        // 而引擎内部名是小写的。这个差异曾让规则被静默跳过——日志里
        // 只剩 MATCH，用户以为规则写对了却没生效。
        var byName: [String: TunnelEngine] = [:]
        for e in engines { byName[e.name.lowercased()] = e }
        // 策略组：规则可以引用组名，由组决定实际走哪个成员。
        var groups: [String: Profile.ProxyGroup] = [:]
        for g in profile.proxyGroups { groups[g.name.lowercased()] = g }

        // 用户为 select 组选定的成员。键为小写组名。
        //
        // 用本次传入的 cfg，不要再回读磁盘：同一份规则表里「规则用哪份
        // 配置、组选择用哪份配置」必须是同一个来源。两处各读一份时，
        // 传入的 cfg 与磁盘内容一旦不同，规则表就会混用新旧配置。
        // 组名统一小写：App 存的是配置里的原始大小写（PROXY / AI-Select），
        // 而查找用的是 g.name.lowercased()。不归一化就永远查不到，
        // 用户「强制」了也会被当成没选。
        let rawSelections = (cfg["selections"] as? [String: String]) ?? [:]
        var selections: [String: String] = [:]
        for (key, value) in rawSelections { selections[key.lowercased()] = value }

        let resolveCtx = Self.makeContextResolver(profile: profile, engines: engines,
                                                  selections: selections, stream: stream)
        let resolve: (String) -> Outbound? = { resolveCtx($0, nil) }

        // 流式节点自带的网段也要成为规则：SDP 的企业内网由 SDP 节点访问，
        // 但流式引擎没有「按网段转发」的 L3 路由表。生成
        // `IP-CIDR,<网段>,<节点名>` 并排在 MATCH 之前（用户规则之后），
        // 与 L3 引擎路由原有的优先级一致。
        let lines = Self.effectiveRuleLines(profile: profile, cfg: cfg)
        guard !lines.isEmpty else { return nil }
        if !profile.proxies.isEmpty {
            let names = profile.proxies.map { "\($0.name)(\($0.type))" }.joined(separator: " ")
            Diag.log(.notify, "rule", "配置里的代理: \(names)")
        }
        let dynamicPolicies = Self.dynamicPolicyNames(profile: profile)
        return RuleEngine.build(ruleLines: lines, engines: engines,
                                providers: profile.ruleProviders,
                                subRules: profile.subRules,
                                rematchProxies: RematchTarget.table(from: profile.proxies),
                                resolvePolicy: resolve,
                                resolvePolicyWithContext: { resolveCtx($0, $1) },
                                dynamicPolicies: dynamicPolicies)
    }

    static func routingMode(_ cfg: [String: Any]) -> RoutingMode {
        RoutingMode.parse(cfg["mode"] as? String)
    }

    static func globalProxyTarget(profile: Profile, cfg: [String: Any]) -> String? {
        if let explicit = (cfg["globalProxy"] as? String)?.trimmingCharacters(in: .whitespaces),
           !explicit.isEmpty {
            if let g = profile.proxyGroups.first(where: {
                $0.name.caseInsensitiveCompare(explicit) == .orderedSame
            }) {
                return g.name
            }
            if let node = profile.proxies.first(where: {
                $0.name.caseInsensitiveCompare(explicit) == .orderedSame
            }) {
                return node.name
            }
        }
        return profile.proxyGroups.first {
            let n = $0.name.lowercased()
            return n == "global" || n == "proxy"
        }?.name ?? profile.proxyGroups.first?.name ?? profile.proxies.first?.name
    }

    static func effectiveRuleLines(profile: Profile, cfg: [String: Any]) -> [String] {
        switch Self.routingMode(cfg) {
        case .direct:
            return ["MATCH,DIRECT"]
        case .global:
            if let target = Self.globalProxyTarget(profile: profile, cfg: cfg) {
                return ["MATCH,\(target)"]
            }
            return Self.ruleLines(profile: profile, cfg: cfg)
        case .rule:
            return Self.ruleLines(profile: profile, cfg: cfg)
        }
    }

    /// 配置文件里的规则 + 流式节点自带的网段规则。冷启动与每 2 秒的
    /// 规则表重建必须用同一份，否则后一次会把前一次补上的规则覆盖掉。
    /// 解密名单同时决定 DNS 层是否剥 ECH：不剥的话客户端会用 ECH 加密 SNI，
    /// MITM 解不开只能透传。未启用 MITM 时清掉判定，避免误伤正常 ECH。
    static func installECHStrip(runtime: MITMRuntime,
                                        dispatcher: PacketDispatcher) {
        guard runtime.mitm.enabled else {
            dispatcher.setECHStripPredicate(nil)
            dispatcher.setQUICBlockPredicate(nil)
            dispatcher.setMITMHostPredicate(nil)
            return
        }
        let hosts = runtime.hostList
        // DNS 阶段没有端口信息，名单判定走端口无关口径（裸条目/:0/显式端口一致）。
        dispatcher.setECHStripPredicate { host in
            hosts.shouldInterceptAnyPort(host: host)
        }
        dispatcher.setMITMHostPredicate { host in
            hosts.shouldInterceptAnyPort(host: host)
        }
        if runtime.mitm.autoQUICBlock {
            dispatcher.setQUICBlockPredicate { host, port in
                hosts.shouldIntercept(host: host, port: port)
            }
        } else {
            dispatcher.setQUICBlockPredicate(nil)
        }
    }

    /// ne-config 的 fallback DNS + fallback-filter。
    static func applyDNSFallback(_ d: PacketDispatcher,
                                         cfg: [String: Any]) {
        let servers = (cfg["dnsFallback"] as? [String]) ?? []
        let raw = (cfg["fallbackFilter"] as? [String: Any]) ?? [:]
        let geoip = (raw["geoip"] as? Bool) ?? false
        let cidrs = (raw["ipcidr"] as? [String]) ?? []
        let domains = (raw["domain"] as? [String]) ?? []
        d.setDNSFallback(servers: servers, geoip: geoip,
                         cidrs: cidrs, domains: domains)
    }

    /// 把四层模式隧道引擎注册成流式拨号器；移除的引擎同步注销。
    /// 拨号器按节点名进注册表后，本机代理端口、MITM、`dialer-proxy`
    /// 前置解析与 TUN 路径共用同一实现。
    func syncTunnelStreamDialers(_ engines: [TunnelEngine]) {
        var current: Set<String> = []
        for engine in engines {
            guard engine.operatesAsL4Tunnel,
                  let source = engine as? TunnelStreamDialerSource,
                  let dialer = source.makeStreamDialer()
            else { continue }
            current.insert(engine.name)
            DialerRegistry.shared.registerCustom(policy: engine.name, dialer: dialer)
        }
        for name in tunnelDialerNames.subtracting(current) {
            DialerRegistry.shared.unregisterCustom(policy: name)
        }
        tunnelDialerNames = current
    }

    /// 供 state.json 的 MITM 状态。界面据此显示「MITM 未生效」及原因。
    static func mitmState(_ runtime: MITMRuntime?) -> [String: Any] {
        guard let runtime else { return ["active": false] }
        var state: [String: Any] = [
            "active": runtime.isActive,
            "transactions": runtime.transactions.totalCount,
            "issues": runtime.issues.map(\.description),
        ]
        if runtime.isActive {
            state["hosts"] = runtime.mitm.hostname.count
        }
        // App 需要证书路径来引导用户安装信任。
        if let caPath = runtime.caCertificatePath {
            state["caCertificatePath"] = caPath
        }
        return state
    }

    static func ruleLines(profile: Profile, cfg: [String: Any]) -> [String] {
        var lines = profile.rules
        let streamRules = Self.streamRouteRules(profile: profile, cfg: cfg)
        guard !streamRules.isEmpty else { return lines }
        // 流式专用节点（如 SDP）自带的企业域名与精确内网网段规则必须排在最前面：
        // 用户规则里常见的 `RULE-SET,direct.txt,DIRECT`（含 .cn 域名）、`RULE-SET,LAN,DIRECT`
        // （含 10.0.0.0/8）和 `GEOIP,CN,DIRECT` 都位于 MATCH 之前，若把 SDP 规则插在 MATCH
        // 前面会被这些宽泛直连规则提前截胡，导致企业域名/内网 IP 全走直连超时。
        lines.insert(contentsOf: streamRules, at: 0)
        return lines
    }

    /// 把流式节点声明的规则变成指向该节点的规则。
    ///
    /// 注意 SDP 的两类数据不能混为一谈：
    /// - `sdp.rules`：网关下发的精确企业资源（含 `resid`，域名或精确内网 IP/段），必须排在最前；
    /// - `sdp.routes`：聚合后的粗粒度网段（用于 utun `includedRoutes`），其中可能包含公网 `/24`
    ///   （如 `122.191.10.0/24`）。如果把粗粒度公网 `/24` 也做成 `IP-CIDR,...,sdp` 规则，同网段下
    ///   不在 `sdp.rules` 里的公网服务（如 `app.cscec5b.com.cn:9102`）会被误导进 SDP 并因查不到
    ///   `resid` 直接报错 `sdp 无可用路由 resid=`。
    /// 因此对 SDP 节点：
    /// - 精确域名与精确 IP/CIDR 全部来自 `sdp.rules`；
    /// - 仅把私网网段（`10/8`、`172.16/12`、`192.168/16`）的 `sdp.routes` 纳入规则（覆盖 IP 区间）。
    static func streamRouteRules(profile: Profile,
                                         cfg: [String: Any]) -> [String] {
        var seen = Set<String>()
        var lines: [String] = []
        for proxy in profile.proxies where isStreamProxy(proxy) || isL4TunnelProxy(proxy) {
            let runtime = runtimeConfig(for: proxy, cfg: cfg) ?? [:]
            if proxy.type.lowercased() == "sdp" {
                let rules = (cfg["sdp"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
                for item in rules {
                    guard let pattern = (item["pattern"] as? String)?
                        .trimmingCharacters(in: .whitespaces),
                          !pattern.isEmpty,
                          !pattern.hasPrefix(".") || pattern.count > 1 else { continue }
                    if pattern.first?.isNumber == true {
                        if pattern.contains("-") { continue }
                        let cidr = pattern.contains("/") ? pattern : "\(pattern)/32"
                        guard IPPrefix(cidr: cidr) != nil, seen.insert(cidr).inserted else { continue }
                        lines.append("IP-CIDR,\(cidr),\(proxy.name)")
                    } else {
                        let key = "D:\(pattern.lowercased())"
                        guard seen.insert(key).inserted else { continue }
                        lines.append("DOMAIN-SUFFIX,\(pattern),\(proxy.name)")
                    }
                }
                let routes = streamNodeRoutes(for: proxy, runtime: runtime).routes
                for cidr in routes where Self.isPrivateIPv4CIDR(cidr) && seen.insert(cidr).inserted {
                    lines.append("IP-CIDR,\(cidr),\(proxy.name)")
                }
            } else {
                let routes = streamNodeRoutes(for: proxy, runtime: runtime).routes
                for cidr in routes where seen.insert(cidr).inserted {
                    lines.append("IP-CIDR,\(cidr),\(proxy.name)")
                }
            }
        }
        return lines
    }

    private static func isPrivateIPv4CIDR(_ cidr: String) -> Bool {
        guard let pfx = IPPrefix(cidr: cidr) else { return false }
        let v = UInt32(bigEndian: pfx.address)
        let a = (v >> 24) & 0xFF
        let b = (v >> 16) & 0xFF
        if a == 10 { return true }
        if a == 172 && (b >= 16 && b <= 31) { return true }
        if a == 192 && b == 168 { return true }
        return false
    }

    /// 读 App Group 容器里的 profile.yaml。
    /// 读不到时返回空档案（调用方据此退回引擎路由）。
    /// 最近一次解析结果，按 profile.yaml 的修改时间缓存。
    ///
    /// 规则表每 2 秒重建一次，每次都会读配置。展开订阅后一次解析要读
    /// 4 个缓存文件（合计 660KB）再展开 163 个节点——不缓存的话每秒
    /// 几十 MB 的解析工作。
    ///
    /// `profile.yaml` 里**不含敏感值**（password / privateKey / token 等）：
    /// App 把它们拆到了同目录的 secrets.json（0600）。这里解析后按代理名+
    /// 字段合并回来，之后的引擎构建 / 规则解析拿到的都是完整节点。
    nonisolated(unsafe) static var profileCache: (mtime: Date, secretsMtime: Date?, profile: Profile)?
    static let profileCacheLock = NSLock()

    /// 收集需要实时按连接上下文解析（绕过 3 秒静态缓存）的策略组名：
    /// 包含所有 `load-balance` / `smart` 组，以及任何直接或间接引用它们的父级策略组。
    static func dynamicPolicyNames(profile: Profile) -> Set<String> {
        var dynamic = Set(profile.proxyGroups
            .filter {
                let t = $0.type.lowercased()
                return t == "load-balance" || t == "smart"
            }
            .map { $0.name.lowercased() })
        var changed = true
        while changed {
            changed = false
            for g in profile.proxyGroups {
                let k = g.name.lowercased()
                guard !dynamic.contains(k) else { continue }
                if g.proxies.contains(where: { dynamic.contains($0.lowercased()) }) {
                    dynamic.insert(k)
                    changed = true
                }
            }
        }
        return dynamic
    }

    /// 递归展开策略组成员到实际需要测速的叶子节点名（按配置与当前选择剪枝）。
    private static func expandProbeLeaves(members: [String],
                                          groupsByKey: [String: Profile.ProxyGroup],
                                          selections: [String: String],
                                          visited: inout Set<String>,
                                          out: inout [String],
                                          seen: inout Set<String>) {
        var buckets: [[String]] = []
        for raw in members {
            let member = raw.trimmingCharacters(in: .whitespaces)
            guard !member.isEmpty, !Profile.isInfoNode(member) else { continue }
            if RejectPolicy.isBuiltinPolicy(member) { continue }
            let key = member.lowercased()
            if let sub = groupsByKey[key] {
                var branchVisited = visited
                guard branchVisited.insert(key).inserted else { continue }
                var bucket: [String] = []
                var branchSeen = Set<String>()
                if let picked = selections.first(where: { $0.key.caseInsensitiveCompare(member) == .orderedSame })?.value
                    .trimmingCharacters(in: .whitespaces),
                   !picked.isEmpty {
                    expandProbeLeaves(members: [picked], groupsByKey: groupsByKey, selections: selections,
                                      visited: &branchVisited, out: &bucket, seen: &branchSeen)
                } else if sub.type.lowercased() == "select" {
                    if let first = sub.proxies.first(where: { !Profile.isInfoNode($0) }) {
                        expandProbeLeaves(members: [first], groupsByKey: groupsByKey, selections: selections,
                                          visited: &branchVisited, out: &bucket, seen: &branchSeen)
                    }
                } else {
                    expandProbeLeaves(members: sub.proxies, groupsByKey: groupsByKey, selections: selections,
                                      visited: &branchVisited, out: &bucket, seen: &branchSeen)
                }
                if !bucket.isEmpty { buckets.append(bucket) }
            } else {
                buckets.append([member])
            }
        }
        let maxLen = buckets.map(\.count).max() ?? 0
        for idx in 0..<maxLen {
            for bucket in buckets where idx < bucket.count {
                let leaf = bucket[idx]
                if seen.insert(leaf).inserted {
                    out.append(leaf)
                }
            }
        }
    }

    /// 收集所有**自动选择组**递归展开后的叶子节点名。
    ///
    /// 看 `url-test` / `fallback` / `smart` / `load-balance`：这四类的出口由健康或延迟决定，
    /// 测速才有意义；嵌套子组会递归展开到实际生效或候选的叶子节点。
    static func collectAutoGroupMembers(profile: Profile,
                                        selections: [String: String] = [:]) -> Set<String> {
        let groupsByKey = Dictionary(
            profile.proxyGroups.map { ($0.name.lowercased(), $0) },
            uniquingKeysWith: { first, _ in first }
        )
        var out: [String] = []
        var seen = Set<String>()
        for group in profile.proxyGroups where group.isAutoSelect {
            var visited: Set<String> = [group.name.lowercased()]
            expandProbeLeaves(members: group.proxies, groupsByKey: groupsByKey, selections: selections,
                              visited: &visited, out: &out, seen: &seen)
        }
        return Set(out)
    }

    private static let cachedProfileURL: URL? = {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: SharedStore.groupID)?
            .appendingPathComponent("data/profile.yaml")
    }()

    static func loadProfile() -> Profile {
        guard let url = cachedProfileURL else { return Profile() }
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let mtime = attrs[.modificationDate] as? Date else {
            return Profile()
        }
        let secretsMtime = SharedStore.secretsURL.flatMap {
            (try? FileManager.default.attributesOfItem(atPath: $0.path))?[.modificationDate] as? Date
        }
        profileCacheLock.lock()
        if let hit = profileCache, hit.mtime == mtime, hit.secretsMtime == secretsMtime {
            profileCacheLock.unlock()
            return hit.profile
        }
        profileCacheLock.unlock()

        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            Diag.log(.error, "merged", "读取 profile.yaml 失败: \(url.path)")
            return Profile()
        }
        // profile.yaml 只存普通配置：敏感值在同目录 secrets.json，按代理名+
        // 字段合并回来。不合并的话引擎会拿着空 password / token 去拨号。
        let raw = ProfileCodec.parse(text).mergingSecrets(ProfileSecrets.load())
        // 统一在这里展开 proxy-providers。所有消费方（引擎构建、规则解析、
        // 策略组）都必须看到展开后的节点，否则组会是空的、指向它的规则全部
        // 失效——实测表现就是「节点都建起来了，但所有代理规则被丢弃」。
        let p = raw.expanded { _, url in ProxyProviderLoader.cached(url: url) }
        Self.warnMissingPolicyRefs(p)
        let withUse = raw.proxyGroups.filter { !$0.use.isEmpty }.count
        // 组展开结果只在配置变化时打一次，便于核对「订阅 + 本地追加」
        for g in p.proxyGroups {
            let fromProviders = g.use.compactMap { p.proxyProviders[$0]?.append }.flatMap { $0 }
            Diag.log(.notify, "merged", "组「\(g.name)」成员 \(g.proxies.count) 个"
                     + (fromProviders.isEmpty ? "" : "，本机追加：\(fromProviders.joined(separator: ","))"))
        }
        profileCacheLock.lock()
        profileCache = (mtime, secretsMtime, p)
        profileCacheLock.unlock()
        Diag.log(.notify, "merged", "配置解析: 代理 \(raw.proxies.count)→\(p.proxies.count)"
                 + " / 订阅源 \(raw.proxyProviders.count)"
                 + " / 组 \(p.proxyGroups.count)（\(withUse) 个引用订阅源）"
                 + " / 规则 \(p.rules.count)")
        return p
    }

    /// 重建规则表，让策略组的选择跟随引擎健康状态变化。
    ///
    /// 规则表原本是启动时构建的静态快照：fallback 组在那一刻选定成员，
    /// 之后某个成员挂了也不会切换——「故障切换」名不副实。
    ///
    /// 触发点：rulesets 目录/缓存文件的 vnode 事件、30 秒兜底轮询、
    /// `.neProvidersRefreshed` 通知与控制面切组。事件监听、定时器与通知
    /// 来自不同队列，用 `ruleRefreshLock` 串行化，避免两轮重建并发修改
    /// 输入指纹与策略组缓存。
    /// 上次规则表构建用的输入指纹。
    ///
    /// 一次 `RuleEngine.build` 要展开三万条规则（含通配符正则编译）——
    /// 无条件重建会把 CPU 打满，表现就是 VPN 卡死。这里先比输入指纹，
    /// 没变就完全跳过构建。
    func ruleInputFingerprint(profile: Profile, cfg: [String: Any]) -> String {
        // 只取影响规则表内容的输入：规则原文、策略组定义、组的手动选择、
        // 引擎名称（引擎路由会变成规则）、子规则表与 rematch 出站
        // （两者都直接改变规则命中结果）。
        //
        // **不包含**策略组当前选中的节点：出站在每次命中时重新解析，
        // 组切换不需要重建规则表。
        let selections = (cfg["selections"] as? [String: String]) ?? [:]
        let selPart = selections.sorted { $0.key < $1.key }
            .map { "\($0.key)=\($0.value)" }.joined(separator: ",")
        let groupPart = profile.proxyGroups
            .map { "\($0.name):\($0.type):\($0.proxies.joined(separator: "+")):\($0.use.joined(separator: "+"))" }
            .joined(separator: ";")
        let enginePart = engines
            .map { "\($0.name):\($0.routes.sorted().joined(separator: "+"))" }
            .sorted().joined(separator: ",")
        let subRulePart = profile.subRules.keys.sorted()
            .map { "\($0)=\((profile.subRules[$0] ?? []).joined(separator: "/"))" }
            .joined(separator: ";")
        let rematchPart = RematchTarget.table(from: profile.proxies)
            .sorted { $0.key < $1.key }
            .map { "\($0.key):\($0.value.rematchName ?? "-")/\($0.value.subRule ?? "-")" }
            .joined(separator: ",")
        let modePart = Self.routingMode(cfg).rawValue
        let globalPart = (cfg["globalProxy"] as? String) ?? ""
        let ruleSetStamp = Self.ruleSetCacheStamp()
        return "\(profile.rules.count)|\(profile.rules.hashValue)|"
             + "\(subRulePart.hashValue)|\(rematchPart)|"
             + "\(groupPart.hashValue)|\(selPart)|\(enginePart)|"
             + "\(modePart)|\(globalPart)|\(ruleSetStamp)"
    }

    /// 汇总 rulesets 目录本身及其所有子文件的最新 mtime，避免 APFS 原地覆写文件时目录 mtime 不变导致漏刷。
    private static func ruleSetCacheStamp() -> Double {
        guard let dir = RuleSetLoader.cacheDirectory else { return 0 }
        let fm = FileManager.default
        var latest = ((try? fm.attributesOfItem(atPath: dir.path))?[.modificationDate] as? Date)?
            .timeIntervalSinceReferenceDate ?? 0
        if let items = try? fm.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) {
            for item in items {
                if let mtime = (try? item.resourceValues(forKeys: [.contentModificationDateKey]))?
                    .contentModificationDate?.timeIntervalSinceReferenceDate,
                   mtime > latest {
                    latest = mtime
                }
            }
        }
        return latest
    }

    private func quickRuleRefreshStamp(engineList: [TunnelEngine]) -> String {
        let fm = FileManager.default
        let pMtime = Self.cachedProfileURL.flatMap { (try? fm.attributesOfItem(atPath: $0.path))?[.modificationDate] as? Date }?.timeIntervalSinceReferenceDate ?? 0
        let cMtime = SharedStore.configURL.flatMap { (try? fm.attributesOfItem(atPath: $0.path))?[.modificationDate] as? Date }?.timeIntervalSinceReferenceDate ?? 0
        let rMtime = Self.ruleSetCacheStamp()
        let engineSig = engineList
            .map { "\($0.name):\($0.routes.sorted().joined(separator: "+"))" }
            .sorted().joined(separator: ",")
        return "\(pMtime)|\(cMtime)|\(rMtime)|\(engineSig)"
    }

    func refreshRuleTable() {
        ruleRefreshLock.lock()
        defer { ruleRefreshLock.unlock() }
        refreshRuleTableLocked()
    }

    private func refreshRuleTableLocked() {
        guard let d = dispatcher else { return }
        let engineList = engines
        guard !engineList.isEmpty else { return }
        // 快速路径：profile.yaml、config.json、rulesets 目录的修改时间及引擎数均未变化时，
        // 直接跳过每轮 config.json 读盘解码、rematch 全表扫描与规则指纹哈希。
        let quickStamp = quickRuleRefreshStamp(engineList: engineList)
        if !lastRuleInputs.isEmpty && quickStamp == lastRuleRefreshStamp {
            return
        }
        let profile = Self.loadProfile()
        let cfg = SharedStore.readConfig() ?? [:]

        // rematch / sub-rules 写错时保留当前规则表（不要把全表换空），
        // 日志只在错误变化时打一次。
        if let error = Self.rematchConfigError(profile: profile) {
            if lastRematchError != error {
                lastRematchError = error
                Diag.log(.error, "rule", "规则表重建跳过：rematch 配置无效：\(error)")
            }
            lastRuleRefreshStamp = quickStamp
            return
        }
        lastRematchError = nil

        // 输入没变就跳过：省掉三万条规则的重建与日志
        let fingerprint = ruleInputFingerprint(profile: profile, cfg: cfg)
        lastRuleRefreshStamp = quickStamp
        guard fingerprint != lastRuleInputs else { return }
        lastRuleInputs = fingerprint

        // 组选择随配置下发（ne-config.json 的 selections 字段）
        let selections = (cfg["selections"] as? [String: String]) ?? [:]
        autoGroupMembers = Self.collectAutoGroupMembers(profile: profile, selections: selections)
        autoGroupSpecs = Self.collectAutoGroupSpecs(profile: profile, selections: selections)
        let failover = Self.makeSmartFailoverResolver(profile: profile, selections: selections)
        streamEngine?.setSmartFailoverResolver(failover)
        LocalProxyServer.shared.setSmartFailoverResolver(failover)
        let resolveCtx = Self.makeContextResolver(profile: profile, engines: engineList,
                                                  selections: selections, stream: streamEngine)
        let resolve: (String) -> Outbound? = { resolveCtx($0, nil) }
        let lines = Self.effectiveRuleLines(profile: profile, cfg: cfg)
        let dynamicPolicies = Self.dynamicPolicyNames(profile: profile)
        guard let rebuilt = RuleEngine.build(ruleLines: lines, engines: engineList,
                                             providers: profile.ruleProviders,
                                             subRules: profile.subRules,
                                             rematchProxies: RematchTarget.table(
                                                 from: profile.proxies),
                                             resolvePolicy: resolve,
                                             resolvePolicyWithContext: { resolveCtx($0, $1) },
                                             dynamicPolicies: dynamicPolicies) else { return }
        // ruleInputFingerprint 已拦截无变化场景；到这里说明规则、策略组、
        // 规则集缓存或手动选择（selections）确有变化。不能再只拿
        // rebuilt.signature() 拦截——signature 故意不含 selections，
        // 只改手动选择时 signature 相同，拦截会导致手动切换永远不生效。
        Diag.log(.notify, "rule", "规则表更新（配置/组选择变化）")
        let previousTunnelCIDRs = Set(d.ruleTunnelIPv4CIDRs())
        d.setRuleEngine(rebuilt)
        d.clearPinnedFlows()
        DnsProxy.setProxiedEncryptedDNSHandler(Self.makeProxiedEncryptedDNSHandler(
            ruleEngine: rebuilt,
            routingMode: Self.routingMode(cfg),
            globalProxy: (cfg["globalProxy"] as? String)?.trimmingCharacters(in: .whitespaces) ?? "",
            outboundDomains: Self.outboundServerDomains(profile: profile),
            dnsUpstreams: (cfg["dnsUpstreams"] as? [String]) ?? []
        ))
        // 标准接管下 utun 的 includedRoutes 里有规则网段。新增/删除一条
        // `IP-CIDR,...,WG/TS` 规则时，只换规则表不够：内核不会把包送进来。
        // 网段没变就不动网络设置，避免每次改域名规则都重建隧道。
        if Set(d.ruleTunnelIPv4CIDRs()) != previousTunnelCIDRs {
            Diag.log(.notify, "rule", "规则里的隧道网段变化 → 重新下发网络设置")
            reapplySettings()
        }
        let ua = Self.routingMode(cfg) == .rule
            ? UserAgentRules.compile(from: Self.ruleLines(profile: profile, cfg: cfg))
            : []
        LocalProxyServer.shared.updateRuleEngine(rebuilt, uaRules: ua)
    }

    /// 在运行时把系统代理写进 tunnel network settings 下发。
    ///
    /// 不走 `NETunnelProviderProtocol.proxySettings` + saveToPreferences：
    /// 那会重建会话，还会在 macOS 上留下每服务代理残留。provider 在
    /// `setTunnelNetworkSettings` 里带 `proxySettings`，系统按当前会话应用，
    /// 关闭时同一路径传 nil 撤销。
    /// 从共享配置解析接管模式。
    ///
    /// 兼容旧键：老版本只有布尔 `proxyTakeover`。`true` 对应 `proxyFirst`
    /// （当时唯一的含义），`false` 与缺省回退 `full`（TUN 模式）。
    static func takeoverMode(_ cfg: [String: Any]) -> TakeoverMode {
        if let raw = cfg["takeoverMode"] as? String {
            return TakeoverMode.parse(raw)
        }
        return (cfg["proxyTakeover"] as? Bool) == true ? .proxyFirst : .full
    }

    /// 是否应由 NE 自身在 `NEPacketTunnelNetworkSettings.proxySettings` 里下发系统代理。
    /// 当 FlameHelper 已接管系统 HTTP/HTTPS 代理（`helperManagesWebProxy == true`）时返回 false，
    /// 避免与 Helper 双写，并让「全局接管 ↔ 系统代理优先」切换无需重建 NE 网络设置或重启隧道。
    static func appliesNESystemProxy(_ cfg: [String: Any]) -> Bool {
        guard Self.takeoverMode(cfg).appliesSystemProxy else { return false }
        return (cfg["helperManagesWebProxy"] as? Bool) != true
    }

    func applyRuntimeProxy(to settings: NEPacketTunnelNetworkSettings,
                                   cfg: [String: Any]) {
        let enabled = Self.appliesNESystemProxy(cfg)
        let proxy = NEProxySettings()
        if enabled {
            // 本地 listener 同时绑 127.0.0.1 和 ::1；优先写 IPv4，兼容只认
            // IPv4 的客户端。地址必须与 LocalProxyServer 的实际监听一致。
            let server = NEProxyServer(address: "127.0.0.1",
                                       port: Int(LocalProxyServer.shared.httpPort))
            proxy.httpEnabled = true
            proxy.httpServer = server
            proxy.httpsEnabled = true
            proxy.httpsServer = server
            let surge = SurgeRuntimeConfig.resolve(cfg: cfg, profile: Self.loadProfile())
            proxy.excludeSimpleHostnames = surge.excludeSimpleHostnamesExplicit ?? true
            // exceptionList 包含本地域、L3 隧道 MagicDNS 域及无流式拨号器的 L3 网段（如 Tailnet），
            // 让浏览器绕开系统代理直接落回 utun，避免在 LocalProxyServer 里命中 .needsTunnel 返回 403。
            var bypass = ["localhost", "*.local", "*.ts.net"]
            for engine in engines where !engine.terminatesFlows {
                for zone in engine.magicDNSZones where !zone.isEmpty {
                    let item = zone.hasPrefix("*.") ? zone : "*.\(zone)"
                    if !bypass.contains(item) { bypass.append(item) }
                }
                if DialerRegistry.shared.dialer(for: engine.name) == nil {
                    for cidr in engine.routes where !cidr.isEmpty && !cidr.contains(":") {
                        if !bypass.contains(cidr) { bypass.append(cidr) }
                    }
                }
            }
            for raw in ((cfg["skipProxy"] as? [String]) ?? []) {
                let entry = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !entry.isEmpty else { continue }
                let item = entry.hasPrefix(".") ? "*\(entry)" : entry
                if !bypass.contains(item) { bypass.append(item) }
            }
            proxy.exceptionList = bypass
        } else {
            // 不能只传 nil：系统会保留上一次已经生效的代理设置。
            // 必须显式下发一个「HTTP/HTTPS 都关闭」的对象。
            proxy.httpEnabled = false
            proxy.httpsEnabled = false
        }
        settings.proxySettings = proxy
    }

    /// 网络设置指纹：在 DNS/路由/地址之外，把接管模式也算进去，
    /// 否则切换模式不会触发一次重下发。
    ///
    /// 必须用**模式本身**而不是「是否下发系统代理」：`standard` 与 `full`
    /// 都不下发系统代理，但路由完全不同，只比对布尔会把两者当成没变化。
    func networkFingerprint(_ d: PacketDispatcher, cfg: [String: Any]) -> String {
        let takeover = Self.takeoverMode(cfg)
        let neProxy = Self.appliesNESystemProxy(cfg)
        return d.settingsFingerprint() + "|route:\(takeover.installsDefaultRoute)|neProxy:\(neProxy)"
    }

    /// 重新计算并下发网络设置（用于 DNS 熔断后恢复系统 DNS）。
    ///
    /// 必须清掉 appliedFingerprint，否则 setTunnelNetworkSettings 的
    /// 跳过逻辑会认为「设置没变」而不执行。
    func reapplySettings() {
        guard let d = dispatcher else { return }
        appliedFingerprint = nil
        let cfg = SharedStore.readConfig() ?? [:]
        let settings = d.buildSettings(takeover: Self.takeoverMode(cfg))
        applyRuntimeProxy(to: settings, cfg: cfg)
        let fingerprint = networkFingerprint(d, cfg: cfg)
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                Diag.log(.error, "merged", "重下发失败: \(error.localizedDescription)")
                return
            }
            self.appliedFingerprint = fingerprint
            self.runtimeProxyApplied = Self.appliesNESystemProxy(cfg)
            self.networkGeneration += 1
            Diag.log(.notify, "merged", "重下发完成，DNS 已恢复系统设置")
        }
    }

    /// 把运行状态写进共享文件，UI 只读这个来渲染界面。
    /// 网络路径变化（Wi-Fi/有线/多网卡）后重新解析外联目标并重下发排除路由。
    func startPathMonitor() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        nonisolated(unsafe) weak var weakSelf = self
        monitor.pathUpdateHandler = { path in
            guard let self = weakSelf else { return }
            guard self.lifecycleLock.withLock({ !self.isStopped }) else { return }
            // 只把**物理接口**算进路径 key。NWPathMonitor 也会看到本 NE
            // 自己创建的 utun；把 utun 算进去会让路径在“网络设置已下发”
            // 后立刻变化，触发 refreshExcludesForPath -> reapplySettings
            // -> 路径再变的自激循环，表现为 WG 反复“断线”、请求变慢。
            // availableInterfaces 已按系统路由偏好排序，过滤后不能再按字母重排。
            let physical = path.availableInterfaces.filter {
                $0.type == .wifi || $0.type == .wiredEthernet || $0.type == .cellular
            }.map(\.name)
            let previousKey = self.lastPathKey
            let key: String
            if path.status == .satisfied {
                guard let sample = Self.physicalInterfaceSignature(for: physical) else {
                    return
                }
                key = "up:" + sample.signature
                if !physical.isEmpty && !sample.primaryHasAddress {
                    // 切网瞬间 DHCP 可能尚未落定，首选接口暂时只有链路本地地址：
                    // 1.5s 后再采样一次，补上真实 IP，避免把纯接口名当成稳定路径。
                    if key != previousKey {
                        self.schedulePathResample(for: physical)
                    }
                } else {
                    self.cancelPathResample()
                }
            } else {
                // 路径已断开：取消尚未触发的刷新，与原先仅对 satisfied 路径刷新的语义一致。
                self.cancelPathResample()
                self.cancelPathRefresh()
                key = "down"
            }
            guard key != previousKey else { return }
            let first = previousKey.isEmpty
            self.lastPathKey = key
            guard !first, path.status == .satisfied else { return }
            self.schedulePathRefresh()
        }
        monitor.start(queue: pathMonitorQueue)
        pathMonitor = monitor
    }

    /// 1.5s 后重采样首选物理接口的地址。与 pathUpdateHandler 同在 pathMonitorQueue 上，
    /// lastPathKey 与 WorkItem 只在该队列读写，无需额外加锁。
    private func resamplePath(for names: [String]) {
        guard lifecycleLock.withLock({ !isStopped }) else { return }
        guard lastPathKey.hasPrefix("up:") else { return }
        guard let sample = Self.physicalInterfaceSignature(for: names) else { return }
        let key = "up:" + sample.signature
        guard key != lastPathKey else { return }
        lastPathKey = key
        // 2s 稳定窗口内已经排队的刷新继续按原定时间执行（补上 DHCP 地址即可，
        // 不再顺延窗口）；只有首次基线等没有待执行刷新时才补排一次。
        if pathRefreshWorkItem == nil {
            schedulePathRefresh()
        }
    }

    private func schedulePathResample(for names: [String]) {
        pathResampleWorkItem?.cancel()
        nonisolated(unsafe) weak var weakSelf = self
        let work = DispatchWorkItem {
            guard let self = weakSelf else { return }
            self.pathResampleWorkItem = nil
            self.resamplePath(for: names)
        }
        pathResampleWorkItem = work
        pathMonitorQueue.asyncAfter(deadline: .now() + 1.5, execute: work)
    }

    private func cancelPathResample() {
        pathResampleWorkItem?.cancel()
        pathResampleWorkItem = nil
    }

    private func cancelPathRefresh() {
        pathRefreshWorkItem?.cancel()
        pathRefreshWorkItem = nil
    }

    /// 整个 refreshExcludesForPath 纳入 2s 稳定窗口：路径在窗口内反复变化只下发一次，
    /// 与 resetNetworkState 的 2s 去抖保持同一窗口；执行时其内部仍会自行去重。
    private func schedulePathRefresh() {
        pathRefreshWorkItem?.cancel()
        nonisolated(unsafe) weak var weakSelf = self
        let work = DispatchWorkItem {
            guard let self = weakSelf else { return }
            self.pathRefreshWorkItem = nil
            DispatchQueue.main.async {
                weakSelf?.refreshExcludesForPath()
            }
        }
        pathRefreshWorkItem = work
        pathMonitorQueue.asyncAfter(deadline: .now() + 2.0, execute: work)
    }

    /// 构造物理网卡路径签名（接口名 + 首选接口的非链路本地 IP），用于检测同接口
    /// （如 `en0`）切换 Wi-Fi / 热点但未经过 `.unsatisfied` 时的 IP 变化。
    ///
    /// `path.availableInterfaces` 已按系统路由偏好排序：只给第一个物理接口附带 IP，
    /// 其余接口只保留名称，避免次级网卡拿地址时误触发全量复位。
    /// 仅纳入调用方传入的物理接口（不含 `utun`），避免 `reapplySettings()` 自激；
    /// 优先使用非链路本地 IPv4 地址，仅在无 IPv4 时回退到 IPv6 的 /64 网络前缀，
    /// 避免双栈下 macOS 临时 IPv6 隐私地址轮换触发无谓复位。
    ///
    /// 返回 nil 表示本次 `getifaddrs` 采样失败，调用方必须跳过本次更新。
    private static func physicalInterfaceSignature(for names: [String])
        -> (signature: String, primaryHasAddress: Bool)? {
        guard !names.isEmpty else { return ("", false) }
        let primary = names[0]
        let wanted: Set<String> = [primary]
        var ipv4ByName: [String: Set<String>] = [:]
        var ipv6ByName: [String: Set<String>] = [:]

        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0 else {
            Diag.log(.warning, "merged", "路径采样失败：getifaddrs errno=\(errno)，跳过本次路径更新")
            return nil
        }
        guard let first = ifaddr else {
            Diag.log(.warning, "merged", "路径采样失败：getifaddrs 未返回接口，跳过本次路径更新")
            return nil
        }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let ifa = cur.pointee
            let name = String(cString: ifa.ifa_name)
            let flags = Int32(ifa.ifa_flags)
            if wanted.contains(name),
               (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING),
               (flags & IFF_LOOPBACK) == 0,
               let sa = ifa.ifa_addr {
                let family = Int32(sa.pointee.sa_family)
                if family == AF_INET || family == AF_INET6 {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    let hostLen = socklen_t(sa.pointee.sa_len)
                    if getnameinfo(sa, hostLen, &host, socklen_t(host.count),
                                   nil, 0, NI_NUMERICHOST) == 0,
                       let raw = host.withUnsafeBufferPointer({ buffer in
                           buffer.baseAddress.map { String(cString: $0) }
                       }) {
                        if family == AF_INET {
                            if !raw.hasPrefix("169.254.") {
                                ipv4ByName[name, default: []].insert(raw)
                            }
                        } else {
                            let addr = raw.split(separator: "%", maxSplits: 1).first.map(String.init) ?? raw
                            if !DirectEgress.isLinkLocal(addr),
                               let prefix = ipv6NetworkPrefix64(addr) {
                                ipv6ByName[name, default: []].insert(prefix)
                            }
                        }
                    }
                }
            }
            ptr = ifa.ifa_next
        }

        var primaryHasAddress = false
        let parts = names.map { name -> String in
            guard name == primary else { return name }
            let v4 = ipv4ByName[name]?.sorted() ?? []
            if !v4.isEmpty {
                primaryHasAddress = true
                return "\(name)=\(v4.joined(separator: "+"))"
            }
            let v6 = ipv6ByName[name]?.sorted() ?? []
            if !v6.isEmpty {
                primaryHasAddress = true
                return "\(name)=\(v6.joined(separator: "+"))"
            }
            return name
        }
        return (parts.joined(separator: ","), primaryHasAddress)
    }

    /// IPv6 地址的 /64 网络前缀（前 8 字节，后 8 字节清零）；解析失败返回 nil。
    private static func ipv6NetworkPrefix64(_ address: String) -> String? {
        var addr = in6_addr()
        guard address.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        var bytes = withUnsafeBytes(of: &addr) { Array($0) }
        guard bytes.count == 16 else { return nil }
        for index in 8..<16 { bytes[index] = 0 }
        var host = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let converted = bytes.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            return inet_ntop(AF_INET6, base, &host, socklen_t(INET6_ADDRSTRLEN)) != nil
        }
        guard converted else { return nil }
        return host.withUnsafeBufferPointer { buffer in
            buffer.baseAddress.map { String(cString: $0) }
        }
    }

    /// 仅在 `schedulePathRefresh` 的 2s 稳定窗口到期后调用；不要在路径回调里直接执行，
    /// 否则瞬态路径抖动会反复 reapplySettings()。
    func refreshExcludesForPath() {
        guard lifecycleLock.withLock({ !isStopped }) else { return }
        guard let d = dispatcher, !engines.isEmpty else { return }
        EndpointResolver.invalidateCache()
        let cfg = SharedStore.readConfig() ?? [:]
        var excludes = Self.resolveExcludes(for: engines)
        let skip = (cfg["skipProxy"] as? [String]) ?? []
        let direct = (cfg["directRoutes"] as? [String]) ?? []
        for cidr in skip + direct where !excludes.contains(cidr) {
            excludes.append(cidr)
        }
        d.setExtraExcludes(excludes)
        resetNetworkState(reason: "path-change", triggerProbe: true)
        Diag.log(.notify, "merged", "网络路径变化，重新解析外联排除")
        EventLog.record(category: "network", severity: "notify", title: "网络路径变化", detail: "重新解析外联排除")
        reapplySettings()
    }

    /// 周期写入由 `diagTimer` 每 15 秒触发一次。state.json 只服务诊断面板，
    /// 概览页的速率/连接数走 live-metrics 内存 IPC，不依赖这里的写盘节奏。
    /// 周期性能摘要：仅在 verbose 级别写入日志（常态指标由 `state.json` 承载，不再每 10s 刷屏日志）。
    func logPerfSummary() {
        guard Diag.isLogging(.verbose), let d = dispatcher else { return }
        let p = PerfMetrics.snapshot()
        let m = d.metrics()
        let e = streamEngine?.metrics() ?? [:]
        func intValue(_ key: String, _ dict: [String: Any]) -> Int {
            (dict[key] as? NSNumber)?.intValue ?? 0
        }
        func doubleValue(_ key: String, _ dict: [String: Any]) -> Double {
            (dict[key] as? NSNumber)?.doubleValue ?? 0
        }
        let merge = doubleValue("writeMergeRatio", m)
        Diag.log(.verbose, "perf", "pumpBatches=\(intValue("pumpBatches", p))"
            + " pumpAvgUs=\(String(format: "%.1f", doubleValue("pumpBatchAvgUs", p)))"
            + " processReq=\(intValue("processRequests", p))"
            + " processHit=\(intValue("processCacheHits", p))"
            + " processParked=\(intValue("processParked", p))"
            + " processTimeout=\(intValue("processParkTimeouts", p))"
            + " groupHit=\(intValue("groupCacheHits", p))"
            + " groupMiss=\(intValue("groupCacheMisses", p))"
            + " pinnedHit=\(intValue("pinnedCacheHits", p))"
            + " pinnedMiss=\(intValue("pinnedCacheMisses", p))"
            + " tcp=\(intValue("activeTcpConnections", e))"
            + " udpFlows=\(intValue("activeUDPFlows", e))"
            + " udpPktsUp=\(intValue("udpPacketsUp", e))"
            + " udpPktsDown=\(intValue("udpPacketsDown", e))"
            + " writeCalls=\(intValue("writeCalls", m))"
            + " writePkts=\(intValue("outboundPackets", m))"
            + " writeMerge=\(String(format: "%.2f", merge))"
            + " writeLocks=\(intValue("writeLockAcquisitions", m))"
            + " reqLogLocks=\(intValue("requestLogLockAcquisitions", m))"
            + " reqLogFlows=\(intValue("requestLogFlows", m))")
    }

    func publishState() {
        var enginesInfo: [[String: Any]] = []
        for e in engines {
            enginesInfo.append([
                "name": e.name,
                "kind": engineKinds[e.name] ?? "unknown",
                "routes": e.routes.count,
            ])
        }
        networkResetLock.lock()
        let resetInfo: [String: Any] = [
            "count": networkResetCount,
            "lastReason": lastNetworkResetReason,
            "lastAt": lastNetworkResetAt,
        ]
        networkResetLock.unlock()
        let traffic = currentTrafficBytes()
        let memoryBytes = Self.residentMemoryBytes()
        let now = Date().timeIntervalSince1970
        if lastSmartSnapshotAt == 0 || (now - lastSmartSnapshotAt) >= 30 {
            cachedSmartSnapshot = LatencyStore.shared.smartSnapshot()
            lastSmartSnapshotAt = now
        }
        let payload: [String: Any] = [
            "running": true,
            "updatedAt": now,
            "engines": enginesInfo,
            // 资源表由 NE 拉取，主 App 只读这里展示，不再自己发请求
            "resourceCount": PolicyRefresher.shared.ruleCount,
            "resourceRoutes": PolicyRefresher.shared.routeCount,
            "mitm": Self.mitmState(mitmRuntime),
            // 数据面指标：连接/fake-IP/NAT/上游状态，供诊断页和日志对账。
            "metrics": dispatcher?.metrics() ?? [:],
            "dns": dispatcher?.dnsMetrics() ?? [:],
            "stream": streamEngine?.metrics() ?? [:],
            "traffic": [
                "up": traffic.up,
                "down": traffic.down,
            ],
            "memoryBytes": memoryBytes,
            "networkGeneration": networkGeneration,
            "networkReset": resetInfo,
            "proxyTakeoverApplied": runtimeProxyApplied,
            "providers": ProviderRefresher.shared.metrics(),
            "geoIP": GeoIPRefresher.shared.metrics(),
            "smart": cachedSmartSnapshot,
            "mode": lastRouteMode.rawValue,
            "globalProxy": lastGlobalProxy,
            "perf": PerfMetrics.snapshot(),
            "openFDs": Diag.openFDCount(),
            // Diag 周期采样的 FD / CLOSE_WAIT / 分协议链路健康快照；openFDs 保留给现有诊断面板。
            "resourceHealth": Diag.resourceHealthSnapshot() ?? [:],
            "protocolErrors": ProtocolErrorMetrics.snapshot(),
            "recentFailures": RequestLog.shared.recentFailuresSnapshot(limit: 40),
        ]
        SharedStore.writeState(payload)
    }

    static func residentMemoryBytes() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        guard kr == KERN_SUCCESS else { return 0 }
        return info.phys_footprint
    }

    /// 节点/策略组删除后，规则或组里可能还引用旧名字。RuleEngine 会丢弃
    /// 这些规则，但只在数据面临时打日志；这里在加载时汇总一次，便于发现
    /// “删了节点但配置没清干净”。
    static func warnMissingPolicyRefs(_ p: Profile) {
        let proxyNames = Set(p.proxies.map(\.name))
        let groupNames = Set(p.proxyGroups.map(\.name))
        let known = proxyNames.union(groupNames)
        guard !known.isEmpty else { return }
        var missingRules: [String: Int] = [:]
        for raw in p.rules {
            guard let r = ProfileRule.parse(raw) else { continue }
            let policy = r.policy
            if RejectPolicy.isBuiltinPolicy(policy) { continue }
            if !known.contains(policy) { missingRules[policy, default: 0] += 1 }
        }
        var missingGroupMembers: [String: Int] = [:]
        for g in p.proxyGroups {
            for member in g.proxies where !known.contains(member) {
                missingGroupMembers[member, default: 0] += 1
            }
        }
        if !missingRules.isEmpty {
            let summary = missingRules.map { "\($0.key)×\($0.value)" }.sorted().joined(separator: " ")
            Diag.log(.warning, "merged", "规则引用缺失策略: " + summary)
            EventLog.record(category: "config", severity: "warning", title: "规则引用缺失策略", detail: summary)
        }
        if !missingGroupMembers.isEmpty {
            let summary = missingGroupMembers.map { "\($0.key)×\($0.value)" }.sorted().joined(separator: " ")
            Diag.log(.warning, "merged", "策略组引用缺失节点: " + summary)
            EventLog.record(category: "config", severity: "warning", title: "策略组引用缺失节点", detail: summary)
        }
    }

    /// 订阅缓存被刷新后调用：清掉 profile 缓存并重建规则表。
    ///
    /// 订阅换节点会改变策略组成员，规则集内容变化会改变展开出的具体规则，
    /// 两者都要重算。走 `refreshRuleTable` 而不是重建隧道——重建会话的
    /// 代价远大于收益，而规则表本身支持热替换。
    static func notifyProvidersRefreshed() {
        profileCacheLock.lock()
        profileCache = nil
        profileCacheLock.unlock()
        NotificationCenter.default.post(name: .neProvidersRefreshed, object: nil)
    }

    /// 检查 UI 是否改过 config.json；变了就在运行中应用，不重建隧道。
    func consumeConfigIfChanged() {
        lifecycleLock.lock()
        let stopped = isStopped
        lifecycleLock.unlock()
        guard !stopped else { return }
        guard let url = SharedStore.configURL,
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let stamp = attrs[.modificationDate] as? Date else { return }
        if let last = lastConfigStamp, stamp <= last { return }
        lastConfigStamp = stamp
        guard let cfg = SharedStore.readConfig() else { return }
        guard let json = try? JSONSerialization.data(withJSONObject: cfg),
              let text = String(data: json, encoding: .utf8) else { return }
        Diag.log(.notify, "merged", "检测到 config.json 变更，热应用")
        applyConfiguration(text) { result in
            Diag.log(.notify, "merged", "热应用结果 \(result)")
        }
    }

    static func collectAutoGroupSpecs(profile: Profile,
                                      selections: [String: String] = [:]) -> [GroupProbeScheduler.GroupSpec] {
        let groupsByKey = Dictionary(
            profile.proxyGroups.map { ($0.name.lowercased(), $0) },
            uniquingKeysWith: { first, _ in first }
        )
        return profile.proxyGroups.compactMap { g in
            let t = g.type.lowercased()
            guard t == "url-test" || t == "fallback" || t == "smart" || t == "load-balance" else { return nil }
            let interval: TimeInterval = g.hasExplicitInterval ? TimeInterval(g.interval) : 0
            var visited: Set<String> = [g.name.lowercased()]
            var leaves: [String] = []
            var seen = Set<String>()
            expandProbeLeaves(members: g.proxies, groupsByKey: groupsByKey, selections: selections,
                              visited: &visited, out: &leaves, seen: &seen)
            return GroupProbeScheduler.GroupSpec(
                name: g.name,
                type: t,
                members: leaves,
                interval: interval,
                lazy: g.lazy
            )
        }
    }

    static func changedPolicyGroups(oldSelections: [String: String],
                                    newSelections: [String: String],
                                    profile: Profile) -> Set<String> {
        var changed = Set<String>()
        for key in Set(oldSelections.keys).union(newSelections.keys) {
            if oldSelections[key] != newSelections[key] {
                changed.insert(key)
            }
        }
        guard !changed.isEmpty else { return [] }
        // 传递闭包：若父组直接引用了已变更的子组，父组也一起纳入断开范围。
        var added = true
        while added {
            added = false
            for g in profile.proxyGroups where !changed.contains(g.name) {
                if g.proxies.contains(where: { changed.contains($0) }) {
                    changed.insert(g.name)
                    added = true
                }
            }
        }
        return changed
    }

}

/// rulesets 缓存目录的 vnode 事件监听。
///
/// 规则集缓存由 App 侧下载写入：原子写（临时文件 + rename）会让缓存目录收到
/// 目录项变更事件，但原地覆写只触发文件自己的 vnode 事件，所以目录与目录里的
/// `.txt` 缓存文件都要挂监听；事件合并 0.25 秒后通知一次。
///
/// 缓存目录可能被清理或整体替换：目录源收到 delete/rename 后立即重新打开
/// （`RuleSetLoader.cacheDirectory` 会重建目录）；重新打开失败时由 30 秒兜底
/// 轮询调用 `refresh()` 重试。`.idx` 与 `.meta.json` 只是缓存元数据，变化不改变
/// 规则表内容，不监听。
final class RuleSetCacheWatcher: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.alick.flame.rulesets.watch", qos: .utility)
    private let onChange: () -> Void
    private var stopped = false
    private var dirSource: DispatchSourceFileSystemObject?
    private var fileSources: [DispatchSourceFileSystemObject] = []
    private var debounceWork: DispatchWorkItem?
    private var unavailableLogged = false
    /// 每个 .txt 常驻一个 O_EVTONLY FD；规则集很多时限制数量，超过后依赖
    /// 目录事件与 30 秒兜底轮询，避免耗尽 NE 进程 FD。
    private static let maxFileSources = 64

    init(onChange: @escaping () -> Void) {
        self.onChange = onChange
    }

    func start() {
        queue.async { [weak self] in
            guard let self, !self.stopped else { return }
            self.attachLocked()
        }
    }

    /// 重新检查目录与文件：目录被删/替换后重建目录监听，补挂新增的缓存文件。
    func refresh() {
        queue.async { [weak self] in
            guard let self, !self.stopped else { return }
            self.attachLocked()
        }
    }

    func stop() {
        queue.async { [weak self] in
            guard let self else { return }
            self.stopped = true
            self.debounceWork?.cancel()
            self.debounceWork = nil
            self.dirSource?.cancel()
            self.dirSource = nil
            for source in self.fileSources { source.cancel() }
            self.fileSources = []
        }
    }

    private func attachLocked() {
        guard let dir = RuleSetLoader.cacheDirectory else {
            reportUnavailable("App Group 容器不可用")
            return
        }
        if dirSource == nil {
            let events: DispatchSource.FileSystemEvent = [.write, .delete, .rename, .revoke]
            if let source = makeSource(path: dir.path, events: events, handler: { [weak self] events in
                self?.directoryChangedLocked(events)
            }) {
                dirSource = source
                if unavailableLogged {
                    unavailableLogged = false
                    Diag.log(.info, "rule", "规则集目录监听已恢复 \(dir.path)")
                } else {
                    Diag.log(.info, "rule", "规则集目录监听已启动 \(dir.path)")
                }
            } else {
                reportUnavailable("打开目录失败 path=\(dir.path)")
                return
            }
        }
        rebuildFileSourcesLocked(dir: dir)
    }

    private func directoryChangedLocked(_ events: DispatchSource.FileSystemEvent) {
        if !events.isDisjoint(with: [.delete, .rename, .revoke]) {
            // 目录没了或换了 vnode：旧目录上的文件监听一并失效，立即重新打开
            // （cacheDirectory 会重建目录）；重建失败时由 30 秒兜底轮询重试。
            dirSource?.cancel()
            dirSource = nil
            for source in fileSources { source.cancel() }
            fileSources = []
            Diag.log(.verbose, "rule", "规则集缓存目录失效，重新建立监听")
            attachLocked()
        } else if let dir = RuleSetLoader.cacheDirectory {
            rebuildFileSourcesLocked(dir: dir)
        }
        scheduleChangeLocked()
    }

    private func rebuildFileSourcesLocked(dir: URL) {
        for source in fileSources { source.cancel() }
        fileSources = []
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return }
        let events: DispatchSource.FileSystemEvent = [.write, .extend, .delete, .rename, .revoke]
        for name in names.filter({ $0.hasSuffix(".txt") }).prefix(Self.maxFileSources) {
            let path = dir.appendingPathComponent(name).path
            guard let source = makeSource(path: path, events: events, handler: { [weak self] _ in
                self?.scheduleChangeLocked()
            }) else { continue }
            fileSources.append(source)
        }
    }

    private func scheduleChangeLocked() {
        debounceWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, !self.stopped else { return }
            self.debounceWork = nil
            self.onChange()
        }
        debounceWork = work
        queue.asyncAfter(deadline: .now() + 0.25, execute: work)
    }

    private func reportUnavailable(_ reason: String) {
        guard !unavailableLogged else { return }
        unavailableLogged = true
        Diag.log(.warning, "rule", "规则集目录监听不可用（30 秒兜底轮询继续生效）：\(reason)")
    }

    private func makeSource(path: String,
                            events: DispatchSource.FileSystemEvent,
                            handler: @escaping (DispatchSource.FileSystemEvent) -> Void)
        -> DispatchSourceFileSystemObject? {
        let fd = open(path, O_EVTONLY)
        guard fd >= 0 else { return nil }
        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd, eventMask: events, queue: queue)
        source.setEventHandler { [weak source] in
            guard let source else { return }
            handler(source.data)
        }
        source.setCancelHandler { close(fd) }
        source.resume()
        return source
    }
}
