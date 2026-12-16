import Foundation
import FlameShared
import NetworkExtension

/// `mitmHostPredicate` 的实例级存储。
///
/// Swift 扩展不能声明存储属性，而 `PacketDispatcher.swift`（谓词的既有
/// 存储属性都在那里）不在本次改动范围里，所以用独立锁保护的登记表按
/// 实例登记。与 `echStripPredicate` 同样的安装/清除口径：由
/// `installECHStrip` 在 MITM 运行时创建/热更新时一并下发。
private final class MITMHostPredicateStore: @unchecked Sendable {
    static let shared = MITMHostPredicateStore()

    private let lock = NSLock()
    private var predicates: [ObjectIdentifier: (String) -> Bool] = [:]

    func predicate(for id: ObjectIdentifier) -> ((String) -> Bool)? {
        lock.lock(); defer { lock.unlock() }
        return predicates[id]
    }

    func set(_ predicate: ((String) -> Bool)?, for id: ObjectIdentifier) {
        lock.lock(); defer { lock.unlock() }
        if let predicate {
            predicates[id] = predicate
        } else {
            predicates.removeValue(forKey: id)
        }
    }
}

extension PacketDispatcher {
    // MARK: - 搬运

    /// 每个包最多记一条采样日志（每 N 个包），避免热路径上频繁写盘。
    ///
    /// 原来 `engine?.name != "sdp"` 会让**所有 WG/TS 的包**逐条落盘：
    /// 每条都要新建 ISO8601 格式化器、开/关一次文件句柄，大流量下这块
    /// 开销比转发本身还高。诊断改用「首次若干条 + 千分之一采样」。
    /// DNS 接管开关。默认关闭。
    ///
    /// 打开后系统全部 DNS 查询都会经过本进程（matchDomains 含空字符串），
    /// 我们据此建立「域名 ↔ 假 IP」映射，域名规则才能生效。但这条链路
    /// 上任何一环出错（上游不可达、假 IP 还原失败、回程 NAT 缺失）都会
    /// 让整机解析失败。因此它不是默认行为，而是需要显式启用的能力。
    static let takeoverDNS = true

    static let logSampleFirst: UInt64 = 12
    static let logSampleEvery: UInt64 = 2000

    func shouldLogPacket(_ seq: UInt64) -> Bool {
        seq <= Self.logSampleFirst || seq % Self.logSampleEvery == 0
    }

    /// MITM 命中域判定（端口无关）。由 `installECHStrip` 随 ECH 剥离谓词
    /// 一并安装/清除；未安装时为 nil，泵的 L3 出口日志整体跳过。
    var mitmHostPredicate: ((String) -> Bool)? {
        get {
            MITMHostPredicateStore.shared.predicate(for: ObjectIdentifier(self))
        }
        set {
            MITMHostPredicateStore.shared.set(newValue, for: ObjectIdentifier(self))
        }
    }

    func setMITMHostPredicate(_ predicate: ((String) -> Bool)?) {
        mitmHostPredicate = predicate
    }

    func pump() {
        guard running else { return }
        flow.readPackets { [weak self] packets, _ in
            guard let self, self.running else { return }
            self.pumpQueue.async {
                guard self.running else { return }
                self.processBatch(packets)
                self.pump()
            }
        }
    }

    private func isProcessFlowParked(_ key: PendingProcessKey) -> Bool {
        pendingProcessBatches[key] != nil
    }

    /// 首包 PROCESS 查询未命中且 helper 可达时，挂起该 flow 的包并异步查询。
    /// 返回 false 表示不挂起，调用方按无进程信息继续分类。
    private func processLookupMiss(sourcePort: UInt16, proto: UInt8) -> Bool {
        guard HelperProcessLookup.usesAsyncLookup else { return false }
        guard sourcePort > 0 else { return false }
        guard HelperProcessLookup.helperAvailable else { return false }
        return HelperProcessLookup.cached(sourcePort: sourcePort, proto: proto) == nil
    }

    @discardableResult
    private func parkProcessFlow(_ key: PendingProcessKey, packet: Data, sourcePort: UInt16, proto: UInt8) -> Bool {
        guard running else { return false }
        guard pendingProcessBatches.count < Self.maxPendingProcessFlows else {
            pendingProcessDropped &+= 1
            return false
        }
        pendingProcessBatches[key] = [packet]
        pendingProcessBytes += packet.count
        let timer = DispatchWorkItem { [weak self] in
            guard let self else { return }
            // cancel() 无法撤销已经入队的 work item；batch 已被 lookup 回放时
            // 这里直接返回，避免把正常完成误计成超时。
            guard self.pendingProcessBatches[key] != nil else { return }
            PerfMetrics.bumpProcessParkTimeout()
            self.resumeProcessFlow(key)
        }
        pendingProcessTimers[key] = timer
        pumpQueue.asyncAfter(deadline: .now() + Self.pendingProcessTimeout, execute: timer)
        HelperProcessLookup.request(sourcePort: sourcePort, proto: proto) { [weak self] _ in
            guard let self else { return }
            self.pumpQueue.async { self.resumeProcessFlow(key) }
        }
        PerfMetrics.bumpProcessParked()
        return true
    }

    private func appendParkedProcessPacket(_ key: PendingProcessKey, packet: Data) {
        guard var batch = pendingProcessBatches[key] else { return }
        let batchBytes = batch.reduce(0) { $0 + $1.count }
        guard batch.count < Self.maxPendingProcessPacketsPerFlow,
              batchBytes + packet.count <= Self.maxPendingProcessBytesPerFlow,
              pendingProcessBytes + packet.count <= Self.maxPendingProcessBytes else {
            pendingProcessDropped &+= 1
            return
        }
        batch.append(packet)
        pendingProcessBatches[key] = batch
        pendingProcessBytes += packet.count
    }

    private func resumeProcessFlow(_ key: PendingProcessKey) {
        pendingProcessTimers.removeValue(forKey: key)?.cancel()
        guard running else { return }
        guard let batch = pendingProcessBatches.removeValue(forKey: key), !batch.isEmpty else { return }
        pendingProcessBytes -= batch.reduce(0) { $0 + $1.count }
        processBatch(batch, allowParkingProcessLookup: false, replay: true)
    }

    func clearPendingProcessFlows() {
        for timer in pendingProcessTimers.values { timer.cancel() }
        pendingProcessTimers.removeAll()
        pendingProcessBatches.removeAll()
        pendingProcessBytes = 0
    }

    private func processBatch(_ packets: [Data],
                              allowParkingProcessLookup: Bool = true,
                              replay: Bool = false) {
        let batchStartNs = DispatchTime.now().uptimeNanoseconds
        let batchNow = Date()
        var lastPinnedKey4: PinnedKey4?
        var lastPinnedOut4: Outbound?
        var lastPinnedRule4: String?
        var pinnedLookup = PerfMetrics.PinnedLookup()
        // 路由表与兜底引擎在两类回调之外只整体替换，这里单次加锁拍取整批快照。
        self.lock.lock()
        let table = self.table
        let table6 = self.table6
        let rules = self.ruleEngine
        let defaultOut = self.defaultOutbound
        let directEngine = self.directEngine
        let quicBlock = self.quicBlockPredicate
        let mitmHostPred = self.mitmHostPredicate
        let excludeSimple = self.excludeSimpleHostnames
        let hijackDNS = self.hijackDNSFilter
        let icmpForwarding = self.icmpForwardingEnabled
        self.lock.unlock()
        // 同引擎批量投递：一次 readPackets 回调里的包按引擎攒起来，
        // 回调结束前每个引擎投一次，把逐包跨语言调用摊薄。只有 L3 透传
        // 引擎支持（WG 的内存 TUN 一次 cgo 送多包）；流式引擎按连接处理，
        // 必须逐包，domain/policy/rule 也只在逐包路径上有意义。
        // 回程 NAT 的映射也攒到批次末尾一次加锁提交：原先每个包都要拿
        // flowSourceLock / 主锁。这里把「投递」也推迟到批次末尾（见下面
        // deliverTo 的 flush），所以提交发生在任何包交给引擎之前，
        // 不存在「先投递、后登记」的可见性空窗。
        var pendingFlowOps: [FlowOp] = []
        var pendingKernelSources: [(String, UInt32)] = []
        var lastKernelSrcEngine = ""
        var lastKernelSrcAddr: UInt32 = 0
        var pendingKernelSources6: [(String, IPv6Addr)] = []
        var lastKernelSrc6Engine = ""
        var lastKernelSrc6Addr = IPv6Addr(hi: 0, lo: 0)
        var batchEngines: [TunnelEngine] = []
        var batchPackets: [[Data]] = []
        var batchIndex: [ObjectIdentifier: Int] = [:]
        var batchL3Up: UInt64 = 0
        var batchNowNs: UInt64 = 0
        @inline(__always) func currentBatchNowNs() -> UInt64 {
            if batchNowNs == 0 { batchNowNs = DispatchTime.now().uptimeNanoseconds }
            return batchNowNs
        }
        func deliverTo(_ engine: TunnelEngine, _ packet: Data,
                       domain: String?, policy: String?,
                       rule: String?, realIP: String?) {
            if !engine.terminatesFlows {
                batchL3Up &+= UInt64(packet.count)
            }
            guard engine.supportsBatchedDeliver else {
                engine.deliver(packet, domain: domain, policy: policy,
                               rule: rule, realIP: realIP)
                return
            }
            let id = ObjectIdentifier(engine)
            if let idx = batchIndex[id] {
                batchPackets[idx].append(packet)
            } else {
                batchIndex[id] = batchEngines.count
                batchEngines.append(engine)
                batchPackets.append([packet])
            }
        }
        // 隧道源地址在批量内只解析一次 inet_pton：同一引擎的 IPv6 包共用一个值。
        var tunnelSource6Cache: [ObjectIdentifier: IPv6Addr] = [:]
        func tunnelSource6(for engine: TunnelEngine) -> IPv6Addr? {
            let id = ObjectIdentifier(engine)
            if let cached = tunnelSource6Cache[id] { return cached }
            guard let addr = engine.tunnelSourceAddress6.flatMap(IPv6Addr.parseIP) else {
                return nil
            }
            tunnelSource6Cache[id] = addr
            return addr
        }
        func localAddr6(_ hdr: IPv6HeaderInfo) -> String? {
            hdr.srcPort.flatMap { sp in
                sp > 0 ? "\(IPv6Addr.string(hdr.src)):\(sp)" : nil
            }
        }
        // 序号在本地累加，整批只写回一次锁：
        // 原来每包一次 lock/unlock，小包高 PPS 时是很实在的开销。
        var seq = self.inboundSeq
        for packet in packets {
            // 回放已挂起 flow 的包时，入站 pcap/序号/计数在首次入队时已经记过，
            // 这里只补分类与投递，避免重复计流量和重复抓包。
            if !replay {
                self.pcapSink?.append(packet, outbound: false)
            }
            // ── IPv6 ───────────────────────────────────────────────
            // IPv6 不参与域名/假 IP（那套是 IPv4-only），但 IP-CIDR6 /
            // PROTOCOL 这类与地址族无关的规则照常匹配；分流顺序与
            // IPv4 的「规则 → 引擎路由 → FINAL」一致。
            if (packet.first ?? 0) >> 4 == 6 {
                guard let hdr6 = IPv6Prefix.parseHeader(packet) else { continue }
                if !replay { seq &+= 1 }
                // ICMPv6 转发开关归主锁保护，与路由表一起在批次开始快照，
                // 不再逐包加锁。
                if hdr6.nextHeader == 58 && !icmpForwarding { continue }
                let hit6 = self.fakeIPPool.lookup(fakeIPv6: hdr6.dst)
                let domain6 = hit6?.domain
                let realIP6String = hit6?.realIPs6.first
                let outbound6: Outbound?
                var wasPinned6 = false
                var matchedRuleSource6: String?
                var connKey6: PinnedKey6?
                if let sp = hdr6.srcPort, let dp = hdr6.dstPort {
                    connKey6 = PinnedKey6(src: hdr6.src, dst: hdr6.dst,
                                          srcPort: sp, dstPort: dp, proto: hdr6.nextHeader)
                }
                if let connKey6, self.isProcessFlowParked(.v6(connKey6)) {
                    self.appendParkedProcessPacket(.v6(connKey6), packet: packet)
                    continue
                }
                if let connKey6, let pinned = self.pinnedOutbound6(connKey6, now: batchNow, lookup: &pinnedLookup) {
                    outbound6 = pinned.outbound
                    matchedRuleSource6 = pinned.rule
                    wasPinned6 = true
                } else {
                    // IPv6 走用户规则：若命中假 IPv6（fdfe:dcba:9876::/64），反查出的 domain
                    // 填进 MatchContext，使 DOMAIN / DOMAIN-SUFFIX / RULE-SET 对 IPv6 生效。
                    if allowParkingProcessLookup,
                       rules?.needsProcess == true,
                       let connKey6,
                       let sp6 = hdr6.srcPort,
                       self.processLookupMiss(sourcePort: sp6, proto: hdr6.nextHeader),
                       self.parkProcessFlow(.v6(connKey6), packet: packet, sourcePort: sp6, proto: hdr6.nextHeader) {
                        continue
                    }
                    let proc6: HelperProcessLookup.ProcessInfo? = (rules?.needsProcess == true)
                        ? hdr6.srcPort.flatMap {
                            HelperProcessLookup.usesAsyncLookup
                                ? HelperProcessLookup.cached(sourcePort: $0, proto: hdr6.nextHeader)
                                : HelperProcessLookup.lookup(sourcePort: $0, proto: hdr6.nextHeader)
                        }
                        : nil
                    // [UInt8] 形态的源/目的地址只在未钉住的这次匹配上构造：
                    // 同一条连接后续的包都命中 pinned，不再转换。
                    let ctx6 = MatchContext(
                        destination: 0,
                        destination6: hdr6.dst.bytes,
                        port: hdr6.dstPort ?? 0,
                        domain: domain6,
                        ipProtocol: hdr6.nextHeader,
                        source6: hdr6.src.bytes,
                        inType: "TUN",
                        processName: proc6?.name,
                        processPath: proc6?.path
                    )
                    if let matched = rules?.matchedRule(for: ctx6), let engine = rules {
                        outbound6 = engine.outbound(for: matched, context: ctx6)
                        matchedRuleSource6 = matched.source
                    } else if let matched6 = table6?.match(hdr6.dst) {
                        outbound6 = matched6
                    } else if let finalSource = rules?.finalRuleSource,
                              let final = rules?.finalOutbound(for: ctx6) {
                        outbound6 = final
                        matchedRuleSource6 = finalSource
                    } else if let final = rules?.finalOutbound {
                        outbound6 = final
                    } else if let d = defaultOut {
                        outbound6 = d
                    } else {
                        outbound6 = .direct
                    }
                }
                if !wasPinned6, let connKey6, let outbound6 {
                    self.rememberFlow6(connKey6, outbound6, rule: matchedRuleSource6, now: batchNow)
                }
                if self.shouldLogPacket(seq) {
                    Diag.log("pump", "#\(seq) \(IPv6Addr.string(hdr6.src)) -> "
                        + "\(IPv6Addr.string(hdr6.dst)) \(packet.count)B -> "
                        + "\(outbound6?.displayName ?? "无出站,丢弃") 域名=\(domain6 ?? "-")")
                }
                guard let outbound6 else { continue }
                // QUIC 阻断：仅对命中 MITM 自动屏蔽名单的域名在此层拦截；
                // 常规代理域的 QUIC 交由 StreamProxyEngine 按 blockQUICMode 与节点 UDP 能力决定。
                if hdr6.nextHeader == 17,
                   let dp6 = hdr6.dstPort,
                   let host6 = domain6, let quicBlock, quicBlock(host6, dp6) {
                    Diag.log("quic", "阻断 MITM 命中域 QUICv6 \(host6):\(dp6)")
                    RequestLog.shared.noteBlocked(
                        host: host6, port: dp6,
                        policy: "QUIC-BLOCK", proto: "QUIC",
                        localAddress: localAddr6(hdr6),
                        remoteAddress: IPv6Addr.string(hdr6.dst),
                        country: TunnelRequestLog.countryCode(for: realIP6String))
                    if let reply = RejectResponder.response(for: packet) {
                        HelperProcessLookup.deferRejectReply(sourcePort: hdr6.srcPort, proto: 17) { [weak self] in
                            self?.writeToFlow(reply)
                        }
                    }
                    continue
                }
                switch outbound6 {
                case .reject(let requestedPolicy):
                    let host6 = domain6 ?? IPv6Addr.string(hdr6.dst)
                    let effectivePolicy: RejectPolicy
                    if wasPinned6 {
                        effectivePolicy = requestedPolicy
                    } else {
                        effectivePolicy = RejectAutoDropTracker.shared.effectiveMode(
                            for: requestedPolicy, host: host6)
                        if effectivePolicy != requestedPolicy, let connKey6 {
                            self.rememberFlow6(connKey6, .reject(effectivePolicy), rule: matchedRuleSource6, now: batchNow)
                        }
                    }
                    RequestLog.shared.noteRejected(
                        host: host6,
                        port: hdr6.dstPort ?? 0,
                        rule: matchedRuleSource6,
                        group: RuleEngine.groupName(fromRule: matchedRuleSource6),
                        policy: effectivePolicy.rawValue,
                        proto: hdr6.nextHeader == 17 ? "UDP" : "TCP",
                        localAddress: localAddr6(hdr6),
                        remoteAddress: IPv6Addr.string(hdr6.dst),
                        country: TunnelRequestLog.countryCode(for: realIP6String))
                    // REJECT-DROP（或高频自动升级）静默丢弃；其余待 Helper 扫出源进程（上限 60ms）后回 RST / ICMP。
                    if effectivePolicy != .drop,
                       let reply = RejectResponder.response(for: packet) {
                        HelperProcessLookup.deferRejectReply(sourcePort: hdr6.srcPort, proto: hdr6.nextHeader) { [weak self] in
                            self?.writeToFlow(reply)
                        }
                    }
                case .direct:
                    // 与 IPv4 同理：写回 flow 不是出口。IPv6 直连交给
                    // 共享流式引擎终结后再从物理网卡拨号（DirectEgress）。
                    guard let directEngine else {
                        Diag.log("direct", "无直连出口，丢弃 #\(seq) -> "
                                 + IPv6Addr.string(hdr6.dst))
                        continue
                    }
                    directEngine.deliver(packet, domain: domain6,
                                         policy: StreamProxyEngine.directPolicy,
                                         rule: matchedRuleSource6,
                                         realIP: realIP6String)
                case .tunnel(let engine), .stream(let engine, _):
                    // L3 透传出口不终结连接，命中 MITM 名单的域名经这里
                    // 转发等于不解密——显式记一条（采样见 shouldLogPacket）。
                    if !engine.terminatesFlows, let domain6,
                       let mitmHostPred, mitmHostPred(domain6),
                       self.shouldLogPacket(seq) {
                        Diag.log("mitm", "MITM 命中域 \(domain6) 经 L3 隧道出口 \(engine.name) 转发，该出口不解密")
                    }
                    let policyName = outbound6.policyName
                    if let tunnelAddr6 = tunnelSource6(for: engine) {
                        if engine.name != lastKernelSrc6Engine || hdr6.src != lastKernelSrc6Addr {
                            lastKernelSrc6Engine = engine.name
                            lastKernelSrc6Addr = hdr6.src
                            pendingKernelSources6.append((engine.name, hdr6.src))
                        }
                        if let fixed = SourceRewriter.rewriteIPv6(packet, sourceAddress: tunnelAddr6) {
                            deliverTo(engine, fixed, domain: domain6, policy: policyName,
                                      rule: matchedRuleSource6, realIP: realIP6String)
                        } else {
                            deliverTo(engine, packet, domain: domain6, policy: policyName,
                                      rule: matchedRuleSource6, realIP: realIP6String)
                        }
                    } else {
                        deliverTo(engine, packet, domain: domain6, policy: policyName,
                                  rule: matchedRuleSource6, realIP: realIP6String)
                    }
                }
                continue
            }
            guard let hdr = IPPrefix.parseHeader(packet) else { continue }
            if hdr.proto == 1 && !icmpForwarding {
                continue
            }
            let dst = hdr.dst
            if !replay { seq &+= 1 }

            // DNS 查询拦截。系统 DNS 指向 198.18.0.2，发往它的包会
            // 随 utun 进到这里。必须在规则之前处理：这些包不该被
            // 当成普通流量分给某个引擎（会绕一圈回到自己）。
            if self.interceptDNS(packet, dst: dst, hijackFilter: hijackDNS) { continue }

            // 出站解析顺序：用户规则 → 引擎自带路由 → 默认出站。
            // 规则优先，这样「IP-CIDR,...,DIRECT」能盖过某条隧道
            // 自带的同名网段（例如 WG 声明了 10.0.0.0/24，用户仍可
            // 把其中一段改成直连）。
            let connKey: PinnedKey4?
            if let sp = hdr.srcPort, let dp = hdr.dstPort {
                connKey = PinnedKey4(src: hdr.src, dst: dst, srcPort: sp, dstPort: dp, proto: hdr.proto)
            } else {
                connKey = nil
            }
            if let connKey, self.isProcessFlowParked(.v4(connKey)) {
                self.appendParkedProcessPacket(.v4(connKey), packet: packet)
                continue
            }
            let outbound: Outbound?
            var wasPinned = false
            var matchedRuleSource: String?
            // 假 IP 反查必须在 pinned 分支之外做：连接钉住的是出站，
            // 但每个包仍然需要把假 IP 还原成真实 IP，否则流式引擎会
            // 收到 198.18.x.x，请求记录也显示假地址。
            // 使用网络序 UInt32 热路径反查：非 198.18.0.0/16 零分配零加锁。
            let hit = self.fakeIPPool.lookup(fakeIPv4: dst)
            var domain: String? = hit?.domain
            let realIPString = hit?.realIPs.first
            let realIP = hit?.firstRealU32
            if let connKey {
                if connKey == lastPinnedKey4, let cached = lastPinnedOut4 {
                    outbound = cached
                    matchedRuleSource = lastPinnedRule4
                    wasPinned = true
                } else if let pinned = self.pinnedOutbound4(connKey, now: batchNow, lookup: &pinnedLookup) {
                    outbound = pinned.outbound
                    matchedRuleSource = pinned.rule
                    wasPinned = true
                    lastPinnedKey4 = connKey
                    lastPinnedOut4 = pinned.outbound
                    lastPinnedRule4 = pinned.rule
                } else {
                    outbound = nil
                }
            } else {
                outbound = nil
            }
            let resolvedOutbound: Outbound?
            if let outbound {
                resolvedOutbound = outbound
            } else {
                if allowParkingProcessLookup,
                   rules?.needsProcess == true,
                   let connKey,
                   let sp = hdr.srcPort,
                   self.processLookupMiss(sourcePort: sp, proto: hdr.proto),
                   self.parkProcessFlow(.v4(connKey), packet: packet, sourcePort: sp, proto: hdr.proto) {
                    continue
                }
                let sniff: (proto: String?, host: String?)
                if hdr.isSYNOnly {
                    sniff = (nil, nil)
                } else if hit?.domain != nil, rules?.needsProtocol != true {
                    sniff = (nil, nil)
                } else {
                    sniff = self.protocolHint(packet: packet, header: hdr)
                }
                // 没有 fake-IP 的直连 IP 也尽量用 TLS SNI / HTTP Host 恢复域名，
                // 这样 DOMAIN 规则对“应用自带 DNS / 直接 IP”仍然生效。
                domain = hit?.domain ?? sniff.host
                if excludeSimple, let d = domain,
                   Profile.GeneralSettings.isSimpleHostname(d) {
                    resolvedOutbound = .direct
                } else {
                    let proc4: HelperProcessLookup.ProcessInfo? = (rules?.needsProcess == true)
                        ? hdr.srcPort.flatMap {
                            HelperProcessLookup.usesAsyncLookup
                                ? HelperProcessLookup.cached(sourcePort: $0, proto: hdr.proto)
                                : HelperProcessLookup.lookup(sourcePort: $0, proto: hdr.proto)
                        }
                        : nil
                    let ctx = MatchContext(
                        destination: dst,
                        port: hdr.dstPort,
                        domain: domain,
                        ipProtocol: hdr.proto,
                        source: hdr.src,
                        inType: "TUN",
                        sniffedProtocol: sniff.proto,
                        realIP: realIP,
                        processName: proc4?.name,
                        processPath: proc4?.path
                    )
                    let matched = rules?.matchedRule(for: ctx)
                    // 三层职责与 IPv6 分支、8d31a0d 的约定一致：
                    //   ① 用户规则；② 引擎自带路由；③ FINAL；④ 直连。
                    // FINAL 不能抢占引擎路由，否则 WG 的 allowedIPs 会被
                    // FINAL→DIRECT 抢走并写回 flow 形成回环。
                    if let matched, let engine = rules {
                        resolvedOutbound = engine.outbound(for: matched, context: ctx)
                        matchedRuleSource = matched.source
                    } else if let tableOutbound = table?.match(dst) {
                        // 直接取表项出站：四层模式的表项是 .stream(策略名)，
                        // 经 .engine 再包成 .tunnel 会丢策略名并误走假 IP 还原。
                        resolvedOutbound = tableOutbound
                    } else if let finalSource = rules?.finalRuleSource,
                              let final = rules?.finalOutbound(for: ctx) {
                        resolvedOutbound = final
                        matchedRuleSource = finalSource
                    } else if let final = rules?.finalOutbound {
                        resolvedOutbound = final
                    } else if let d = defaultOut {
                        resolvedOutbound = d
                    } else {
                        if !self.warnedMissingFinal {
                            self.warnedMissingFinal = true
                            Diag.log("rule", "警告：规则中没有 FINAL，未命中的流量一律直连。"
                                    + "请在「规则」页设置「其余流量」的出栈策略。")
                        }
                        resolvedOutbound = .direct
                    }
                }
            }
            if !wasPinned, let connKey, let resolvedOutbound {
                self.rememberFlow4(connKey, resolvedOutbound, rule: matchedRuleSource, now: batchNow)
                lastPinnedKey4 = connKey
                lastPinnedOut4 = resolvedOutbound
                lastPinnedRule4 = matchedRuleSource
            }

            if self.shouldLogPacket(seq) {
                Diag.log("pump", "#\(seq) \(IPPrefix.string(hdr.src)) -> \(IPPrefix.string(dst)) \(packet.count)B -> \(resolvedOutbound?.displayName ?? "无出站,丢弃") 域名=\(hit?.domain ?? "-")")
            }

            guard let outbound = resolvedOutbound else { continue }

            // QUIC 阻断：命中 MITM 自动屏蔽名单的域名在此层拦截（含 DIRECT），
            // 迫使客户端回退 HTTP/2 或 HTTP/1.1 以被 MITM 解密；
            // 常规代理域的 QUIC 交由 StreamProxyEngine 按 blockQUICMode 与节点 UDP 能力决定。
            // 必须在 L3 隧道假 IP 改写与 noteFakeNAT 之前执行：保留假 IP 构造 ICMP，
            // 避免向客户端回出真实 IP 且不写入无用的 NAT 映射。
            if hdr.proto == 17, let dp = hdr.dstPort,
               let host = domain, let quicBlock, quicBlock(host, dp) {
                if let ruleSource = matchedRuleSource {
                    self.noteRuleConnection(
                        header: hdr,
                        dst: dst,
                        rule: ruleSource)
                }
                Diag.log("quic", "阻断 MITM 命中域 QUIC \(host):\(dp)")
                RequestLog.shared.noteBlocked(
                    host: host, port: dp, policy: "QUIC-BLOCK", proto: "QUIC",
                    localAddress: hdr.srcPort.map { "\(IPPrefix.string(hdr.src)):\($0)" },
                    remoteAddress: IPPrefix.string(dst),
                    country: TunnelRequestLog.countryCode(for: realIPString))
                if let reply = RejectResponder.response(for: packet) {
                    HelperProcessLookup.deferRejectReply(sourcePort: hdr.srcPort, proto: 17) { [weak self] in
                        self?.writeToFlow(reply)
                    }
                }
                continue
            }

            // 假 IP 的还原只属于三层隧道：它们要拿真实目的地址去选路。
            // 流式/DIRECT 出口**故意保留假 IP**，让 hev 的 SOCKS 交接能
            // 按假地址 1:1 反查域名和真实 IP；回程由 hev 直接以假 IP
            // 作为源地址，不再需要 realIP→fakeIP 的反向表。
            // REJECT 也用原包（假地址）构造 RST/ICMP，客户端才认。
            var outgoing = packet
            var outgoingDst = dst
            if case .tunnel = outbound, let hit {
                let restored: Data?
                let targetRealU32: UInt32?
                if let firstRealU32 = hit.firstRealU32 {
                    restored = SourceRewriter.rewrite(packet, destinationAddress: firstRealU32)
                    targetRealU32 = firstRealU32
                } else if let firstReal = hit.realIPs.first {
                    restored = SourceRewriter.rewrite(packet, destination: firstReal)
                    targetRealU32 = IPPrefix.parseIP(firstReal)
                } else {
                    restored = nil
                    targetRealU32 = nil
                }
                guard let restored else {
                    // DNS 响应还没解析完（或该域名上游无 A 记录）就来
                    // 了连接：没有真实地址可用。丢弃比死循环好。
                    Diag.log("fake", "假IP \(IPPrefix.string(dst)) 无真实地址，丢弃（域名=\(hit.domain)）")
                    continue
                }
                outgoing = restored
                if let u = targetRealU32 { outgoingDst = u }
                let nowNs = currentBatchNowNs()
                // 记住「真实IP → 假IP」，回程把源地址改回去。
                guard self.noteFakeNAT(realIPs: hit.realIPs, fakeIP: dst,
                                       firstRealU32: targetRealU32, nowNs: nowNs) else {
                    // 表满且无法腾出空间：拒绝新连接，不破坏已有连接的回程映射。
                    continue
                }
                // 同一真实 IP 可能被多个域名共享，单靠 realIP→fakeIP
                // 的首次映射不足以区分连接。这里按「客户端 + 真实服务端」
                // 登记回程键：回程包（源为真实 IP）能算出同一个键。
                if let sp = hdr.srcPort, let dp = hdr.dstPort {
                    let fk = FakeFlowKey(
                        clientIP: hdr.src,
                        serverIP: outgoingDst,
                        clientPort: sp,
                        serverPort: dp,
                        proto: hdr.proto
                    )
                    self.noteFakeFlow(fk, fakeIP: dst, nowNs: nowNs)
                }
            }

            // 记规则命中：L3 用还原后的真实地址；流式/DIRECT 保留假地址
            // （域名/真实 IP 由引擎的 hint 携带，不依赖这个 key）。
            if let ruleSource = matchedRuleSource {
                self.noteRuleConnection(
                    header: hdr,
                    dst: outgoingDst,
                    rule: ruleSource)
            }

            // DIRECT / REJECT 不走引擎：它们直接决定这个包的归宿。
            switch outbound {
            case .reject(let requestedPolicy):
                let rejectHost = domain ?? IPPrefix.string(outgoingDst)
                let effectivePolicy: RejectPolicy
                if wasPinned {
                    effectivePolicy = requestedPolicy
                } else {
                    effectivePolicy = RejectAutoDropTracker.shared.effectiveMode(
                        for: requestedPolicy, host: rejectHost)
                    if effectivePolicy != requestedPolicy, let connKey {
                        self.rememberFlow4(connKey, .reject(effectivePolicy), rule: matchedRuleSource, now: batchNow)
                        lastPinnedKey4 = connKey
                        lastPinnedOut4 = .reject(effectivePolicy)
                        lastPinnedRule4 = matchedRuleSource
                    }
                }
                RequestLog.shared.noteRejected(
                    host: rejectHost,
                    port: hdr.dstPort ?? 0,
                    rule: matchedRuleSource,
                    group: RuleEngine.groupName(fromRule: matchedRuleSource),
                    policy: effectivePolicy.rawValue,
                    proto: protocolHint(packet: outgoing, header: hdr).proto ?? "TCP",
                    localAddress: "\(IPPrefix.string(hdr.src)):\(hdr.srcPort ?? 0)",
                    remoteAddress: "\(IPPrefix.string(outgoingDst)):\(hdr.dstPort ?? 0)",
                    country: TunnelRequestLog.countryCode(for: realIPString))
                // REJECT-DROP（或高频自动升级）静默丢弃包，缓解客户端激进重试风暴；
                // 其余待 Helper 扫出源进程（上限 60ms）后回 RST / ICMP，避免客户端 socket 先被销毁。
                if effectivePolicy != .drop,
                   let reply = RejectResponder.response(for: outgoing) {
                    HelperProcessLookup.deferRejectReply(sourcePort: hdr.srcPort, proto: hdr.proto) { [weak self] in
                        self?.writeToFlow(reply)
                    }
                }
                continue
            case .direct:
                // DIRECT = 终结连接后从物理网卡拨号。
                //
                // 不能写回 flow：写回的是「隧道入站包」，内核不转发；
                // 而且目的地址在 includedRoutes 里，选路只会再回到 utun。
                // 交给引擎后，hev 会重建 TCP/UDP 流，DirectEgress 用
                // requiredInterface 绑物理网卡拨出去。
                guard let directEngine else {
                    Diag.log("direct", "无直连出口，丢弃 #\(seq) -> \(IPPrefix.string(dst))")
                    continue
                }
                directEngine.deliver(outgoing, domain: domain,
                                     policy: StreamProxyEngine.directPolicy,
                                     rule: matchedRuleSource,
                                     realIP: realIPString)
                continue
            case .tunnel(let engine), .stream(let engine, _):
                // L3 透传出口不终结连接，命中 MITM 名单的域名经这里
                // 转发等于不解密——显式记一条（采样见 shouldLogPacket）。
                if !engine.terminatesFlows, let domain,
                   let mitmHostPred, mitmHostPred(domain),
                   self.shouldLogPacket(seq) {
                    Diag.log("mitm", "MITM 命中域 \(domain) 经 L3 隧道出口 \(engine.name) 转发，该出口不解密")
                }
                // 三层隧道（WG）做双向地址转换，详见 SourceRewriter 的说明：
                //   OS → 引擎：源 198.19.0.1 → 10.0.0.3（对端才认）
                //   引擎 → OS：目的 10.0.0.3 → 198.19.0.1（内核才认，否则回 RST）
                // 终结型引擎（SDP/TS/流式代理）不改，它们在用户态重建连接，
                // 源地址不参与对端回包决策。
                //
                // policy 随包一起下发：流式代理引擎内部承载着很多上游配置，
                // 需要知道这一条连接该用哪个。
                let policyName = outbound.policyName
                let tunnelAddrText = engine.tunnelSourceAddress
                let tunnelAddrV4 = engine.tunnelSourceV4
                if tunnelAddrV4 != nil || tunnelAddrText != nil {
                    let kernelSrc = hdr.src
                    if engine.name != lastKernelSrcEngine || kernelSrc != lastKernelSrcAddr {
                        lastKernelSrcEngine = engine.name
                        lastKernelSrcAddr = kernelSrc
                        pendingKernelSources.append((engine.name, kernelSrc))
                    }
                    if let sp = hdr.srcPort, let dp = hdr.dstPort {
                        let key = FlowKey(engine: ObjectIdentifier(engine),
                                          proto: hdr.proto,
                                          localPort: sp,
                                          remoteIP: outgoingDst,
                                          remotePort: dp)
                        // 即使遇到 FIN 也不立即删除映射，避免远端回程尾包 / FIN-ACK 错路由到全局最后活跃源 IP；由 TTL/容量淘汰清理。
                        pendingFlowOps.append(.set(key, kernelSrc))
                    } else if hdr.proto == 1,
                              let icmpKey = SourceRewriter.MultiSourceNATTable.extractFlowKey(from: outgoing, outbound: true) {
                        let key = FlowKey(engine: ObjectIdentifier(engine),
                                          proto: 1,
                                          localPort: icmpKey.localPort,
                                          remoteIP: outgoingDst,
                                          remotePort: 0)
                        pendingFlowOps.append(.set(key, kernelSrc))
                    }
                    let rewritten: Data?
                    if let v4 = tunnelAddrV4 {
                        rewritten = SourceRewriter.rewrite(outgoing, sourceAddress: v4)
                    } else if let text = tunnelAddrText {
                        rewritten = SourceRewriter.rewrite(outgoing, source: text)
                    } else {
                        rewritten = nil
                    }
                    if let fixed = rewritten {
                        deliverTo(engine, fixed, domain: domain, policy: policyName,
                                  rule: matchedRuleSource, realIP: realIPString)
                    } else {
                        deliverTo(engine, outgoing, domain: domain, policy: policyName,
                                  rule: matchedRuleSource, realIP: realIPString)
                    }
                } else {
                    deliverTo(engine, outgoing, domain: domain, policy: policyName,
                              rule: matchedRuleSource, realIP: realIPString)
                }
                // 三层隧道没有连接对象，请求记录在这里按 TCP 四元组补。
                // 流式引擎（terminatesFlows）的 hev 桥自己写，不能重复记。
                if !engine.terminatesFlows, hdr.proto == 6,
                   let sp = hdr.srcPort, let dp = hdr.dstPort {
                    let key = FlowKey(engine: ObjectIdentifier(engine), proto: hdr.proto,
                                      localPort: sp, remoteIP: outgoingDst, remotePort: dp)
                    tunnelRequests.noteOutbound(
                        key, bytes: outgoing.count, end: hdr.isConnectionEnd,
                        now: currentBatchNowNs(),
                        meta: .init(host: domain ?? IPPrefix.string(outgoingDst),
                                    port: dp,
                                    rule: matchedRuleSource,
                                    group: RuleEngine.groupName(fromRule: matchedRuleSource),
                                    policy: engine.name,
                                    localAddress: "\(IPPrefix.string(hdr.src)):\(sp)",
                                    remoteAddress: "\(IPPrefix.string(outgoingDst)):\(dp)",
                                    proto: protocolHint(packet: outgoing, header: hdr).proto
                                        ?? "TCP",
                                    country: TunnelRequestLog.countryCode(for: realIPString)))
                }
            }
        }
        if !pendingKernelSources.isEmpty {
            self.lock.lock()
            for (name, src) in pendingKernelSources { kernelSources[name] = src }
            self.lock.unlock()
        }
        if !pendingKernelSources6.isEmpty {
            self.lock.lock()
            for (name, src) in pendingKernelSources6 { kernelSources6[name] = src }
            self.lock.unlock()
        }
        if !pendingFlowOps.isEmpty {
            let nowNs = currentBatchNowNs()
            flowSourceLock.lock()
            for op in pendingFlowOps {
                switch op {
                case .set(let key, let src): flowKernelSources[key] = (src, nowNs)
                case .remove(let key): flowKernelSources.removeValue(forKey: key)
                }
            }
            if flowKernelSources.count > Self.flowKernelSourceLimit {
                flowKernelSources = flowKernelSources.filter { nowNs &- $0.value.lastSeenNs < Self.fakeFlowIdleNs }
                if flowKernelSources.count > Self.flowKernelSourceLimit {
                    let keep = flowKernelSources
                        .sorted { $0.value.lastSeenNs > $1.value.lastSeenNs }
                        .prefix(Self.flowKernelSourceLimit / 2)
                    flowKernelSources = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
                }
            }
            flowSourceLock.unlock()
        }
        for idx in batchEngines.indices where !batchPackets[idx].isEmpty {
            batchEngines[idx].deliverBatch(batchPackets[idx])
        }
        if batchL3Up > 0 {
            self.l3BytesUp.add(batchL3Up, ordering: .relaxed)
        }
        PerfMetrics.bumpPinnedCache(pinnedLookup)
        if !replay {
            self.lock.lock()
            if seq > self.inboundSeq { self.inboundSeq = seq }
            self.inboundCount &+= UInt64(packets.count)
            self.lock.unlock()
        }
        PerfMetrics.recordPumpBatch(DispatchTime.now().uptimeNanoseconds &- batchStartNs)
    }

    /// 把一个包原样写回 packetFlow。
    ///
    /// 只用于 REJECT 的回应（RST/ICMP）：那本来就是「从隧道回到应用」的包。
    /// DIRECT 不能走这里——写回的包内核不会转发（见 setDirectEngine）。
    // MARK: - 假 IP 回程 NAT

    /// 真实IP → 假IP 的反向映射。
    ///
    /// 去程把假 IP 换成真实 IP 才能连出去，回程就必须再换回来：
    /// 应用只认识它 DNS 拿到的那个假地址。表按真实 IP 索引，
    /// 因为回程包里只有真实 IP。
    ///
    /// **用独立锁**：这张表在热路径上（每个假 IP 包的去程与回程都要访问），
    /// 与主锁共用会让它与路由表、引擎列表的更新互相阻塞。
    struct FlowNAT {
        let fakeIP: UInt32
        var lastSeenNs: UInt64
    }

    static let fakeFlowIdleNs: UInt64 = 600_000_000_000

    /// 假 IP 回程连接五元组键（零 String 分配）。
    struct FakeFlowKey: Hashable {
        let clientIP: UInt32
        let serverIP: UInt32
        let clientPort: UInt16
        let serverPort: UInt16
        let proto: UInt8
    }

    /// 按连接记录内核为 L3 引擎选择的源地址。
    /// 只按引擎记一个槽时，WG 内网 10.0.0.3 与公网 198.19.0.1 并发会互相覆盖。
    /// L3 隧道回程 NAT 的流键。
    ///
    /// 原先每包拼 `"engine|proto|localPort|remoteIP|remotePort"` 再查表：
    /// 每包 2–3 个 String 分配 + 哈希。改成定长结构后零分配，哈希只算小整数。
    /// `engine` 用 `ObjectIdentifier`：引擎对象在隧道生命周期内稳定，且不必给
    /// 每个引擎类型加字段（TunnelEngine 有很多实现）——只用于区分引擎，
    /// 不参与生命周期管理。
    /// 批次内累积的 flow 映射操作（末尾一次加锁提交）。
    enum FlowOp {
        case set(FlowKey, UInt32)
        case remove(FlowKey)
    }

    struct FlowKey: Hashable {
        let engine: ObjectIdentifier
        let proto: UInt8
        let localPort: UInt16
        let remoteIP: UInt32
        let remotePort: UInt16
    }

    /// 表容量上限。CDN 一个域名常返回十几个真实 IP，几百个域名就能
    /// 顶到几千条；不设上限会一直增长到进程结束。
    static let fakeNATLimit = 8192
    static let flowKernelSourceLimit = 8192

    func noteFakeNAT(realIPs: [String], fakeIP: UInt32,
                     firstRealU32: UInt32? = nil,
                     nowNs: UInt64 = DispatchTime.now().uptimeNanoseconds) -> Bool {
        guard !realIPs.isEmpty else { return true }
        if realIPs.count == 1 {
            guard let real = firstRealU32 ?? IPPrefix.parseIP(realIPs[0]) else { return true }
            fakeNATLock.lock(); defer { fakeNATLock.unlock() }
            if var existing = fakeNAT[real] {
                if nowNs &- existing.lastSeenNs >= 1_000_000_000 {
                    existing.lastSeenNs = nowNs
                    fakeNAT[real] = existing
                }
                return true
            }
            if fakeNAT.count >= Self.fakeNATLimit {
                evictFakeNATLocked(nowNs: nowNs)
            }
            fakeNAT[real] = (fakeIP, nowNs)
            return true
        }
        var parsed: [UInt32] = []
        parsed.reserveCapacity(realIPs.count)
        for (idx, s) in realIPs.enumerated() {
            if idx == 0, let firstRealU32 {
                parsed.append(firstRealU32)
            } else if let u = IPPrefix.parseIP(s) {
                parsed.append(u)
            }
        }
        guard !parsed.isEmpty else { return true }
        fakeNATLock.lock(); defer { fakeNATLock.unlock() }
        var additions = 0
        for u in parsed where fakeNAT[u] == nil { additions += 1 }
        if additions > 0, fakeNAT.count + additions > Self.fakeNATLimit {
            evictFakeNATLocked(nowNs: nowNs)
        }
        for real in parsed {
            // 同一个真实 IP 被多个域名共享时保留**先建立**的映射：
            // 覆盖会让已有连接的回程源地址被改成另一个假 IP，直接 RST。
            if var existing = fakeNAT[real] {
                if nowNs &- existing.lastSeenNs >= 1_000_000_000 {
                    existing.lastSeenNs = nowNs
                    fakeNAT[real] = existing
                }
            } else if fakeNAT.count < Self.fakeNATLimit {
                fakeNAT[real] = (fakeIP, nowNs)
            }
        }
        return true
    }

    private func evictFakeNATLocked(nowNs: UInt64) {
        fakeNAT = fakeNAT.filter { nowNs &- $0.value.lastSeenNs < Self.fakeFlowIdleNs }
        if fakeNAT.count >= Self.fakeNATLimit {
            let keep = fakeNAT
                .sorted { $0.value.lastSeenNs > $1.value.lastSeenNs }
                .prefix(Self.fakeNATLimit / 2)
            fakeNAT = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
            if !warnedFakeNATFull {
                warnedFakeNATFull = true
                Diag.log("fake", "回程 NAT 表超限，已淘汰最旧的一半映射")
            }
        }
    }

    /// 连接五元组归一化：客户端 IP/端口 + 服务器 IP/端口 + 协议（零 String 分配）。
    /// 去程（app→fakeIP）和回程（realIP→app）都能算出同一个键，
    /// 用来解决多个域名共享真实 IP 时按 realIP 索引会互相覆盖的问题。
    func fakeFlowKey(_ packet: Data, outbound: Bool) -> FakeFlowKey? {
        guard let hdr = IPPrefix.parseHeader(packet),
              let srcPort = hdr.srcPort,
              let dstPort = hdr.dstPort else { return nil }
        return FakeFlowKey(
            clientIP: outbound ? hdr.dst : hdr.src,
            serverIP: outbound ? hdr.src : hdr.dst,
            clientPort: outbound ? dstPort : srcPort,
            serverPort: outbound ? srcPort : dstPort,
            proto: hdr.proto
        )
    }

    func noteFakeFlow(_ key: FakeFlowKey, fakeIP: UInt32, nowNs: UInt64 = DispatchTime.now().uptimeNanoseconds) {
        fakeNATLock.lock(); defer { fakeNATLock.unlock() }
        if var existing = fakeFlowNAT[key] {
            if existing.fakeIP == fakeIP {
                if nowNs &- existing.lastSeenNs >= 1_000_000_000 {
                    existing.lastSeenNs = nowNs
                    fakeFlowNAT[key] = existing
                }
                return
            }
            fakeFlowNAT[key] = FlowNAT(fakeIP: fakeIP, lastSeenNs: nowNs)
            return
        }
        if fakeFlowNAT.count >= Self.fakeNATLimit {
            fakeFlowNAT = fakeFlowNAT.filter { nowNs &- $0.value.lastSeenNs < Self.fakeFlowIdleNs }
            if fakeFlowNAT.count >= Self.fakeNATLimit {
                let keep = fakeFlowNAT
                    .sorted { $0.value.lastSeenNs > $1.value.lastSeenNs }
                    .prefix(Self.fakeNATLimit / 2)
                fakeFlowNAT = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
            }
        }
        fakeFlowNAT[key] = FlowNAT(fakeIP: fakeIP, lastSeenNs: nowNs)
    }

    /// 单锁回程假 IP 查询：空表立刻早退；命中时返回网络序 UInt32（零 String/Date 分配）。
    func lookupFakeReturnIP(_ packet: Data, src: UInt32, nowNs: UInt64 = DispatchTime.now().uptimeNanoseconds) -> UInt32? {
        fakeNATLock.lock(); defer { fakeNATLock.unlock() }
        if fakeNAT.isEmpty && fakeFlowNAT.isEmpty { return nil }
        if !fakeFlowNAT.isEmpty, let key = fakeFlowKey(packet, outbound: true),
           var entry = fakeFlowNAT[key] {
            if nowNs &- entry.lastSeenNs >= 1_000_000_000 {
                entry.lastSeenNs = nowNs
                fakeFlowNAT[key] = entry
            }
            return entry.fakeIP
        }
        guard var natEntry = fakeNAT[src] else { return nil }
        if nowNs &- natEntry.lastSeenNs >= 1_000_000_000 {
            natEntry.lastSeenNs = nowNs
            fakeNAT[src] = natEntry
        }
        return natEntry.fakeIP
    }

    /// 清理 10 分钟没有回程的 NAT 与 flow 映射。活跃连接每包按 1s 粒度刷新
    /// lastSeenNs，不会被误删。
    func sweepFakeFlows() {
        let nowNs = DispatchTime.now().uptimeNanoseconds
        fakeNATLock.lock()
        if !fakeNAT.isEmpty {
            let before = fakeNAT.count
            fakeNAT = fakeNAT.filter { nowNs &- $0.value.lastSeenNs < Self.fakeFlowIdleNs }
            let removed = before - fakeNAT.count
            if removed > 0 { Diag.log("fake", "realIP NAT 回收 \(removed) 条，剩 \(fakeNAT.count)") }
        }
        if !fakeFlowNAT.isEmpty {
            let before = fakeFlowNAT.count
            fakeFlowNAT = fakeFlowNAT.filter { nowNs &- $0.value.lastSeenNs < Self.fakeFlowIdleNs }
            let removed = before - fakeFlowNAT.count
            if removed > 0 { Diag.log("fake", "flow NAT 回收 \(removed) 条，剩 \(fakeFlowNAT.count)") }
        }
        fakeNATLock.unlock()
        flowSourceLock.lock()
        if !flowKernelSources.isEmpty {
            flowKernelSources = flowKernelSources.filter { nowNs &- $0.value.lastSeenNs < Self.fakeFlowIdleNs }
        }
        flowSourceLock.unlock()
    }

    func flowKey(packet: Data, engineID: ObjectIdentifier,
                         outbound: Bool) -> FlowKey? {
        guard let hdr = IPPrefix.parseHeader(packet) else { return nil }
        if let srcPort = hdr.srcPort, let dstPort = hdr.dstPort {
            return FlowKey(engine: engineID, proto: hdr.proto,
                           localPort: outbound ? srcPort : dstPort,
                           remoteIP: outbound ? hdr.dst : hdr.src,
                           remotePort: outbound ? dstPort : srcPort)
        }
        if hdr.proto == 1,
           let icmpKey = SourceRewriter.MultiSourceNATTable.extractFlowKey(from: packet, outbound: outbound) {
            return FlowKey(engine: engineID, proto: 1,
                           localPort: icmpKey.localPort,
                           remoteIP: icmpKey.remoteIP,
                           remotePort: 0)
        }
        return nil
    }

    func flowKernelSource(_ key: FlowKey) -> UInt32? {
        let nowNs = DispatchTime.now().uptimeNanoseconds
        flowSourceLock.lock(); defer { flowSourceLock.unlock() }
        guard let entry = flowKernelSources[key] else { return nil }
        // 活跃时间按 1 秒粒度刷新：回程包每包都走到这里，重新写字典会触发
        // COW 复制；空闲淘汰是 600 秒粒度，1 秒误差无影响。
        if nowNs &- entry.lastSeenNs >= 1_000_000_000 {
            flowKernelSources[key] = (entry.src, nowNs)
        }
        return entry.src
    }

    func writeToFlow(_ packet: Data) {
        pcapSink?.append(packet, outbound: true)
        let version = (packet.first ?? 0) >> 4
        let af: NSNumber = version == 6 ? 30 : 2
        let ok = flow.writePackets([packet], withProtocols: [af])
        if !ok {
            Diag.log("direct", "写回被拒 \(packet.count)B")
        }
    }

    // MARK: - 工具

    func cidrHost(_ cidr: String) -> String {
        cidr.split(separator: "/").first.map(String.init) ?? cidr
    }

    func cidrMask(_ cidr: String) -> String {
        let parts = cidr.split(separator: "/")
        let prefix = parts.count > 1 ? (Int(parts[1]) ?? 32) : 32
        let p = max(0, min(prefix, 32))
        let bits: UInt32 = p == 0 ? 0 : UInt32.max << (32 - p)
        return "\((bits >> 24) & 255).\((bits >> 16) & 255).\((bits >> 8) & 255).\(bits & 255)"
    }

    enum MergedError: LocalizedError {
        case noEngine
        var errorDescription: String? { "没有启用任何隧道功能" }
    }
}

private extension NSLock {
    func withLock<T>(_ body: () -> T) -> T {
        lock(); defer { unlock() }
        return body()
    }
}

/// 三层隧道（WG / TS / OpenVPN 等透传型引擎）的连接级请求记录。
///
/// `RequestLog` 的写入点原先只在流式引擎的 hev 桥里。三层引擎只搬裸 IP 包，
/// 没有连接对象，于是「最近请求」里永远看不到这些流量。这里在分类器里按
/// IPv4 TCP 四元组补上：首包建记录，每包累加字节，FIN/RST 收尾。
///
/// 只记 TCP：UDP/ICMP 没有连接结束信号，记成已完成会误导，记成进行中又
/// 永远不会结束。字节数是 IP 包长（含协议头），量级足够判断有没有在传数据。
final class TunnelRequestLog: @unchecked Sendable {
    typealias Key = PacketDispatcher.FlowKey

    struct Meta {
        let host: String
        let port: UInt16
        let rule: String?
        let group: String?
        let policy: String?
        let localAddress: String?
        let remoteAddress: String?
        let proto: String?
        let country: String?
    }

    private struct Flow {
        let id: UUID
        var bytesIn: UInt64
        var bytesOut: UInt64
        var packets: UInt64
        var lastSeenNs: UInt64
        var lastTrafficUpdateNs: UInt64
        var ended: Bool
    }

    /// 没有 FIN/RST 的异常断连靠空闲超时收尾。与 RuleHitStore 一致。
    private static let idleTimeoutNs: UInt64 = 300_000_000_000
    /// 结束后保留一小段时间，避免「两端各发一个 FIN」时后到的包又新建一条记录。
    private static let endedGraceNs: UInt64 = 2_000_000_000
    private static let maxFlows = 4096
    /// 长连接每 N 个包或 100 ms 刷一次流量，热路径上少抢 RequestLog 的锁；
    /// 低频长连接靠时间阈值保证界面不会一直显示旧字节数。
    private static let trafficUpdateEvery: UInt64 = 32
    private static let trafficUpdateIntervalNs: UInt64 = 100_000_000

    private var flows: [Key: Flow] = [:]
    private let lock = NSLock()
    /// 统计用：热路径对表锁的获取次数，供 P2-4.5 锁竞争测量。
    private var lockAcquisitions: UInt64 = 0

    func noteOutbound(_ key: Key, bytes: Int, end: Bool, now: UInt64,
                      meta: @autoclosure () -> Meta) {
        lock.lock()
        lockAcquisitions &+= 1
        if var flow = flows[key] {
            if !flow.ended {
                flow.bytesOut &+= UInt64(bytes)
                flow.packets &+= 1
                flow.lastSeenNs = now
                if end {
                    finishLocked(&flow)
                } else {
                    maybePublishTrafficLocked(&flow, now: now)
                }
                flows[key] = flow
            }
            lock.unlock()
            return
        }
        lock.unlock()

        // `noteOutbound` 只在 pumpQueue 上调用，不存在并发创建同一 flow 的
        // 第二个线程；meta() 的字符串格式化与 RequestLog.begin 放到锁外，
        // 避免在这张表的锁内再取 RequestLog 锁。
        let m = meta()
        let id = RequestLog.shared.begin(host: m.host, port: m.port, rule: m.rule,
                                         group: m.group, policy: m.policy, kind: "tunnel",
                                         proto: m.proto,
                                         localAddress: m.localAddress,
                                         remoteAddress: m.remoteAddress,
                                         country: m.country)

        lock.lock()
        var flow = Flow(id: id, bytesIn: 0, bytesOut: UInt64(bytes), packets: 1,
                        lastSeenNs: now, lastTrafficUpdateNs: now, ended: false)
        if end { finishLocked(&flow) }
        flows[key] = flow
        if flows.count > Self.maxFlows { evictLocked() }
        lock.unlock()
    }

    func noteInbound(_ key: Key, bytes: Int, end: Bool, now: UInt64) {
        lock.lock()
        lockAcquisitions &+= 1
        guard var flow = flows[key], !flow.ended else {
            lock.unlock()
            return
        }
        flow.bytesIn &+= UInt64(bytes)
        flow.packets &+= 1
        flow.lastSeenNs = now
        if end {
            finishLocked(&flow)
        } else {
            maybePublishTrafficLocked(&flow, now: now)
        }
        flows[key] = flow
        lock.unlock()
    }

    /// 统计快照：锁获取次数与当前表大小。
    func stats() -> (lockAcquisitions: UInt64, flows: Int) {
        lock.lock(); defer { lock.unlock() }
        return (lockAcquisitions, flows.count)
    }

    /// 由周期任务调用：结束空闲连接并移除已结束记录。
    func sweep(now: UInt64 = DispatchTime.now().uptimeNanoseconds) {
        lock.lock()
        var stale: [Key] = []
        for (key, flow) in flows {
            let age = now &- flow.lastSeenNs
            if flow.ended ? age > Self.endedGraceNs : age > Self.idleTimeoutNs {
                stale.append(key)
            }
        }
        for key in stale {
            if var flow = flows[key], !flow.ended { finishLocked(&flow) }
            flows.removeValue(forKey: key)
        }
        lock.unlock()
    }

    private func maybePublishTrafficLocked(_ flow: inout Flow, now: UInt64) {
        let dueByCount = flow.packets % Self.trafficUpdateEvery == 0
        let dueByTime = now &- flow.lastTrafficUpdateNs >= Self.trafficUpdateIntervalNs
        guard dueByCount || dueByTime else { return }
        flow.lastTrafficUpdateNs = now
        RequestLog.shared.updateTraffic(flow.id, bytesIn: flow.bytesIn,
                                        bytesOut: flow.bytesOut)
    }

    private func finishLocked(_ flow: inout Flow) {
        flow.ended = true
        RequestLog.shared.finish(flow.id, bytesIn: flow.bytesIn,
                                 bytesOut: flow.bytesOut, error: nil)
    }

    /// 对端 IP 的国家代码，用于界面展示。假 IP 段内的地址查不到真实归属，按未知处理。
    ///
    /// 用展示口径：任播段在库里只有 `registered_country`，严格口径会查不到。
    static func countryCode(for ip: String?) -> String? {
        guard let ip, !ip.hasPrefix(FakeIPPool.networkPrefix) else { return nil }
        guard let value = IPPrefix.parseIP(ip) else { return nil }
        return GeoIPStore.shared.displayCountry(of: value)
    }

    private func evictLocked() {
        let overflow = flows.count - Self.maxFlows
        guard overflow > 0 else { return }
        for (key, _) in flows.sorted(by: { $0.value.lastSeenNs < $1.value.lastSeenNs }).prefix(overflow) {
            if var flow = flows[key], !flow.ended { finishLocked(&flow) }
            flows.removeValue(forKey: key)
        }
    }
}
