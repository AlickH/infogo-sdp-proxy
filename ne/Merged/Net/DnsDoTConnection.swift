import Foundation
import Network
import Darwin

/// DoT（DNS over TLS，RFC 7858）连接池。
///
/// 上一版每个查询新建一条 NWConnection 并在调用线程上同步等结果：并发 N 个
/// 查询就握 N 次手，本地端口和握手开销都按查询数线性增长。这里按上游复用
/// 一条 TLS 连接，并把同一连接上的多个查询真正流水线化：
///
/// - **事务 ID 重映射**：调用方的 16-bit ID 各自独立，甚至可能相同；发到
///   服务端前换成连接内唯一的本地 ID，回包按本地 ID 找回 waiter，再把 ID
///   改回调用方的值。这样调用方的 ID 不会在共享连接上互相冲突。
/// - **question 校验**：回包的 question 必须与发出时一致。服务端串包/回错
///   时按错误处理并记日志，绝不把别人的答案交给应用。
/// - **单飞握手**：同一上游同一时刻最多一条连接在握手，并发查询排队等它；
///   握手失败时所有排队查询一起拿到失败，不会挂死。
/// - **空闲关闭**：连接空闲超过 `idleTimeout` 秒后关闭；下次查询自动重建。
/// - **失败重连**：已服务过查询的连接被对端关闭时，正在途中的查询在原
///   超时预算内换新连接重试一次（旧连接上的查询结果已经不可信）。
///
/// 同步语义保持不变：`query` 阻塞到结果/超时，上层 `DnsProxy.askDoT` 的
/// 调用方（健康探测、直连解析、查询分流）完全不需要改。

/// 从一个上游 URL 串解析出的 DoT 端点。
///
/// 支持 mihomo 的 DNS nameserver 参数语法：`tls://host[:port]#skip-cert-verify=true`。
/// 不认识的参数**明确拒绝**而不是悄悄忽略——否则用户以为配了某个行为，
/// 实际没生效。
struct DoTEndpoint {
    let host: String
    let port: UInt16
    /// TLS SNI。与旧实现一致：直接用 host（IP 也照旧设置）。
    let serverName: String
    let skipCertVerify: Bool

    /// 连接池键：同一 host/port/参数才复用同一条连接。
    var key: String {
        "\(host.lowercased()):\(port)|skip=\(skipCertVerify)|sni=\(serverName.lowercased())"
    }

    var label: String { "\(host):\(port)" }

    /// 回环目标不能绑物理网卡：`NWParameters.requiredInterface` 连 127.0.0.1
    /// 会一直等不到 ready（与直连出口 `DirectEgress.isLoopbackTarget` 同理）。
    /// 回环由内核本地路由接管，本来也不会被隧道吸走，跳过绑定是正确行为，
    /// 不是「绑失败再回退」。
    var isLoopback: Bool {
        if host.lowercased() == "localhost" { return true }
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            return (v4.s_addr & 0xff) == 127
        }
        var v6 = in6_addr()
        guard host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 else {
            return false
        }
        return withUnsafeBytes(of: v6) { raw in
            let bytes = Array(raw)
            guard bytes.count == 16 else { return false }
            return bytes[0..<15].allSatisfy { $0 == 0 } && bytes[15] == 1
        }
    }

    static func parse(_ server: String) -> DoTEndpoint? {
        guard let url = URL(string: server), let host = url.host, !host.isEmpty else {
            Diag.log("dns", "DoT 地址无效: \(server)")
            return nil
        }
        // 端口越界（如 :70000）时 UInt16(...) 会 trap，必须 exact 转换后明确失败。
        let rawPort = url.port ?? 853
        guard let portNumber = UInt16(exactly: rawPort),
              let port = NWEndpoint.Port(rawValue: portNumber) else {
            Diag.log("dns", "DoT 端口无效: \(server)")
            return nil
        }
        var skipVerify = false
        if let fragment = url.fragment, !fragment.isEmpty {
            for item in fragment.split(separator: "&") {
                let pair = item.split(separator: "=", maxSplits: 1,
                                      omittingEmptySubsequences: false)
                guard pair.count == 2 else {
                    Diag.log("dns", "DoT 上游参数不支持（缺少取值）: \(item)（\(server)）")
                    return nil
                }
                switch pair[0] {
                case "skip-cert-verify":
                    guard pair[1] == "true" || pair[1] == "false" else {
                        Diag.log("dns", "DoT 参数 skip-cert-verify 取值无效: \(pair[1])")
                        return nil
                    }
                    skipVerify = pair[1] == "true"
                default:
                    Diag.log("dns", "DoT 上游参数不支持: \(pair[0])（\(server)）")
                    return nil
                }
            }
        }
        return DoTEndpoint(host: host, port: port.rawValue,
                           serverName: host, skipCertVerify: skipVerify)
    }
}

/// 一个调用方查询在池里的等待盒。
///
/// `wait` 只被调用线程使用；`finish` 可能来自任意连接回调线程，用一次性
/// 令牌保证只生效一次。超时后调用方走 `abandon`，迟到的结果不会改写它。
final class DoTQuery {
    let payload: Data
    let originalID: UInt16
    let questionName: String
    let questionType: UInt16
    let deadline: Date
    /// 已被连接分配到的本地事务 ID；由 `DoTChannel` 的锁保护。
    var localID: UInt16?
    /// 换连接重试次数；由 `DoTChannel` 的锁保护。
    var retries = 0

    private let lock = NSLock()
    private let sem = DispatchSemaphore(value: 0)
    private var result: Data?
    private var finished = false
    var onFinish: (@Sendable (Data?) -> Void)?

    init?(query: Data, timeout: TimeInterval) {
        guard query.count >= 12, query.count <= 0xFFFF,
              let parsed = DnsMessage.parseQuestion(query) else { return nil }
        payload = query
        originalID = (UInt16(query[0]) << 8) | UInt16(query[1])
        questionName = parsed.name.lowercased()
        questionType = parsed.qtype
        deadline = Date().addingTimeInterval(timeout)
    }

    var isFinished: Bool {
        lock.lock(); defer { lock.unlock() }
        return finished
    }

    func finish(_ data: Data?) {
        lock.lock()
        if finished { lock.unlock(); return }
        finished = true
        result = data
        let cb = onFinish
        onFinish = nil
        lock.unlock()
        sem.signal()
        cb?(data)
    }

    func wait(_ seconds: TimeInterval) -> Data? {
        guard sem.wait(timeout: .now() + seconds) == .success else { return nil }
        lock.lock(); defer { lock.unlock() }
        return result
    }

    /// 回包的 question 是否就是自己问的那个。ID 已被本地映射保证，问题区
    /// 是第二道闸：服务端串包时宁可让这一个查询失败，也不能把别人的记录
    /// 交给应用。
    func matchesQuestion(_ response: Data) -> Bool {
        guard let answered = DnsMessage.parseQuestion(response) else { return false }
        return answered.name.lowercased() == questionName
            && answered.qtype == questionType
    }
}

/// 单个 DoT 上游的通道：持有最多一条 ready 连接、单飞握手状态和 pending
/// 查询表。连接断开后通道对象保留，下个查询重新握手。
final class DoTChannel: @unchecked Sendable {
    private let endpoint: DoTEndpoint
    private let idleTimeout: TimeInterval
    private let dialTimeout: TimeInterval
    private let lock = NSLock()
    private let callbackQueue = DispatchQueue(label: "dns.dot.channel", qos: .utility)

    /// 已 ready、可发送的连接。
    private var connection: ManagedNWConnection?
    /// 正在握手的连接；与 `dialing` 成对出现。
    private var dialConn: ManagedNWConnection?
    private var dialing = false
    private var dialTimer: DispatchWorkItem?
    /// 还在等握手的查询。握手成功后全部发出。
    private var dialWaiters: [DoTQuery] = []
    /// 本地事务 ID → 查询。
    private var pending: [UInt16: DoTQuery] = [:]
    /// 连接生命周期内用过的 ID（含超时被放弃的）：**超时也不立刻回收**，
    /// 否则迟到的回包可能撞上复用同一 ID 的新查询。连接关闭时整体清空。
    private var inUseIDs: Set<UInt16> = []
    private var nextID: UInt16 = 0
    /// 本连接已成功服务过的查询数；只有 >0 的连接失败才值得换连接重试。
    private var servedQueries = 0
    private var recvBuffer = Data()
    private var recvOffset = 0
    private var idleTimer: DispatchWorkItem?

    init(endpoint: DoTEndpoint, idleTimeout: TimeInterval,
         dialTimeout: TimeInterval = 5) {
        self.endpoint = endpoint
        self.idleTimeout = idleTimeout
        self.dialTimeout = dialTimeout
    }

    // MARK: - 提交 / 放弃

    func submit(_ query: DoTQuery) {
        lock.lock()
        if let conn = connection {
            lock.unlock()
            send(query, on: conn)
            return
        }
        dialWaiters.append(query)
        let needDial = !dialing
        if needDial { dialing = true }
        lock.unlock()
        if needDial { startDial() }
    }

    /// 调用方等超时后把自己的 waiter 摘掉：既不留悬挂回调，也不占本地 ID。
    func abandon(_ query: DoTQuery) {
        var cancelDial: ManagedNWConnection?
        lock.lock()
        if let idx = dialWaiters.firstIndex(where: { $0 === query }) {
            dialWaiters.remove(at: idx)
        }
        if let id = query.localID, pending[id] === query {
            pending.removeValue(forKey: id)
            // 刻意不把 id 从 inUseIDs 移除，见 inUseIDs 注释。
        }
        if connection != nil, pending.isEmpty, dialWaiters.isEmpty {
            scheduleIdleLocked()
        }
        if dialing, dialWaiters.isEmpty, pending.isEmpty {
            cancelDial = dialConn
            dialConn = nil
            dialing = false
            dialTimer?.cancel()
            dialTimer = nil
        }
        lock.unlock()
        cancelDial?.close()
    }

    // MARK: - 发送

    private func send(_ query: DoTQuery, on conn: ManagedNWConnection) {
        lock.lock()
        guard connection === conn else {
            lock.unlock()
            submit(query)
            return
        }
        guard let id = allocateIDLocked() else {
            lock.unlock()
            failConnection(conn, reason: "本地事务 ID 耗尽")
            query.finish(nil)
            return
        }
        query.localID = id
        pending[id] = query
        inUseIDs.insert(id)
        cancelIdleLocked()
        lock.unlock()

        // DoT 帧 = 2 字节大端**报文长度** + DNS 报文；报文自身的事务 ID 换成
        // 本地 ID（回包时再还原）。单次分配拼帧，避免触发 query.payload CoW 和二次扩容。
        let bodyCount = query.payload.count
        var frame = Data(capacity: 2 + bodyCount)
        frame.append(UInt8(bodyCount >> 8))
        frame.append(UInt8(bodyCount & 0xFF))
        frame.append(UInt8(id >> 8))
        frame.append(UInt8(id & 0xFF))
        if bodyCount > 2 {
            frame.append(query.payload.dropFirst(2))
        }
        conn.send(content: frame, completion: .contentProcessed { [weak self] error in
            guard let self, let error else { return }
            self.failConnection(conn, reason: "发送失败: \(error.localizedDescription)")
        })
    }

    private func allocateIDLocked() -> UInt16? {
        for _ in 0..<65536 {
            let id = nextID
            nextID = nextID &+ 1
            if !inUseIDs.contains(id) { return id }
        }
        return nil
    }

    // MARK: - 收包

    private func startReceiving(_ conn: ManagedNWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65535) {
            [weak self] data, _, isComplete, error in
            guard let self else { return }
            var completed: [(DoTQuery, Data?)] = []
            var fatal: String?
            var stillCurrent = false
            self.lock.lock()
            if self.connection === conn {
                stillCurrent = true
                if let data, !data.isEmpty {
                    if self.recvOffset == self.recvBuffer.count {
                        self.recvBuffer = data
                        self.recvOffset = 0
                    } else {
                        self.recvBuffer.append(data)
                    }
                }
                switch self.consumeFramesLocked() {
                case .frames(let frames):
                    completed = frames
                case .fatal(let reason):
                    fatal = reason
                }
            }
            self.lock.unlock()

            for (query, response) in completed {
                query.finish(response)
            }
            guard stillCurrent else { return }
            if let fatal {
                self.failConnection(conn, reason: fatal)
            } else if error != nil || isComplete {
                let reason = error.map { "接收失败: \($0.localizedDescription)" }
                    ?? "对端关闭连接"
                self.failConnection(conn, reason: reason)
            } else {
                self.startReceiving(conn)
            }
        }
    }

    private enum ConsumeOutcome {
        case frames([(DoTQuery, Data?)])
        case fatal(String)
    }

    /// 按「2 字节长度 + DNS 报文」切帧。可能一次回调里到多帧、也可能一帧
    /// 分多次到，使用 O(1) 读游标 `recvOffset` 避免流水线多帧时的 O(N²) 前移。
    private func consumeFramesLocked() -> ConsumeOutcome {
        var completed: [(DoTQuery, Data?)] = []
        let base = recvBuffer.startIndex
        while recvBuffer.count - recvOffset >= 2 {
            let start = base + recvOffset
            let length = Int(recvBuffer[start]) << 8 | Int(recvBuffer[start + 1])
            guard length >= 12 else {
                let detail = "非法帧长度 \(length)"
                recvBuffer.removeAll()
                recvOffset = 0
                return .fatal(detail)
            }
            guard recvBuffer.count - recvOffset >= 2 + length else { break }
            let bodyStart = start + 2
            var body = Data(recvBuffer[bodyStart..<(bodyStart + length)])
            recvOffset += 2 + length

            let localID = (UInt16(body[0]) << 8) | UInt16(body[1])
            guard let query = pending.removeValue(forKey: localID) else {
                if inUseIDs.remove(localID) != nil {
                    Diag.log("dns", "DoT 迟到响应 id=\(localID)（查询已超时），丢弃（\(endpoint.label)）")
                } else {
                    Diag.log("dns", "DoT 未知事务 ID=\(localID)，丢弃（\(endpoint.label)）")
                }
                continue
            }
            inUseIDs.remove(localID)
            servedQueries += 1
            guard query.matchesQuestion(body) else {
                Diag.log("dns", "DoT 响应 question 与查询不匹配（问 \(query.questionName)，"
                        + "回 \(DnsMessage.parseQuestion(body)?.name ?? "?")），按错误处理")
                completed.append((query, nil))
                continue
            }
            body[0] = UInt8(query.originalID >> 8)
            body[1] = UInt8(query.originalID & 0xFF)
            completed.append((query, body))
        }
        if recvOffset == recvBuffer.count {
            recvBuffer.removeAll(keepingCapacity: true)
            recvOffset = 0
        } else if recvOffset >= 4096 && recvOffset * 2 >= recvBuffer.count {
            recvBuffer.removeFirst(recvOffset)
            recvOffset = 0
        }
        if pending.isEmpty, connection != nil {
            scheduleIdleLocked()
        }
        return .frames(completed)
    }

    // MARK: - 握手

    private func startDial() {
        guard let params = makeParameters() else {
            finishDialWaiters(reason: "无法创建 TLS 参数")
            return
        }
        let conn = ManagedNWConnection(host: NWEndpoint.Host(endpoint.host),
                                       port: NWEndpoint.Port(rawValue: endpoint.port) ?? 853,
                                       using: params)
        lock.lock()
        guard dialing, connection == nil else {
            lock.unlock()
            conn.close()
            return
        }
        dialConn = conn
        let timer = DispatchWorkItem { [weak self, weak conn] in
            guard let self, let conn else { return }
            self.handleDialFailure(conn, reason: "握手超时 \(Int(self.dialTimeout))s")
        }
        dialTimer = timer
        lock.unlock()

        conn.stateUpdateHandler = { [weak self, weak conn] state in
            guard let self, let conn else { return }
            self.handleDialState(conn, state: state)
        }
        conn.start(queue: callbackQueue)
        DispatchQueue.global(qos: .utility).asyncAfter(
            deadline: .now() + dialTimeout, execute: timer)
    }

    private func makeParameters() -> NWParameters? {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions,
                                                 endpoint.serverName)
        if endpoint.skipCertVerify || DnsProxy.encryptedDNSSkipCertVerification {
            sec_protocol_options_set_verify_block(
                tls.securityProtocolOptions,
                { _, _, complete in complete(true) },
                callbackQueue)
        }
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let params = NWParameters(tls: tls, tcp: tcp)
        if !endpoint.isLoopback {
            guard let iface = PhysicalPath.shared.interface else {
                Diag.log("dns", "DoT 无物理接口（\(endpoint.label)）")
                return nil
            }
            params.requiredInterface = iface
        }
        return params
    }

    private func handleDialState(_ conn: ManagedNWConnection, state: NWConnection.State) {
        switch state {
        case .ready:
            lock.lock()
            guard dialConn === conn else {
                lock.unlock()
                conn.close()
                return
            }
            dialConn = nil
            dialing = false
            dialTimer?.cancel()
            dialTimer = nil
            connection = conn
            servedQueries = 0
            recvBuffer.removeAll()
            recvOffset = 0
            let waiters = dialWaiters
            dialWaiters.removeAll()
            if waiters.isEmpty { scheduleIdleLocked() }
            lock.unlock()

            Diag.log("dns", "DoT 已连接 \(endpoint.label)（排队查询 \(waiters.count)）")
            startReceiving(conn)
            for query in waiters {
                send(query, on: conn)
            }
        case .failed(let error):
            handleDialFailure(conn, reason: "握手失败: \(error.localizedDescription)")
        case .cancelled:
            handleDialFailure(conn, reason: "握手被取消")
        case .waiting(let error):
            // Network.framework 在证书链校验失败时给的是 .waiting(.tls(...))
            // 而不是 .failed：它把「可能恢复」的失败都归到 waiting。证书错误
            // 不会自己恢复，这里必须按握手失败处理，否则每次查询都要白等到
            // 调用方超时。
            if case .tls = error {
                handleDialFailure(conn, reason: "握手失败: \(error.localizedDescription)")
            } else {
                Diag.log("dns", "DoT 等待网络路径 \(endpoint.label): \(error.localizedDescription)")
            }
        default:
            break
        }
    }

    private func handleDialFailure(_ conn: ManagedNWConnection, reason: String) {
        lock.lock()
        guard dialConn === conn else { lock.unlock(); return }
        dialConn = nil
        dialing = false
        dialTimer?.cancel()
        dialTimer = nil
        let waiters = dialWaiters
        dialWaiters.removeAll()
        lock.unlock()

        conn.close()
        Diag.log("dns", "DoT 握手失败 \(endpoint.label)：\(reason)（\(waiters.count) 个查询失败）")
        for query in waiters { query.finish(nil) }
    }

    /// 握手都还没开始就失败（例如没有物理网卡）：同批排队查询一起明确失败。
    private func finishDialWaiters(reason: String) {
        lock.lock()
        dialing = false
        dialConn = nil
        dialTimer?.cancel()
        dialTimer = nil
        let waiters = dialWaiters
        dialWaiters.removeAll()
        lock.unlock()
        Diag.log("dns", "DoT 无法建连 \(endpoint.label)：\(reason)（\(waiters.count) 个查询失败）")
        for query in waiters { query.finish(nil) }
    }

    // MARK: - 断开 / 重连

    private func failConnection(_ conn: ManagedNWConnection, reason: String) {
        lock.lock()
        guard connection === conn else { lock.unlock(); return }
        let served = servedQueries
        let inFlight = Array(pending.values)
        pending.removeAll()
        inUseIDs.removeAll()
        recvBuffer.removeAll()
        recvOffset = 0
        servedQueries = 0
        connection = nil
        cancelIdleLocked()
        lock.unlock()

        conn.close()
        Diag.log("dns", "DoT 连接断开 \(endpoint.label)：\(reason)（在途 \(inFlight.count)）")

        var retry: [DoTQuery] = []
        var failed: [DoTQuery] = []
        let now = Date()
        for query in inFlight {
            // 已服务过查询的连接断开时，在途查询换新连接重试一次；全新连接
            // 就失败说明上游不可用，不重试，避免把失败放大成握手风暴。
            if served > 0, !query.isFinished, query.retries == 0, now < query.deadline {
                query.retries += 1
                retry.append(query)
            } else {
                failed.append(query)
            }
        }
        for query in failed { query.finish(nil) }
        guard !retry.isEmpty else { return }

        Diag.log("dns", "DoT 换新连接重试 \(retry.count) 个在途查询（\(endpoint.label)）")
        // 统一经 submit 重新入队/复用已重建连接，避免与并发建连竞态把 dialing 永久锁死在 true。
        for query in retry {
            submit(query)
        }
    }

    // MARK: - 空闲关闭

    private func cancelIdleLocked() {
        idleTimer?.cancel()
        idleTimer = nil
    }

    private func scheduleIdleLocked() {
        cancelIdleLocked()
        let work = DispatchWorkItem { [weak self] in self?.idleExpired() }
        idleTimer = work
        DispatchQueue.global(qos: .utility).asyncAfter(
            deadline: .now() + idleTimeout, execute: work)
    }

    private func idleExpired() {
        lock.lock()
        guard pending.isEmpty, dialWaiters.isEmpty, let conn = connection else {
            lock.unlock()
            return
        }
        connection = nil
        inUseIDs.removeAll()
        recvBuffer.removeAll()
        recvOffset = 0
        idleTimer = nil
        lock.unlock()
        Diag.log("dns", "DoT 空闲 \(Int(idleTimeout))s，关闭连接 \(endpoint.label)")
        conn.close()
    }

    func closeAll() {
        lock.lock()
        let conn = connection
        connection = nil
        let pendingDial = dialConn
        dialConn = nil
        dialing = false
        dialTimer?.cancel()
        dialTimer = nil
        let waiters = dialWaiters
        dialWaiters.removeAll()
        let active = Array(pending.values)
        pending.removeAll()
        inUseIDs.removeAll()
        recvBuffer.removeAll()
        recvOffset = 0
        cancelIdleLocked()
        lock.unlock()

        conn?.close()
        pendingDial?.close()
        for q in waiters { q.finish(nil) }
        for q in active { q.finish(nil) }
    }
}

/// 按上游分组的 DoT 通道表。
///
/// `query` 是同步接口（与旧 `askDoT` 的契约一致）：阻塞到结果或超时。超时
/// 时把 waiter 从通道摘掉再返回，避免连接上留下永远等不到答案的登记。
final class DoTConnectionPool: @unchecked Sendable {
    /// 生产环境用的池：空闲 30 秒关闭连接。
    static let shared = DoTConnectionPool()

    private let lock = NSLock()
    private var channels: [String: DoTChannel] = [:]
    let idleTimeout: TimeInterval

    init(idleTimeout: TimeInterval = 30) {
        self.idleTimeout = idleTimeout
    }

    func query(endpoint: DoTEndpoint, query: Data,
               timeout: TimeInterval) -> Data? {
        guard let queryBox = DoTQuery(query: query, timeout: timeout) else {
            Diag.log("dns", "DoT 查询报文无效（\(endpoint.label)）")
            return nil
        }
        let channel = channelFor(endpoint)
        channel.submit(queryBox)
        guard let result = queryBox.wait(timeout) else {
            channel.abandon(queryBox)
            Diag.log("dns", "DoT 查询超时 \(endpoint.label)")
            return nil
        }
        return result
    }

    /// 异步 DoT 查询：不阻塞调用线程。
    func queryAsync(endpoint: DoTEndpoint, query: Data,
                    timeout: TimeInterval,
                    completion: @escaping @Sendable (Data?) -> Void) {
        guard let queryBox = DoTQuery(query: query, timeout: timeout) else {
            Diag.log("dns", "DoT 查询报文无效（\(endpoint.label)）")
            completion(nil)
            return
        }
        let channel = channelFor(endpoint)
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + timeout)
        timer.setEventHandler { [weak channel, weak queryBox] in
            guard let queryBox else { return }
            channel?.abandon(queryBox)
            queryBox.finish(nil)
        }
        queryBox.onFinish = { data in
            timer.cancel()
            completion(data)
        }
        timer.resume()
        channel.submit(queryBox)
    }

    func closeAll() {
        lock.lock()
        let all = Array(channels.values)
        channels.removeAll()
        lock.unlock()
        for ch in all { ch.closeAll() }
    }

    private func channelFor(_ endpoint: DoTEndpoint) -> DoTChannel {
        lock.lock(); defer { lock.unlock() }
        if let existing = channels[endpoint.key] { return existing }
        let channel = DoTChannel(endpoint: endpoint, idleTimeout: idleTimeout)
        channels[endpoint.key] = channel
        return channel
    }
}
