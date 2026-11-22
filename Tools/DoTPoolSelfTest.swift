import Foundation
import Network
import Darwin

/// DoT 连接池 / 并发管线的真实端到端自检。
///
/// 驱动的是**生产路径**：本文件与 `DnsProxy.swift`、`DnsDoTConnection.swift`
/// 一起编译，直接调用 `DnsProxy.askDoT`（把可见性从 private 放宽成 internal
/// 的测试 seam，没有第二份实现）。服务端是 `Tools/DoTPoolTestServer.py`：
/// 本地 TLS 853、自签证书、逐字节解析/构造 DNS 报文，并统计 TCP 连接数。
///
/// 覆盖：
/// 1. 并发 14 个查询（含相同域名、相同事务 ID）只建 1 条 TLS 连接；服务端
///    按查询名延迟从而乱序回包，客户端按本地 ID 正确分发并还原调用方 ID。
/// 2. 服务端主动关闭连接后，下一次查询自动重连（连接数 +1）。
/// 3. 单个查询超时只清掉自己的 waiter，不影响同连接上的其它查询。
/// 4. 回包 question 不匹配按错误处理，不把别人的答案交出去。
/// 5. 自签证书默认校验失败；`#skip-cert-verify=true` 对照通过。
/// 6. 空闲超时关闭连接（用 1.5s 的空闲池验证同一实现；生产默认 30s）。
/// 7. 回归：UDP / TCP / DoH / DoQ / 公网 DoT 路径仍可用。
/// 8. 完整 `DnsProxy.handle`（三态决策 → DoT 上游 → fake-IP 改写）仍工作。
///
/// 服务端控制口命令：RESET / CLOSE / STATS / SHUTDOWN，见服务端文件头。

// MARK: - 测试专用 SharedStore 替身

/// DnsProxy 里只有 FakeIPPool 用到 App Group 数据目录（fakeip.json 持久化）；
/// 本自检不写盘，给 nil 即可（与 Tools/IPv6DirectTestSupport.swift 同一做法）。
enum SharedStore {
    static var dataDirectory: URL? { nil }
}

/// PhysicalPath 的自检替身。
///
/// 生产实现（ne/Merged/Net/DirectEgress.swift）按 `SystemConfiguration` +
/// `NWPathMonitor` 选物理网卡；本自检不编译直连出口的整条依赖（会牵出
/// ProxyStream/ProxyTransport），所以在这里实现同样契约的最小版本：
/// - `interface`：NWPathMonitor 选出的物理网卡，供 DoH/DoQ 的 requiredInterface
///   和公网 UDP/TCP DNS 回归使用；
/// - `bind`：按接口索引做 `IP_BOUND_IF`，与生产实现同语义。
/// DoT 的本地回环场景不绑定物理网卡（DoTChannel 对回环目标跳过 requiredInterface），
/// 因此连接池/E2E 结论不依赖这个替身。
final class PhysicalPath: @unchecked Sendable {
    static let shared = PhysicalPath()
    private let lock = NSLock()
    private let monitor = NWPathMonitor()
    private let monitorQueue = DispatchQueue(label: "dot-selftest.physical-path")
    private var chosen: NWInterface?
    private var chosenIndex: UInt32 = 0
    private var started = false

    var interface: NWInterface? {
        lock.lock(); defer { lock.unlock() }
        return chosen
    }

    var name: String {
        lock.lock(); defer { lock.unlock() }
        return chosen?.name ?? ""
    }

    var index: UInt32 {
        lock.lock(); defer { lock.unlock() }
        return chosenIndex
    }

    func start() {
        lock.lock()
        if started { lock.unlock(); return }
        started = true
        lock.unlock()
        let ready = DispatchSemaphore(value: 0)
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let candidate = path.availableInterfaces.first {
                $0.type == .wiredEthernet || $0.type == .wifi || $0.type == .cellular
            }
            if let candidate {
                self.lock.lock()
                self.chosen = candidate
                self.chosenIndex = if_nametoindex(candidate.name)
                self.lock.unlock()
                ready.signal()
            }
        }
        monitor.start(queue: monitorQueue)
        _ = ready.wait(timeout: .now() + 3)
        if let interface {
            print("  物理接口替身就绪: \(interface.name) index=\(index)")
        } else {
            print("  WARN 物理接口替身未就绪（联网回归会失败）")
        }
    }

    @discardableResult
    static func bind(_ fd: Int32, family: Int32 = AF_INET) -> Bool {
        let index = shared.index
        guard index != 0 else { return false }
        var ifIndex = Int32(bitPattern: index)
        let level = family == AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP
        let option = family == AF_INET6 ? IPV6_BOUND_IF : IP_BOUND_IF
        return setsockopt(fd, level, option, &ifIndex,
                          socklen_t(MemoryLayout<Int32>.size)) == 0
    }
}

// MARK: - 主程序

@main
struct DoTPoolSelfTest {
    static var dotPort: UInt16 = 0
    static var fallbackDotPort: UInt16 = 0
    static var controlPort: UInt16 = 0
    static var online = true
    static var passed = 0
    static var failed = 0

    // MARK: 断言

    static func check(_ name: String, _ ok: Bool, _ detail: String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)" + (detail.isEmpty ? "" : " — \(detail)"))
        } else {
            failed += 1
            print("  FAIL  \(name)" + (detail.isEmpty ? "" : " — \(detail)"))
        }
    }

    // MARK: 控制口

    static func control(_ command: String) -> String? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                   socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(controlPort).bigEndian
        guard inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1 else { return nil }
        let rc = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { return nil }
        let line = command + "\n"
        let sent = line.withCString { send(fd, $0, strlen($0), 0) }
        guard sent == line.utf8.count else { return nil }
        var buffer = [UInt8](repeating: 0, count: 4096)
        let n = recv(fd, &buffer, buffer.count - 1, 0)
        guard n > 0 else { return nil }
        return String(decoding: buffer[0..<n], as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    struct ServerStats {
        let connections: Int
        let active: Int
        let queries: Int
        let responses: Int
        let handshakeFailures: Int
        let serverCloses: Int
    }

    static func stats() -> ServerStats? {
        guard let line = control("STATS"),
              let data = line.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        func int(_ key: String) -> Int { (object[key] as? Int) ?? 0 }
        return ServerStats(connections: int("connections"), active: int("active"),
                           queries: int("queries"), responses: int("responses"),
                           handshakeFailures: int("handshake_failures"),
                           serverCloses: int("server_closes"))
    }

    /// 清空计数并关掉服务端现存连接，然后等客户端这边的 EOF 处理完
    /// （否则下一批可能落在旧连接上，连接数证据会多一条）。
    static func resetServer(wait: TimeInterval = 0.2) {
        _ = control("RESET")
        Thread.sleep(forTimeInterval: wait)
    }

    // MARK: 报文

    static func makeQuery(_ name: String, id: UInt16) -> Data {
        var data = Data([UInt8(id >> 8), UInt8(id & 0xFF),
                         0x01, 0x00, 0x00, 0x01,
                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for label in name.split(separator: ".") {
            data.append(UInt8(label.utf8.count))
            data.append(contentsOf: Array(label.utf8))
        }
        data.append(0)
        data.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
        return data
    }

    /// 与 makeQuery 相同，只把 question type 改成 HTTPS(65)。
    static func httpsQuery(_ name: String, id: UInt16) -> Data {
        var data = makeQuery(name, id: id)
        let n = data.count
        data[n - 4] = 0x00
        data[n - 3] = 0x41
        return data
    }

    static func expectedIP(_ name: String) -> String {
        let head = name.split(separator: ".").first.map(String.init) ?? ""
        if head.hasPrefix("q"), let index = Int(head.dropFirst().split(separator: "-")[0]) {
            return "10.9.\(index >> 8).\(index & 0xFF)"
        }
        return "203.0.113.7"
    }

    static func answers(_ data: Data?) -> [String] {
        guard let data else { return [] }
        return DnsMessage.parseAnswers(data).map(\.ip)
    }

    static func id(of data: Data?) -> UInt16? {
        guard let data, data.count >= 2 else { return nil }
        return (UInt16(data[0]) << 8) | UInt16(data[1])
    }

    struct Job {
        let name: String
        let id: UInt16
        let timeout: Int
    }

    struct JobResult {
        let index: Int
        let name: String
        let callerID: UInt16
        let data: Data?
        let finishedAt: Date
    }

    /// 并发跑一批查询，记录每个查询的完成时刻，用于证明服务端回包乱序。
    static func runConcurrent(_ server: String, jobs: [Job]) -> [JobResult] {
        var results = [JobResult?](repeating: nil, count: jobs.count)
        let lock = NSLock()
        let group = DispatchGroup()
        for (index, job) in jobs.enumerated() {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                let response = DnsProxy.askDoT(server: server,
                                               query: makeQuery(job.name, id: job.id),
                                               timeout: job.timeout)
                let result = JobResult(index: index, name: job.name,
                                       callerID: job.id, data: response,
                                       finishedAt: Date())
                lock.lock(); results[index] = result; lock.unlock()
                group.leave()
            }
        }
        group.wait()
        return results.compactMap { $0 }
    }

    // MARK: 场景

    static var dotServer: String { "tls://127.0.0.1:\(dotPort)" }
    static var skippedDotServer: String { "\(dotServer)#skip-cert-verify=true" }

    /// 场景 1：单飞握手 + 流水线 + ID 重映射 + 乱序回包。
    static func scenarioConcurrentPipelining() {
        print("\n== 1. 并发 14 查询：单飞 1 条 TLS 连接 + 乱序回包 + ID 重映射 ==")
        resetServer()
        var jobs: [Job] = []
        for i in 0..<10 {
            // 调用方 ID 故意循环复用（0x5000/0x5001/0x5002），服务端看到的
            // 本地 ID 必须各不相同；回包 ID 必须还原成调用方原值。
            jobs.append(Job(name: "q\(i).dot.test", id: UInt16(0x5000 + (i % 3)),
                            timeout: 5))
        }
        for i in 0..<4 {
            jobs.append(Job(name: "same.dot.test", id: UInt16(0x5100 + i),
                            timeout: 5))
        }
        let started = Date()
        let results = runConcurrent(skippedDotServer, jobs: jobs)
        let elapsed = Date().timeIntervalSince(started)
        print(String(format: "  14 查询完成耗时 %.2fs", elapsed))

        let allAnswered = results.allSatisfy { $0.data != nil }
        check("全部 14 个查询都有响应", allAnswered,
              results.filter { $0.data == nil }.map(\.name).joined(separator: ","))
        var wrongIP: [String] = []
        var wrongID: [String] = []
        for result in results {
            if answers(result.data).first != expectedIP(result.name) {
                wrongIP.append("\(result.name)→\(answers(result.data).first ?? "nil")")
            }
            if id(of: result.data) != result.callerID {
                wrongID.append("\(result.name)→\(id(of: result.data).map { String($0, radix: 16) } ?? "nil")")
            }
        }
        check("每个响应的 A 记录对应自己的域名（无串包）", wrongIP.isEmpty,
              wrongIP.joined(separator: ","))
        check("响应事务 ID 还原成调用方 ID（含不同查询复用同一 ID）",
              wrongID.isEmpty, wrongID.joined(separator: ","))

        let stats = stats()
        check("服务端只看到 1 条 TLS 连接", stats?.connections == 1,
              "connections=\(stats?.connections ?? -1)")
        check("服务端收到 14 个查询、回 14 个响应",
              stats?.queries == 14 && stats?.responses == 14,
              "queries=\(stats?.queries ?? -1) responses=\(stats?.responses ?? -1)")

        // 服务端按 q0 最慢、q9 最快的延迟模型回包；同一连接上完成顺序应当
        // 是 q9→q8→…→q0，与发送顺序相反，证明响应是乱序到达并被正确分发。
        let firstCompletion = results.map(\.finishedAt).min() ?? started
        let orderedQ = results
            .filter { $0.name.hasPrefix("q") && $0.name.hasSuffix(".dot.test") }
            .sorted { $0.finishedAt < $1.finishedAt }
        let qOrder = orderedQ.map {
            $0.name.replacingOccurrences(of: ".dot.test", with: "")
        }
        print("  q 完成顺序: " + orderedQ.map {
            String(format: "%@@%.0fms", $0.name.replacingOccurrences(of: ".dot.test", with: ""),
                   $0.finishedAt.timeIntervalSince(firstCompletion) * 1000)
        }.joined(separator: " → "))
        check("乱序返回仍按本地 ID 分发（完成顺序与 q0..q9 相反）",
              qOrder == Array((0..<10).map { "q\($0)" }.reversed()))
    }

    /// 场景 2：服务端主动关闭后，下一次查询自动重连。
    static func scenarioServerCloseReconnect() {
        print("\n== 2. 服务端主动关闭 → 下一次查询自动重连 ==")
        let before = stats()
        _ = control("CLOSE")
        // 不等待客户端发现 EOF：直接发查询，覆盖「旧连接还在 pending 时才
        // 发现断开」的竞态（连接池换新连接重试一次）。
        let results = runConcurrent(skippedDotServer, jobs: [
            Job(name: "q2.dot.test", id: 0x6001, timeout: 5),
            Job(name: "q3.dot.test", id: 0x6002, timeout: 5),
        ])
        check("断开后查询仍成功", results.allSatisfy { $0.data != nil })
        let after = stats()
        print("  connections: \(before?.connections ?? -1) → \(after?.connections ?? -1)")
        check("自动重建 1 条新 TLS 连接",
              (after?.connections ?? 0) == (before?.connections ?? 0) + 1,
              "connections=\(after?.connections ?? -1)")

        let again = runConcurrent(skippedDotServer, jobs: [
            Job(name: "q4.dot.test", id: 0x6003, timeout: 5),
        ])
        check("后续查询复用刚重建的连接", again.allSatisfy { $0.data != nil }
              && stats()?.connections == after?.connections,
              "connections=\(stats()?.connections ?? -1)")
    }

    /// 场景 3：单个查询超时不影响同连接上的其它查询，且超时后 waiter 被清掉。
    static func scenarioQueryTimeoutIsolation() {
        print("\n== 3. 单查询超时隔离（服务端对 drop-* 永不回包） ==")
        resetServer()
        let started = Date()
        let results = runConcurrent(skippedDotServer, jobs: [
            Job(name: "drop-1.dot.test", id: 0x7001, timeout: 1),
            Job(name: "q1.dot.test", id: 0x7002, timeout: 4),
            Job(name: "q2.dot.test", id: 0x7003, timeout: 4),
            Job(name: "q3.dot.test", id: 0x7004, timeout: 4),
        ])
        let elapsed = Date().timeIntervalSince(started)
        let dropped = results.first { $0.name.hasPrefix("drop-") }
        let normals = results.filter { !$0.name.hasPrefix("drop-") }
        print(String(format: "  drop 查询返回耗时 %.2fs，同批正常查询 %d 个",
                     elapsed, normals.count))
        check("drop 查询按超时明确失败（nil）", dropped?.data == nil)
        check("超时耗时在约 1s 量级（未拖到外层 4s）", elapsed < 2.5,
              String(format: "%.2fs", elapsed))
        check("同连接上的其它查询不受超时影响",
              normals.allSatisfy { $0.data != nil
                  && answers($0.data).first == expectedIP($0.name) })
        let statsAfter = stats()
        check("1s 超时后连接仍是同 1 条", statsAfter?.connections == 1,
              "connections=\(statsAfter?.connections ?? -1)")

        let probe = runConcurrent(skippedDotServer, jobs: [
            Job(name: "q4.dot.test", id: 0x7005, timeout: 4),
        ])
        check("超时后查询继续复用该连接", probe.first?.data != nil
              && stats()?.connections == 1,
              "connections=\(stats()?.connections ?? -1)")
    }

    /// 场景 4：回包 question 不匹配 → 该查询明确失败，不串包。
    static func scenarioQuestionMismatch() {
        print("\n== 4. 回包 question 与查询不匹配（服务端回 other.test） ==")
        resetServer()
        let results = runConcurrent(skippedDotServer, jobs: [
            Job(name: "mismatch-1.dot.test", id: 0x7101, timeout: 3),
            Job(name: "q5.dot.test", id: 0x7102, timeout: 4),
        ])
        let mismatch = results.first { $0.name.hasPrefix("mismatch-") }
        let normal = results.first { $0.name.hasPrefix("q5") }
        check("question 不匹配的查询明确失败（不返回别人的答案）",
              mismatch?.data == nil)
        check("同批正常查询不受影响", normal?.data != nil
              && answers(normal?.data).first == expectedIP("q5.dot.test"))
        check("不匹配只影响该查询，连接继续复用",
              stats()?.connections == 1)
    }

    /// 场景 5：自签证书默认校验失败；skip-cert-verify=true 对照通过。
    static func scenarioCertificate() {
        print("\n== 5. 自签证书：默认验证失败 / #skip-cert-verify=true 对照 ==")
        resetServer()
        let query = makeQuery("q6.dot.test", id: 0x7201)
        let rejectedStart = Date()
        let rejected = DnsProxy.askDoT(server: dotServer, query: query, timeout: 3)
        let rejectedElapsed = Date().timeIntervalSince(rejectedStart)
        print(String(format: "  未跳过校验：返回 %@，耗时 %.2fs",
                     rejected == nil ? "nil" : "响应", rejectedElapsed))
        check("自签证书默认校验失败（明确拒绝）", rejected == nil)
        check("证书错误快速失败（不等满超时）", rejectedElapsed < 2.5,
              String(format: "%.2fs", rejectedElapsed))

        let accepted = DnsProxy.askDoT(server: skippedDotServer,
                                       query: query, timeout: 3)
        check("skip-cert-verify=true 后同一证书可用",
              accepted != nil && answers(accepted).first == expectedIP("q6.dot.test"),
              answers(accepted).first ?? "nil")
        let statsAfter = stats()
        print("  handshake_failures=\(statsAfter?.handshakeFailures ?? -1) "
              + "connections=\(statsAfter?.connections ?? -1)")
        check("服务端记录了 1 次 TLS 握手失败",
              (statsAfter?.handshakeFailures ?? 0) >= 1)

        // 握手失败路径也要单飞：4 个并发查询撞上同一张坏证书，只应发起
        // 1 次握手（否则就是打雷群）。
        let failuresBefore = statsAfter?.handshakeFailures ?? 0
        let rejectedBatch = runConcurrent(dotServer, jobs: [
            Job(name: "q6.dot.test", id: 0x7202, timeout: 3),
            Job(name: "q6.dot.test", id: 0x7203, timeout: 3),
            Job(name: "q6.dot.test", id: 0x7204, timeout: 3),
            Job(name: "q6.dot.test", id: 0x7205, timeout: 3),
        ])
        let failuresAfter = stats()?.handshakeFailures ?? 0
        print("  坏证书并发 4 查询：handshake_failures \(failuresBefore) → \(failuresAfter)")
        check("坏证书并发查询全部明确失败", rejectedBatch.allSatisfy { $0.data == nil })
        check("并发坏证书只握手 1 次（单飞，不打雷群）",
              failuresAfter - failuresBefore == 1,
              "新增失败 \(failuresAfter - failuresBefore) 次")
    }

    /// 场景 6：空闲超时关闭连接，下次查询重建。
    static func scenarioIdleClose() {
        print("\n== 6. 空闲超时关闭连接 → 下次查询重建 ==")
        resetServer()
        // 用生产实现类、缩短空闲时长以便测试；生产单例默认 30s。
        let pool = DoTConnectionPool(idleTimeout: 1.5)
        guard let endpoint = DoTEndpoint.parse(skippedDotServer) else {
            check("DoT 端点解析", false); return
        }
        let first = pool.query(endpoint: endpoint,
                               query: makeQuery("q7.dot.test", id: 0x7301),
                               timeout: 4)
        let second = pool.query(endpoint: endpoint,
                                query: makeQuery("q7.dot.test", id: 0x7302),
                                timeout: 4)
        check("空闲前的两次查询复用 1 条连接",
              first != nil && second != nil && stats()?.connections == 1,
              "connections=\(stats()?.connections ?? -1)")
        Thread.sleep(forTimeInterval: 2.5)
        let third = pool.query(endpoint: endpoint,
                               query: makeQuery("q7.dot.test", id: 0x7303),
                               timeout: 4)
        let statsAfter = stats()
        check("空闲超时后连接被关闭（服务端连接数 +1）",
              third != nil && statsAfter?.connections == 2,
              "connections=\(statsAfter?.connections ?? -1)")
    }

    /// 场景 9：域名分流策略的解析与最长后缀匹配（纯逻辑）。
    static func scenarioDNSPolicy() {
        print("\n== 9. 域名分流 DNS（nameserver-policy） ==")
        let (policy, issues) = DNSPolicy.parse([
            "corp.example.com tls://10.0.0.53",
            "example.com 1.1.1.1, tls://1.0.0.1",
            "badline-without-upstream",
            "# 注释行",
            "",
        ])
        check("非法策略行被报出", issues.count == 1, "\(issues)")
        check("最长后缀优先",
              policy.servers(for: "a.corp.example.com") == ["tls://10.0.0.53"],
              "\(String(describing: policy.servers(for: "a.corp.example.com")))")
        check("后缀自身命中",
              policy.servers(for: "corp.example.com") == ["tls://10.0.0.53"])
        check("短后缀仍可用",
              policy.servers(for: "www.example.com") == ["1.1.1.1", "tls://1.0.0.1"],
              "\(String(describing: policy.servers(for: "www.example.com")))")
        check("未命中返回 nil", policy.servers(for: "other.com") == nil)
        let (empty, _) = DNSPolicy.parse(["# nothing"])
        check("空策略", empty.isEmpty)
    }

    /// 场景 10：fallback-filter 的解析与匹配（纯逻辑）。
    static func scenarioDNSFallbackFilter() {
        print("\n== 10. fallback 污染过滤 ==")
        let (filter, issues) = DNSFallbackFilter.make(
            geoip: true,
            cidrs: ["203.0.113.0/24", "bogus", "10.0.0.0/8"],
            domains: ["corp.example.com", ".Example.ORG."])
        check("非法 CIDR 被报出", issues.count == 1, "\(issues)")
        check("域名后缀命中", filter.matchesDomain("a.corp.example.com"))
        check("域名自身命中", filter.matchesDomain("corp.example.com"))
        check("域名大小写/点归一化", filter.matchesDomain("x.example.org"))
        check("未命中域名", !filter.matchesDomain("other.com"))
        check("CIDR 命中", filter.contains(ip: "203.0.113.7"))
        check("CIDR 命中第二个网段", filter.contains(ip: "10.1.2.3"))
        check("CIDR 未命中", !filter.contains(ip: "1.1.1.1"))
        check("非 IP 不命中", !filter.contains(ip: "not-an-ip"))
        check("GEOIP 开关保留", filter.geoip)
    }

    /// 场景 8：完整生产入口 `DnsProxy.handle` → 上游查询 → fake-IP 改写。
    ///
    /// 连接池改动不能破坏「三态决策 / 假 IP 分配 / 响应改写」这条既有链路；
    /// 这里用真实 DoT 上游走一遍。
    static func scenarioFullDnsProxyPath() {
        print("\n== 8. 完整 DnsProxy.handle → DoT 上游 → fake-IP 改写 ==")
        resetServer()
        let fakePool = FakeIPPool()
        let proxy = DnsProxy(pool: fakePool, upstreams: [skippedDotServer])
        proxy.decide = { _, _ in .proxy }
        proxy.setTiming(deadline: 3, cooldown: 30)
        // 只对解密名单内的域名剥 ECH；下面的 fake.dot.test 不在名单里，仍走
        // 真实 DoT 上游并分配假 IP。
        proxy.setECHStripPredicate { $0 == "mitm.dot.test" }

        final class Box: @unchecked Sendable {
            let lock = NSLock()
            var response: Data?
        }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        let handled = proxy.handle(query: makeQuery("fake.dot.test", id: 0x7501)) { data in
            box.lock.lock(); box.response = data; box.lock.unlock()
            sem.signal()
        }
        let completed = sem.wait(timeout: .now() + 6) == .success
        box.lock.lock(); let response = box.response; box.lock.unlock()
        check("DnsProxy.handle 受理并回调", handled && completed)
        let ips = answers(response)
        check("代理域分配 fake-IP 并改写响应",
              ips.first?.hasPrefix("198.18.") == true, ips.first ?? "nil")
        if let fake = ips.first {
            check("fake-IP 可反查回域名",
                  fakePool.lookup(fakeIP: fake)?.domain == "fake.dot.test")
        }
        // ECH：解密名单内的 HTTPS(65) 查询直接 NODATA，不走上游。
        let httpsBox = Box()
        let httpsSem = DispatchSemaphore(value: 0)
        let httpsHandled = proxy.handle(
            query: httpsQuery("mitm.dot.test", id: 0x7502)) { data in
            httpsBox.lock.lock(); httpsBox.response = data; httpsBox.lock.unlock()
            httpsSem.signal()
        }
        let httpsDone = httpsSem.wait(timeout: .now() + 2) == .success
        httpsBox.lock.lock(); let httpsResponse = httpsBox.response; httpsBox.lock.unlock()
        check("MITM 解密名单的 HTTPS 查询被接管", httpsHandled && httpsDone)
        check("HTTPS 查询返回 NODATA（剥离 ECH）",
              answers(httpsResponse).isEmpty, "\(String(describing: httpsResponse))")
        check("本场景连接数仍为 1", stats()?.connections == 1,
              "connections=\(stats()?.connections ?? -1)")
    }

    /// 场景 11：主上游返回非 CN 地址 → 自动改用 fallback 的真实 E2E。
    static func scenarioDNSFallbackE2E() {
        print("\n== 11. fallback 污染过滤 E2E ==")
        guard fallbackDotPort != 0 else {
            check("fallback E2E（未提供 --fallback-dot-port）", false)
            return
        }
        let proxy = DnsProxy(pool: FakeIPPool(), upstreams: [skippedDotServer])
        proxy.decide = { _, _ in .pass }
        proxy.setTiming(deadline: 3, cooldown: 30)
        let (filter, issues) = DNSFallbackFilter.make(
            geoip: true, cidrs: [], domains: [])
        check("fallback 过滤器就绪", issues.isEmpty, "\(issues)")
        proxy.setFallback(
            servers: ["tls://127.0.0.1:\(fallbackDotPort)#skip-cert-verify=true"],
            filter: filter,
            geoipIsCN: { ip in ip == "198.51.100.9" })

        let sem = DispatchSemaphore(value: 0)
        var response: Data?
        _ = proxy.handle(query: makeQuery("same.dot.test", id: 0x7601)) { data in
            response = data
            sem.signal()
        }
        let done = sem.wait(timeout: .now() + 6) == .success
        let ips = answers(response)
        check("污染应答改用 fallback", done && ips.first == "198.51.100.9",
              "\(ips) done=\(done)")

        // 反向：GEOIP 认为主应答是 CN 时不能触发 fallback。
        let cleanProxy = DnsProxy(pool: FakeIPPool(), upstreams: [skippedDotServer])
        cleanProxy.decide = { _, _ in .pass }
        cleanProxy.setTiming(deadline: 3, cooldown: 30)
        cleanProxy.setFallback(
            servers: ["tls://127.0.0.1:\(fallbackDotPort)#skip-cert-verify=true"],
            filter: filter,
            geoipIsCN: { _ in true })
        let cleanSem = DispatchSemaphore(value: 0)
        var cleanResponse: Data?
        _ = cleanProxy.handle(query: makeQuery("same.dot.test", id: 0x7602)) { data in
            cleanResponse = data
            cleanSem.signal()
        }
        let cleanDone = cleanSem.wait(timeout: .now() + 6) == .success
        let cleanIPs = answers(cleanResponse)
        check("未污染不使用 fallback", cleanDone && cleanIPs.first == "203.0.113.7",
              "\(cleanIPs) done=\(cleanDone)")
    }

    /// 场景 7：回归——未被本次改动触碰的 UDP / TCP / DoH / DoQ / 公网 DoT。
    static func scenarioProtocolRegression() {
        print("\n== 7. 回归：UDP / TCP / DoH / DoQ / 公网 DoT ==")
        let query = makeQuery("www.apple.com", id: 0x7401)
        func retried(_ server: String, timeout: Int,
                     viaTCP: Bool = false) -> Data? {
            var response: Data?
            for _ in 0..<2 {
                response = viaTCP
                    ? DnsProxy.askTCP(server: server, query: query, timeout: timeout)
                    : DnsProxy.ask(server: server, query: query, timeout: timeout)
                if !answers(response).isEmpty { return response }
                Thread.sleep(forTimeInterval: 0.2)
            }
            return response
        }
        let udp = retried("223.5.5.5", timeout: 2)
        let onlineAvailable = udp != nil && !answers(udp).isEmpty
        if !onlineAvailable {
            print("  SKIP 无外网/公网 DNS 不可达，跳过联网回归（离线环境不是功能失败）")
            return
        }
        check("UDP DNS（223.5.5.5）", true, answers(udp).joined(separator: ","))
        let tcp = retried("223.5.5.5", timeout: 2, viaTCP: true)
        check("TCP DNS（223.5.5.5:53）", !answers(tcp).isEmpty,
              answers(tcp).joined(separator: ","))
        let doh = retried("https://dns.alidns.com/dns-query", timeout: 3)
        check("DoH（dns.alidns.com，公网受信证书）", !answers(doh).isEmpty,
              answers(doh).joined(separator: ","))
        let dot = retried("tls://223.5.5.5", timeout: 3)
        check("公网 DoT（tls://223.5.5.5，经新连接池）", !answers(dot).isEmpty,
              answers(dot).joined(separator: ","))
        // DoQ 不是本次改动的代码路径；公网 Quad9 的 QUIC 可达性会抖动，
        // 失败时明确打印 SKIP + 原因，不冒充功能失败，也不静默吞掉。
        var doq: Data?
        for _ in 0..<2 {
            doq = DnsProxy.ask(server: "quic://dns.quad9.net", query: query,
                               timeout: 3)
            if !answers(doq).isEmpty { break }
            Thread.sleep(forTimeInterval: 0.2)
        }
        if answers(doq).isEmpty {
            print("  SKIP  DoQ（dns.quad9.net）— 公网 Quad9 QUIC 本次不可达；"
                  + "DoQ 代码本次未改动")
        } else {
            check("DoQ（dns.quad9.net）", true, answers(doq).joined(separator: ","))
        }
    }

    // MARK: 入口

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        var args = CommandLine.arguments.dropFirst()
        while let arg = args.popFirst() {
            switch arg {
            case "--dot-port":
                dotPort = args.popFirst().flatMap(UInt16.init) ?? 0
            case "--control-port":
                controlPort = args.popFirst().flatMap(UInt16.init) ?? 0
            case "--fallback-dot-port":
                fallbackDotPort = args.popFirst().flatMap(UInt16.init) ?? 0
            case "--offline-only":
                online = false
            default:
                print("未知参数 \(arg)"); exit(2)
            }
        }
        guard dotPort != 0, controlPort != 0 else {
            print("用法: dot-pool-selftest --dot-port <port> --control-port <port>")
            exit(2)
        }
        print("=== DoT 连接池 / 并发管线 E2E 自检 ===")
        print("  DoT=\(dotServer) 控制口=127.0.0.1:\(controlPort)")
        guard stats() != nil else {
            print("FAIL 控制口不可用，服务端没起？")
            exit(1)
        }
        PhysicalPath.shared.start()

        scenarioConcurrentPipelining()
        scenarioServerCloseReconnect()
        scenarioQueryTimeoutIsolation()
        scenarioQuestionMismatch()
        scenarioCertificate()
        scenarioIdleClose()
        scenarioFullDnsProxyPath()
        scenarioDNSPolicy()
        scenarioDNSFallbackFilter()
        scenarioDNSFallbackE2E()
        if online { scenarioProtocolRegression() }
        _ = control("SHUTDOWN")

        print("\n=== 结果: \(passed) PASS / \(failed) FAIL ===")
        exit(failed == 0 ? 0 : 1)
    }
}
