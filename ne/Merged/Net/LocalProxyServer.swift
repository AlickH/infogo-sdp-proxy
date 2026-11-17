import Foundation
import Network

/// 本地 HTTP 代理，运行在 **NE 内**，只为系统代理提供入口。
///
/// ## 它解决的问题
///
/// 未解密的 HTTPS 里没有 User-Agent。客户端在使用 HTTP 代理时会在 CONNECT
/// 请求里带上 UA，这是唯一能看到明文的入口。所以想让 `USER-AGENT` 规则生效，
/// 必须有一个 HTTP 代理。
///
/// ## 为什么必须在 NE 里
///
/// 主 App 的 socket 落在 TUN 的接管范围内（includedRoutes 覆盖 0.0.0.0/0），
/// 代理自己发出的连接会被自己的隧道再接管一次，NE 无法区分「代理的上游连接」
/// 与普通流量，表现为超时——一开系统代理就全系统断网。
///
/// NE 进程在隧道之外，自身出站天然绕过自己的 TUN。见 docs/ARCHITECTURE.md。
///
/// ## 出口选择
///
/// 复用 NE 已有的两套机制，不新建路径：
/// - `RuleEngine.matchedRule` 决定这条连接属于哪个出站
/// - 流式代理走 `DialerRegistry`（18 种协议的统一拨号接口）
/// - DIRECT 直接建连；REJECT 回 403
///
/// 隧道类引擎（WG / Tailscale）没有「给我一条流」的接口，只能收发包。
/// 它们的网段由系统代理的 exceptionList 排除，让流量继续走 TUN——功能不受
/// 影响，只是没经过这个入口。
final class LocalProxyServer: @unchecked Sendable {
    static let shared = LocalProxyServer()

    static let port: UInt16 = 11096

    private var listener: NWListener?
    private var running = false
    private let lock = NSLock()

    /// 规则引擎与 UA 规则由 `MergedProvider` 注入：它们在启动隧道时才有，
    /// 而且必须与 TUN 路径用**同一份**——两条路径判定不一致会让同一个域名
    /// 一会儿走隧道一会儿走代理。
    private var ruleEngine: RuleEngine?
    private var userAgentRules: [UserAgentRules.Rule]?

    /// 注入当前生效的规则与 UA 规则。隧道重建时重新注入。
    func configure(ruleEngine: RuleEngine?, uaRules: [UserAgentRules.Rule]?) {
        lock.lock()
        self.ruleEngine = ruleEngine
        self.userAgentRules = uaRules
        lock.unlock()
    }

    private init() {}

    // MARK: - 生命周期

    func start() {
        lock.lock()
        guard !running else { lock.unlock(); return }
        running = true
        lock.unlock()

        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        guard let p = NWEndpoint.Port(rawValue: Self.port),
              let listener = try? NWListener(using: params, on: p) else {
            Diag.log("proxy", "本地代理监听 \(Self.port) 失败")
            lock.lock(); running = false; lock.unlock()
            return
        }
        listener.stateUpdateHandler = { state in
            if case .failed(let e) = state {
                Diag.log("proxy", "本地代理监听失败：\(e.localizedDescription)")
            }
        }
        listener.newConnectionHandler = { [weak self] conn in
            conn.start(queue: .global())
            self?.handle(conn)
        }
        listener.start(queue: .global())
        self.listener = listener
        Diag.log("proxy", "本地 HTTP 代理监听 :\(Self.port)")
    }

    func stop() {
        lock.lock()
        guard running else { lock.unlock(); return }
        running = false
        lock.unlock()
        listener?.cancel()
        listener = nil
        Diag.log("proxy", "本地 HTTP 代理已停止")
    }

    // MARK: - 连接处理

    private func handle(_ conn: NWConnection) {
        Task {
            let client = SocketStream(conn: conn)
            do {
                let head = try await readHTTPHeaders(client)
                guard let text = String(data: head, encoding: .utf8) else {
                    conn.cancel(); return
                }
                let lines = text.components(separatedBy: "\r\n")
                guard let first = lines.first else { conn.cancel(); return }
                let parts = first.split(separator: " ")
                guard parts.count >= 2 else { conn.cancel(); return }
                let method = String(parts[0])
                let target = String(parts[1])

                guard method == "CONNECT" else {
                    // 明文 HTTP 用 absolute-form 也能处理，但缺省场景几乎都是
                    // CONNECT；不支持时明确回 501，不静默挂起。
                    try? await client.send(Data("HTTP/1.1 501 Not Implemented\r\n\r\n".utf8))
                    conn.cancel(); return
                }

                let hp = target.split(separator: ":")
                let host = String(hp[0])
                let port = UInt16(hp.count > 1 ? (UInt16(hp[1]) ?? 443) : 443)
                let ua = Self.userAgent(from: lines)

                let upstream = try await openUpstream(host: host, port: port, userAgent: ua)
                try await client.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                await relay(client, upstream)
            } catch {
                let rejected = (error as? LocalProxyError) == .rejected
                Diag.log("proxy", "[CONNECT] \(rejected ? "被规则拒绝" : "失败")：\(error)")
                // 403 让客户端知道是主动拦截；502 会被当成上游故障并反复重试
                let status = rejected ? "403 Forbidden" : "502 Bad Gateway"
                try? await client.send(Data(("HTTP/1.1 " + status + "\r\n\r\n").utf8))
                conn.cancel()
            }
        }
    }

    private static func userAgent(from lines: [String]) -> String? {
        lines.first { $0.lowercased().hasPrefix("user-agent:") }
            .map { String($0.dropFirst("user-agent:".count))
                .trimmingCharacters(in: .whitespaces) }
    }

    // MARK: - 出站

    private func openUpstream(host: String, port: UInt16,
                              userAgent: String? = nil) async throws -> ByteStream {
        // 1) UA 规则优先：它只有这条路径能判定。
        let (uaRules, engine): ([UserAgentRules.Rule]?, RuleEngine?) = {
            lock.lock(); defer { lock.unlock() }
            return (userAgentRules, ruleEngine)
        }()

        if let uaRules,
           let action = UserAgentRules.decision(uaRules, userAgent: userAgent) {
            switch action {
            case .reject:
                Diag.log("proxy", "[UA规则] \(host):\(port) UA=\(userAgent ?? "-") → 拒绝")
                throw LocalProxyError.rejected
            case .direct:
                Diag.log("proxy", "[UA规则] \(host):\(port) → 直连")
                return try await direct(host: host, port: port)
            case .tunnel:
                Diag.log("proxy", "[UA规则] \(host):\(port) → 按规则选出口")
            }
        }

        // 2) 交给规则引擎：与 TUN 路径完全相同的判定逻辑。
        let ctx = MatchContext(destination: 0, port: port, domain: host)
        guard let engine else {
            return try await direct(host: host, port: port)
        }
        guard let matched = engine.matchedRule(for: ctx) else {
            // 未命中任何规则 → FINAL
            guard let final = engine.finalOutbound else {
                return try await direct(host: host, port: port)
            }
            return try await route(final, host: host, port: port)
        }
        return try await route(engine.outbound(for: matched), host: host, port: port)
    }

    private func route(_ outbound: Outbound, host: String, port: UInt16) async throws -> ByteStream {
        switch outbound {
        case .direct:
            return try await direct(host: host, port: port)
        case .reject:
            throw LocalProxyError.rejected
        case .stream(_, let policy):
            // 流式代理：走统一的拨号接口，18 种协议都在这条路上
            return try await dialStream(policy: policy, host: host, port: port)
        case .tunnel(let engine):
            // 隧道类引擎没有流式接口。让它的流量继续走 TUN（系统代理不覆盖
            // 这些网段），而不是在这里猜一个能用的连接方式。
            Diag.log("proxy", "\(host):\(port) 归属隧道「\(engine.name)」，请由 TUN 处理")
            throw LocalProxyError.needsTunnel
        }
    }

    private func dialStream(policy: String, host: String, port: UInt16) async throws -> ByteStream {
        guard let dialer = DialerRegistry.shared.dialer(for: policy) else {
            Diag.log("proxy", "策略「\(policy)」没有可用的拨号器")
            throw LocalProxyError.noDialer
        }
        return try await withCheckedThrowingContinuation { cont in
            dialer.connect(host: host, port: port, queue: .global()) { result in
                switch result {
                case .success(let stream):
                    cont.resume(returning: ProxyStreamBridge(stream: stream))
                case .failure(let e):
                    cont.resume(throwing: e)
                }
            }
        }
    }

    /// 直连物理网卡。NE 在隧道之外，这个连接不会被自己的 TUN 接管。
    private func direct(host: String, port: UInt16) async throws -> ByteStream {
        guard let p = NWEndpoint.Port(rawValue: port) else {
            throw LocalProxyError.badRequest
        }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: p, using: .tcp)
        try await waitForReady(conn, timeout: 10)
        return SocketStream(conn: conn)
    }
}

enum LocalProxyError: Error {
    case badRequest
    case rejected
    /// 目标属于隧道类引擎，无法从这条路径接管
    case needsTunnel
    case noDialer
}

/// 把回调式的 `ProxyStream` 适配成 async 的 `ByteStream`。
///
/// 两者语义一致（发送 / 接收 / 取消），只是调用风格不同。桥接层存在的
/// 唯一理由是本地代理用 async 写起来更直白（错误能直接 throw），而
/// 各协议的拨号器是既有实现，不改。
final class ProxyStreamBridge: ByteStream, @unchecked Sendable {
    private let stream: ProxyStream

    init(stream: ProxyStream) {
        self.stream = stream
    }

    func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            stream.send(data) { error in
                if let error {
                    cont.resume(throwing: error)
                } else {
                    cont.resume()
                }
            }
        }
    }

    func receive(max: Int) async throws -> Data? {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
            stream.receive(maximumLength: max) { data, _, error in
                if let error {
                    cont.resume(throwing: error)
                } else {
                    cont.resume(returning: data)
                }
            }
        }
    }

    func closeWrite() async {
        stream.finishSend()
    }

    func cancel() {
        stream.cancel()
    }
}
