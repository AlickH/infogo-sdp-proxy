import Foundation

/// 策略名 → 原生拨号器。
final class DialerRegistry: @unchecked Sendable {
    static let shared = DialerRegistry()

    private let lock = NSLock()
    private var dialers: [String: ProxyDialer] = [:]

    /// 已注册的实现。新增协议在这里补一行。
    private static let implementations: [ProxyDialer.Type] = [
        SOCKS5Dialer.self,
        HTTPProxyDialer.self,
        TrojanDialer.self,
        AnyTLSDialer.self,
        TUICDialer.self,
        ShadowsocksDialer.self,
        SSRDialer.self,
        VLESSDialer.self,
        VMessDialer.self,
        SDPDialer.self,
        SudokuDialer.self,
        MieruDialer.self,
        ShadowQUICDialer.self,
        MASQUEDialer.self,
        SSHDialer.self,
    ]

    private static let byType: [String: ProxyDialer.Type] = {
        var m: [String: ProxyDialer.Type] = [:]
        for impl in implementations {
            for t in impl.types { m[t] = impl }
        }
        return m
    }()

    /// 界面的菜单清单与真实实现是否一致。
    ///
    /// 两边是分开维护的（界面在 App target，实现在扩展），不一致会导致
    /// 「菜单里能选但没有原生实现」或反过来。启动时比一次，写日志暴露。
    static func catalogMismatch() -> String? {
        let listed = Set(NativeProxyTypes.all.map { $0.type })
        let real = Set(byType.keys)
        let onlyUI = listed.subtracting(NativeProxyTypes.goNative).subtracting(real).sorted()
        // 别名（例如 socks）不必出现在菜单里：一个实现只要有一个类型
        // 在菜单中就够，多出来的别名不算不一致。
        let uncovered = implementations
            .filter { impl in !impl.types.contains { listed.contains($0) } }
            .flatMap { $0.types }
            .sorted()
        if onlyUI.isEmpty && uncovered.isEmpty { return nil }
        return "菜单与实现不一致：仅菜单\(onlyUI) 未被菜单覆盖的实现\(uncovered)"
    }

    /// 判断某协议是否已有原生实现（供注册阶段决定走哪边）
    static func supports(type: String) -> Bool {
        byType[type.lowercased()] != nil
    }

    @discardableResult
    func register(policy: String, type: String,
                  config: [String: String],
                  maps: [String: [String: String]] = [:]) -> Bool {
        guard let impl = Self.byType[type.lowercased()] else { return false }
        // 类型本身也是实现需要的输入（http / https、socks5 / socks5-tls 是
        // 同一份实现的两个变体）。字段里没有 type，这里补进去。
        var cfg = config
        cfg["type"] = type.lowercased()
        guard impl.supports(config: cfg, maps: maps) else { return false }
        let d = impl.init(name: policy, config: cfg, maps: maps)
        lock.lock(); dialers[policy] = d; lock.unlock()
        return true
    }

    func dialer(for policy: String?) -> ProxyDialer? {
        guard let policy else { return nil }
        lock.lock(); defer { lock.unlock() }
        return dialers[policy]
    }

    func policies() -> [String] {
        lock.lock(); defer { lock.unlock() }
        return Array(dialers.keys)
    }

    /// 用原生拨号器测一次「连到 target」的耗时；没有该策略返回 false。
    /// 5 秒超时，超时/失败回调 nil。
    @discardableResult
    func probe(policy: String, host: String, port: UInt16,
               timeout: TimeInterval = 5,
               completion: @escaping @Sendable (Double?) -> Void) -> Bool {
        guard let dialer = dialer(for: policy) else { return false }
        let start = DispatchTime.now()
        let once = OnceFlag()
        let queue = DispatchQueue.global(qos: .utility)
        queue.asyncAfter(deadline: .now() + timeout) {
            if once.fire() { completion(nil) }
        }
        dialer.connect(host: host, port: port, queue: queue) { result in
            switch result {
            case .success(let stream):
                // 超时后才连上的流也必须关掉，否则 probe 每次超时都会
                // 泄漏一条已经建好的连接（SSH 还会泄漏一条会话）。
                stream.cancel()
                guard once.fire() else { return }
                let ns = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
                completion(Double(ns) / 1_000_000)
            case .failure:
                guard once.fire() else { return }
                completion(nil)
            }
        }
        return true
    }

    func removeAll() {
        lock.lock(); dialers.removeAll(); lock.unlock()
    }
}

/// 只让第一次调用生效（跨线程）
final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var fired = false
    func fire() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if fired { return false }
        fired = true
        return true
    }
}
