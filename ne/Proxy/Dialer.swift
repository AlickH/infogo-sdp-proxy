import Foundation
import Network

/// 原生代理拨号器。
///
/// 与 Go 侧（mihomo adapter）并存：策略名查到有原生实现就走这里，没有就走 Go。
/// 每个协议一个文件，新增协议不需要改调用方。
///
/// **为什么是 NWConnection 而不是裸 socket**：TLS 类的协议（trojan/anytls）
/// 必须用系统的 TLS 实现，而 `Network.framework` 的 TLS 只能挂在 NWConnection 上。
/// 纯 TCP 的协议（socks5/http）用它也没有额外成本。
protocol ProxyDialer: AnyObject {
    /// 该实现负责的 Clash 类型名（小写）
    static var types: [String] { get }

    init(name: String, config: [String: String], maps: [String: [String: String]])

    /// 通过代理连接到 host:port。回调在传入的 queue 上。
    ///
    /// host 优先传域名而不是 IP：交给代理去解析，才能拿到就近节点，
    /// 也让代理端能按域名做策略（与 Go 侧的处理一致）。
    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<NWConnection, Error>) -> Void)
}

enum DialerError: LocalizedError {
    case badConfig(String)
    case transport(String)
    case rejected(String)

    var errorDescription: String? {
        switch self {
        case .badConfig(let s): return "配置无效：\(s)"
        case .transport(let s): return "连接失败：\(s)"
        case .rejected(let s): return "代理拒绝：\(s)"
        }
    }
}

/// 策略名 → 原生拨号器。
final class DialerRegistry: @unchecked Sendable {
    static let shared = DialerRegistry()

    private let lock = NSLock()
    private var dialers: [String: ProxyDialer] = [:]

    /// 已注册的实现。新增协议在这里补一行。
    private static let implementations: [ProxyDialer.Type] = [
        SOCKS5Dialer.self,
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
        let real = Set(byType.keys)
        let listed = Set(NativeProxyTypes.all.map { $0.type })
        if real == listed { return nil }
        let onlyUI = listed.subtracting(real).sorted()
        let onlyImpl = real.subtracting(listed).sorted()
        return "菜单与实现不一致：仅菜单\(onlyUI) 仅实现\(onlyImpl)"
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
        let d = impl.init(name: policy, config: config, maps: maps)
        lock.lock(); dialers[policy] = d; lock.unlock()
        return true
    }

    func dialer(for policy: String?) -> ProxyDialer? {
        guard let policy else { return nil }
        lock.lock(); defer { lock.unlock() }
        return dialers[policy]
    }

    func removeAll() {
        lock.lock(); dialers.removeAll(); lock.unlock()
    }
}
