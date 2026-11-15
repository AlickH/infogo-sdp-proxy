import Foundation
import Network

/// 拨号得到的字节流。
///
/// 简单协议（socks5 / http / trojan）就是一条 NWConnection；多路复用协议
/// （anytls，将来 vmess / vless）要在连接里做帧封装，对转发层暴露的仍然是
/// 「按字节收发 + 半关闭」。
///
/// 约定：
/// - `send` 由调用方串行调用，帧必须按调用顺序发出（NWConnection 本身保序）。
/// - 同时只有一个 `receive` 在途。
/// - `receive` 的 isDone 表示对端不会再发数据（半关闭），不是「整条连接已废」。
protocol ProxyStream: AnyObject {
    func send(_ data: Data, completion: @escaping (Error?) -> Void)
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void)
    /// 关闭写侧（对端收到 EOF），读侧仍然可用。
    func finishSend()
    func cancel()
    /// 连接层自己的失败（没有 pending receive 时也能通知到转发层）。
    var onFailure: ((Error) -> Void)? { get set }
}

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

    /// 原生实现是否覆盖这个节点的配置。
    ///
    /// 返回 false 时该节点继续走 Go——这不是兜底，而是「这个变体还没迁移」
    /// （例如 trojan 的 network: ws）。用不支持的配置去拨号只会失败得更晚。
    /// maps 放嵌套选项（reality-opts / ws-opts / grpc-opts）。
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool

    init(name: String, config: [String: String], maps: [String: [String: String]])

    /// 通过代理连接到 host:port。回调在传入的 queue 上。
    ///
    /// host 优先传域名而不是 IP：交给代理去解析，才能拿到就近节点，
    /// 也让代理端能按域名做策略（与 Go 侧的处理一致）。
    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)

    /// 可选：为 UDP flow 提供 transport（Trojan 的 UDP associate 等）。
    /// 默认没有；有 UDP 的协议在自己的文件里实现。
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                          maps: [String: [String: String]]) -> Bool { true }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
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

extension Dictionary where Key == String, Value == String {
    /// 配置里的布尔值。界面的开关只写 "true" 或留空（见 ProxyEditSheet）。
    func bool(_ key: String) -> Bool {
        ["true", "1", "yes"].contains((self[key] ?? "").lowercased())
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
            guard once.fire() else { return }
            switch result {
            case .success(let stream):
                stream.cancel()
                let ns = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
                completion(Double(ns) / 1_000_000)
            case .failure:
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
