import Foundation
import Network

// 自检专用的替身。
//
// 只存在于自检可执行文件里，不参与 App/扩展的编译：
// - RuleEngine：PacketDispatcher 只用到 Final 出站与按包判定；IPv6 路径根本
//   不查规则（规则引擎目前只有 IPv4 条件）。这里给一个空实现，让分类器可以
//   脱离整条规则栈被单独驱动。
// - DialerRegistry：StreamProxyEngine 的代理上游由它创建；本自检只验证
//   DIRECT（__direct__）出口，不需要任何真实代理实现。空实现同时保证
//   「没有原生 proxy 时不会意外走代理分支」这一前提是显式的。

struct MatchContext {
    let destination: UInt32
    let port: UInt16?
    let domain: String?
}

final class RuleEngine {
    var finalOutbound: Outbound?
    func signature() -> String { "" }
    func outbound(for ctx: MatchContext) -> Outbound? { nil }
}

protocol ProxyDialer: AnyObject {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}

final class DialerRegistry: @unchecked Sendable {
    static let shared = DialerRegistry()
    static func supports(type: String) -> Bool { false }
    @discardableResult
    func register(policy: String, type: String, config: [String: String],
                  maps: [String: [String: String]] = [:]) -> Bool { false }
    func dialer(for policy: String?) -> ProxyDialer? { nil }
    func policies() -> [String] { [] }
    func removeAll() {}
    func probe(policy: String, host: String, port: UInt16,
               completion: @escaping (Double?) -> Void) -> Bool { false }
}
